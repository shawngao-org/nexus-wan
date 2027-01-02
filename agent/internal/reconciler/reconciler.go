package reconciler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexuswan/nexuswan/agent/internal/driver"
	"github.com/nexuswan/nexuswan/packages/go-pkg/protocol"
)

type lockEntry struct {
	mu   sync.Mutex
	refs int
}

// KeyedMutex serializes kernel operations targeting the same network_id while allowing independent networks to converge in parallel.
type KeyedMutex struct {
	global sync.Mutex
	locks  map[string]*lockEntry
}

func NewKeyedMutex() *KeyedMutex {
	return &KeyedMutex{
		locks: make(map[string]*lockEntry),
	}
}

func (km *KeyedMutex) Lock(key string) func() {
	km.global.Lock()
	entry, ok := km.locks[key]
	if !ok {
		entry = &lockEntry{}
		km.locks[key] = entry
	}
	entry.refs++
	km.global.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		km.global.Lock()
		entry.refs--
		if entry.refs <= 0 {
			delete(km.locks, key)
		}
		km.global.Unlock()
	}
}

// ManagedNetworkSnapshot exposes a read-only copy of an active network to telemetry collectors.
type ManagedNetworkSnapshot struct {
	Spec     protocol.DesiredNetworkSpec
	SpecHash string
}

type pendingSyncJob struct {
	state *protocol.DesiredNodeState
	force bool
}

// Reconciler converges local kernel/userspace data-plane state to match the Control-Plane DesiredNodeState,
// featuring 100ms rapid-burst debouncing and periodic 45s drift self-healing.
type Reconciler struct {
	registry *driver.Registry
	keyedMu  *KeyedMutex
	log      *slog.Logger

	mu         sync.RWMutex
	managed    map[string]ManagedNetworkSnapshot // networkID -> snapshot
	appliedRev atomic.Int64
	maxSeenRev atomic.Int64

	debounceMu sync.Mutex
	pending    *pendingSyncJob
	wakeCh     chan struct{}
	workerWG   sync.WaitGroup
}

func NewReconciler(registry *driver.Registry, log *slog.Logger) *Reconciler {
	return &Reconciler{
		registry: registry,
		keyedMu:  NewKeyedMutex(),
		log:      log.With(slog.String("module", "reconciler")),
		managed:  make(map[string]ManagedNetworkSnapshot),
		wakeCh:   make(chan struct{}, 1),
	}
}

// Schedule enqueues a DesiredNodeState update into the 100ms coalescing window so bursts of edits converge in one atomic pass.
func (r *Reconciler) Schedule(state *protocol.DesiredNodeState, force bool) {
	if state == nil {
		return
	}
	// Ignore out-of-order stale DesiredNodeState frames unless force-reconciling.
	for {
		curMax := r.maxSeenRev.Load()
		if !force && state.Revision > 0 && state.Revision < curMax {
			r.log.Warn("ignoring out-of-order stale desired state revision",
				slog.Int64("incoming_rev", state.Revision),
				slog.Int64("latest_rev", curMax),
			)
			return
		}
		if state.Revision <= curMax || r.maxSeenRev.CompareAndSwap(curMax, state.Revision) {
			break
		}
	}

	r.debounceMu.Lock()
	if !force && r.pending != nil && r.pending.state != nil && state.Revision > 0 && state.Revision < r.pending.state.Revision {
		r.debounceMu.Unlock()
		return
	}
	if r.pending != nil && r.pending.force {
		force = true
	}
	r.pending = &pendingSyncJob{
		state: state,
		force: force,
	}
	r.debounceMu.Unlock()

	select {
	case r.wakeCh <- struct{}{}:
	default:
	}
}

// StartWorker runs both the 100ms debounced desired-state worker and the 45s drift self-healing loop.
func (r *Reconciler) StartWorker(ctx context.Context, onAck func(protocol.AgentApplyAckPayload)) {
	r.workerWG.Add(1)
	go func() {
		defer r.workerWG.Done()
		healTicker := time.NewTicker(45 * time.Second)
		defer healTicker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-r.wakeCh:
				// Coalesce rapid updates arriving within 100ms
				select {
				case <-ctx.Done():
					return
				case <-time.After(100 * time.Millisecond):
				}

				r.debounceMu.Lock()
				job := r.pending
				r.pending = nil
				r.debounceMu.Unlock()

				if job != nil {
					ack := r.ApplyNow(ctx, job.state, job.force)
					if onAck != nil {
						onAck(ack)
					}
				}

			case <-healTicker.C:
				r.selfHealDrift(ctx)
			}
		}
	}()
}

// Wait blocks until the background reconciler worker exits after ctx cancellation.
func (r *Reconciler) Wait() {
	r.workerWG.Wait()
}

// ApplyNow synchronously converges all networks in state and returns an execution acknowledgement.
func (r *Reconciler) ApplyNow(ctx context.Context, state *protocol.DesiredNodeState, force bool) protocol.AgentApplyAckPayload {
	var errs []string

	desiredByID := make(map[string]protocol.DesiredNetworkSpec, len(state.Networks))
	for _, spec := range state.Networks {
		desiredByID[spec.NetworkID] = spec
	}

	// 1. Tear down removed networks or networks whose driver/interface name changed
	r.mu.RLock()
	existingCopy := make(map[string]ManagedNetworkSnapshot, len(r.managed))
	for k, v := range r.managed {
		existingCopy[k] = v
	}
	r.mu.RUnlock()

	for netID, prev := range existingCopy {
		next, stillWanted := desiredByID[netID]
		if !stillWanted || next.InterfaceName != prev.Spec.InterfaceName || next.DriverType != prev.Spec.DriverType {
			unlock := r.keyedMu.Lock(netID)
			teardownOK := true
			if drv, err := r.registry.Get(prev.Spec.DriverType); err == nil {
				if tdErr := drv.TeardownNetwork(ctx, prev.Spec.InterfaceName); tdErr != nil {
					teardownOK = false
					r.log.Error("teardown network failed; retaining entry for retry",
						slog.String("network_id", netID),
						slog.String("iface", prev.Spec.InterfaceName),
						slog.Any("error", tdErr),
					)
					errs = append(errs, fmt.Sprintf("teardown %s: %v", prev.Spec.InterfaceName, tdErr))
				} else {
					r.log.Info("tore down virtual network", slog.String("iface", prev.Spec.InterfaceName))
				}
			}
			r.mu.Lock()
			if teardownOK {
				delete(r.managed, netID)
			} else {
				// Keep managed record with empty SpecHash so next reconcile/delete retries teardown
				r.managed[netID] = ManagedNetworkSnapshot{Spec: prev.Spec, SpecHash: ""}
			}
			r.mu.Unlock()
			unlock()
		}
	}

	// 2. Reconcile all desired active networks
	for i := range state.Networks {
		spec := state.Networks[i]
		unlock := r.keyedMu.Lock(spec.NetworkID)

		drv, drvErr := r.registry.Get(spec.DriverType)
		if drvErr != nil {
			errs = append(errs, drvErr.Error())
			unlock()
			continue
		}

		hash := computeSpecHash(&spec)
		r.mu.RLock()
		prev, existed := r.managed[spec.NetworkID]
		r.mu.RUnlock()

		if !force && existed && prev.SpecHash == hash && drv.InterfaceHealthy(ctx, spec.InterfaceName) {
			unlock()
			continue
		}

		if recErr := drv.ReconcileNetwork(ctx, &spec); recErr != nil {
			r.log.Error("reconcile network failed",
				slog.String("network_id", spec.NetworkID),
				slog.String("iface", spec.InterfaceName),
				slog.Any("error", recErr),
			)
			// Record partial network with empty SpecHash so future deletion or self-heal cleans up kernel state
			r.mu.Lock()
			r.managed[spec.NetworkID] = ManagedNetworkSnapshot{
				Spec:     spec,
				SpecHash: "",
			}
			r.mu.Unlock()
			errs = append(errs, fmt.Sprintf("%s (%s): %v", spec.Name, spec.InterfaceName, recErr))
			unlock()
			continue
		}

		r.mu.Lock()
		r.managed[spec.NetworkID] = ManagedNetworkSnapshot{
			Spec:     spec,
			SpecHash: hash,
		}
		r.mu.Unlock()

		r.log.Info("reconciled virtual network",
			slog.String("iface", spec.InterfaceName),
			slog.Int("peers", len(spec.Peers)),
			slog.Int("routes", len(spec.Routes)),
			slog.Int64("revision", state.Revision),
		)
		unlock()
	}

	if len(errs) == 0 {
		r.appliedRev.Store(state.Revision)
		return protocol.AgentApplyAckPayload{
			Revision:  state.Revision,
			Success:   true,
			AppliedAt: time.Now().UTC(),
		}
	}

	return protocol.AgentApplyAckPayload{
		Revision:  state.Revision,
		Success:   false,
		ErrorMsg:  strings.Join(errs, "; "),
		AppliedAt: time.Now().UTC(),
	}
}

func (r *Reconciler) selfHealDrift(ctx context.Context) {
	snapshots := r.SnapshotManagedNetworks()
	for _, snap := range snapshots {
		drv, err := r.registry.Get(snap.Spec.DriverType)
		if err != nil {
			continue
		}
		if !drv.InterfaceHealthy(ctx, snap.Spec.InterfaceName) {
			r.log.Warn("detected missing or down virtual interface, triggering self-heal",
				slog.String("iface", snap.Spec.InterfaceName),
			)
			unlock := r.keyedMu.Lock(snap.Spec.NetworkID)
			specCopy := snap.Spec
			if recErr := drv.ReconcileNetwork(ctx, &specCopy); recErr != nil {
				r.log.Error("self-heal failed", slog.String("iface", snap.Spec.InterfaceName), slog.Any("error", recErr))
			}
			unlock()
		}
	}
}

func (r *Reconciler) SnapshotManagedNetworks() []ManagedNetworkSnapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]ManagedNetworkSnapshot, 0, len(r.managed))
	for _, v := range r.managed {
		out = append(out, v)
	}
	return out
}

func (r *Reconciler) Counts() (activeTunnels int, activePeers int, appliedRevision int64) {
	r.mu.RLock()
	activeTunnels = len(r.managed)
	for _, snap := range r.managed {
		activePeers += len(snap.Spec.Peers)
	}
	r.mu.RUnlock()
	return activeTunnels, activePeers, r.appliedRev.Load()
}

func computeSpecHash(spec *protocol.DesiredNetworkSpec) string {
	cp := *spec
	cp.Peers = append([]protocol.DesiredPeerSpec(nil), spec.Peers...)
	sort.Slice(cp.Peers, func(i, j int) bool { return cp.Peers[i].PeerID < cp.Peers[j].PeerID })
	cp.Routes = append([]protocol.DesiredRouteSpec(nil), spec.Routes...)
	sort.Slice(cp.Routes, func(i, j int) bool { return cp.Routes[i].RouteID < cp.Routes[j].RouteID })
	cp.FirewallRules = append([]protocol.DesiredFirewallRuleSpec(nil), spec.FirewallRules...)
	sort.Slice(cp.FirewallRules, func(i, j int) bool {
		if cp.FirewallRules[i].Priority != cp.FirewallRules[j].Priority {
			return cp.FirewallRules[i].Priority < cp.FirewallRules[j].Priority
		}
		return cp.FirewallRules[i].RuleID < cp.FirewallRules[j].RuleID
	})
	b, _ := json.Marshal(cp)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
