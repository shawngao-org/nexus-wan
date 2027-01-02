package driver

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/nexuswan/nexuswan/packages/go-pkg/protocol"
)

// PeerRuntimeMetrics captures raw kernel/userspace counters for a single peer on a virtual interface.
type PeerRuntimeMetrics struct {
	PublicKey       string
	RxBytes         int64
	TxBytes         int64
	LastEndpoint    string
	LastHandshakeAt *time.Time
	// CreatedInSession indicates this peer/interface was newly provisioned during the current Agent process lifetime,
	// allowing the delta collector to count from byte 0 rather than treating existing counters as pre-boot history.
	CreatedInSession bool
	// InstanceEpoch identifies a specific interface/relay lifecycle generation so counter resets across restarts never lose bytes.
	InstanceEpoch uint64
}

// NetworkDriver defines the unified data-plane contract implemented by WireGuard (and future Headscale/ZeroTier drivers).
type NetworkDriver interface {
	Type() protocol.DriverType
	Capabilities() protocol.Capabilities

	// ReconcileNetwork idempotently converges kernel/userspace tunnel, peers, routes, QoS, and firewall rules.
	ReconcileNetwork(ctx context.Context, spec *protocol.DesiredNetworkSpec) error

	// InterfaceHealthy checks whether the underlying virtual interface still exists and is operational.
	InterfaceHealthy(ctx context.Context, ifaceName string) bool

	// TeardownNetwork removes the tunnel interface, associated QoS qdiscs/IFB devices, and isolated firewall tables.
	TeardownNetwork(ctx context.Context, ifaceName string) error

	// CollectMetrics reads live per-peer traffic counters and handshake timestamps keyed by peer PublicKey.
	CollectMetrics(ctx context.Context, ifaceName string) (map[string]PeerRuntimeMetrics, error)

	// Close releases persistent Netlink / wgctrl handles and any in-process userspace tunnel devices.
	Close() error
}

// Registry manages registered data-plane drivers on the Edge Agent and aggregates runtime host capabilities.
type Registry struct {
	mu          sync.RWMutex
	drivers     map[protocol.DriverType]NetworkDriver
	runtimeCaps protocol.NodeRuntimeCapabilities
}

func NewRegistry(runtimeCaps protocol.NodeRuntimeCapabilities) *Registry {
	return &Registry{
		drivers:     make(map[protocol.DriverType]NetworkDriver),
		runtimeCaps: runtimeCaps,
	}
}

func (r *Registry) Register(drv NetworkDriver) {
	r.mu.Lock()
	r.drivers[drv.Type()] = drv
	hasType := false
	for _, dt := range r.runtimeCaps.SupportedDrivers {
		if dt == drv.Type() {
			hasType = true
			break
		}
	}
	if !hasType {
		r.runtimeCaps.SupportedDrivers = append(r.runtimeCaps.SupportedDrivers, drv.Type())
	}
	r.mu.Unlock()
}

func (r *Registry) Get(dt protocol.DriverType) (NetworkDriver, error) {
	r.mu.RLock()
	drv, ok := r.drivers[dt]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unsupported or unregistered network driver %q", dt)
	}
	return drv, nil
}

func (r *Registry) RuntimeCapabilities() protocol.NodeRuntimeCapabilities {
	r.mu.RLock()
	defer r.mu.RUnlock()
	cp := r.runtimeCaps
	cp.SupportedDrivers = append([]protocol.DriverType(nil), r.runtimeCaps.SupportedDrivers...)
	return cp
}

func (r *Registry) CloseAll() {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, drv := range r.drivers {
		_ = drv.Close()
	}
}
