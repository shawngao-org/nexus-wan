package collector

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexuswan/nexuswan/agent/internal/driver"
	"github.com/nexuswan/nexuswan/agent/internal/reconciler"
	"github.com/nexuswan/nexuswan/packages/go-pkg/protocol"
)

type peerCounterBaseline struct {
	lastRawRx       int64
	lastRawTx       int64
	instanceEpoch   uint64
	lastHandshakeAt time.Time
	lastSampleAt    time.Time
}

// TrafficCollector computes monotonic peer traffic byte deltas and live bitrates across all active virtual interfaces.
type TrafficCollector struct {
	registry   *driver.Registry
	reconciler *reconciler.Reconciler
	log        *slog.Logger

	mu        sync.Mutex
	baselines map[string]peerCounterBaseline // peerID -> baseline

	liveTotalRxBps atomic.Int64
	liveTotalTxBps atomic.Int64
}

func NewTrafficCollector(registry *driver.Registry, rec *reconciler.Reconciler, log *slog.Logger) *TrafficCollector {
	return &TrafficCollector{
		registry:   registry,
		reconciler: rec,
		log:        log.With(slog.String("module", "collector")),
		baselines:  make(map[string]peerCounterBaseline),
	}
}

func (c *TrafficCollector) LiveAggregateBps() (rxBps, txBps int64) {
	return c.liveTotalRxBps.Load(), c.liveTotalTxBps.Load()
}

// CollectDeltas samples all active networks and returns non-zero traffic deltas or fresh handshake updates.
func (c *TrafficCollector) CollectDeltas(ctx context.Context) []protocol.PeerTrafficDelta {
	networks := c.reconciler.SnapshotManagedNetworks()
	now := time.Now().UTC()

	c.mu.Lock()
	defer c.mu.Unlock()

	activePeerIDs := make(map[string]struct{})
	var deltas []protocol.PeerTrafficDelta
	var sumRxBps, sumTxBps int64

	for _, netSnap := range networks {
		drv, err := c.registry.Get(netSnap.Spec.DriverType)
		if err != nil {
			continue
		}
		rawMetricsByPub, err := drv.CollectMetrics(ctx, netSnap.Spec.InterfaceName)
		if err != nil {
			c.log.Debug("collect interface metrics skipped",
				slog.String("iface", netSnap.Spec.InterfaceName),
				slog.Any("error", err),
			)
			continue
		}

		for _, peerSpec := range netSnap.Spec.Peers {
			activePeerIDs[peerSpec.PeerID] = struct{}{}
			m, found := rawMetricsByPub[peerSpec.PublicKey]
			if !found {
				continue
			}

			prev, seenBefore := c.baselines[peerSpec.PeerID]
			var rxDelta, txDelta int64
			var rxBps, txBps int64
			handshakeUpdated := false

			if !seenBefore {
				if m.CreatedInSession {
					// Newly created tunnel in this process session: count every byte from 0
					rxDelta = m.RxBytes
					txDelta = m.TxBytes
				} else {
					// Re-attached to a pre-existing kernel interface after Agent restart: establish baseline without double-billing
					rxDelta = 0
					txDelta = 0
				}
				if m.LastHandshakeAt != nil && !m.LastHandshakeAt.IsZero() {
					handshakeUpdated = true
				}
			} else {
				epochChanged := m.InstanceEpoch != 0 && prev.instanceEpoch != 0 && m.InstanceEpoch != prev.instanceEpoch
				if !epochChanged && m.RxBytes >= prev.lastRawRx {
					rxDelta = m.RxBytes - prev.lastRawRx
				} else {
					// Kernel or DERP relay counter reset after peer/interface recreation
					rxDelta = m.RxBytes
				}

				if !epochChanged && m.TxBytes >= prev.lastRawTx {
					txDelta = m.TxBytes - prev.lastRawTx
				} else {
					txDelta = m.TxBytes
				}

				elapsedSec := now.Sub(prev.lastSampleAt).Seconds()
				if elapsedSec >= 0.5 {
					rxBps = int64(float64(rxDelta) / elapsedSec)
					txBps = int64(float64(txDelta) / elapsedSec)
				}

				if m.LastHandshakeAt != nil && !m.LastHandshakeAt.Equal(prev.lastHandshakeAt) {
					handshakeUpdated = true
				}
			}

			sumRxBps += rxBps
			sumTxBps += txBps

			var hsVal time.Time
			if m.LastHandshakeAt != nil {
				hsVal = *m.LastHandshakeAt
			}
			c.baselines[peerSpec.PeerID] = peerCounterBaseline{
				lastRawRx:       m.RxBytes,
				lastRawTx:       m.TxBytes,
				instanceEpoch:   m.InstanceEpoch,
				lastHandshakeAt: hsVal,
				lastSampleAt:    now,
			}

			if rxDelta > 0 || txDelta > 0 || rxBps > 0 || txBps > 0 || handshakeUpdated {
				deltas = append(deltas, protocol.PeerTrafficDelta{
					PeerID:          peerSpec.PeerID,
					NetworkID:       netSnap.Spec.NetworkID,
					PublicKey:       peerSpec.PublicKey,
					RxDeltaBytes:    rxDelta,
					TxDeltaBytes:    txDelta,
					RxBps:           rxBps,
					TxBps:           txBps,
					LastEndpoint:    m.LastEndpoint,
					LastHandshakeAt: m.LastHandshakeAt,
				})
			}
		}
	}

	// Prune baselines for removed peers to prevent memory growth
	for pid := range c.baselines {
		if _, active := activePeerIDs[pid]; !active {
			delete(c.baselines, pid)
		}
	}

	c.liveTotalRxBps.Store(sumRxBps)
	c.liveTotalTxBps.Store(sumTxBps)
	return deltas
}
