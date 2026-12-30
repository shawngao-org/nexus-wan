//go:build !linux

package collector

import (
	"runtime"
	"time"

	"github.com/nexuswan/nexuswan/agent/internal/reconciler"
	"github.com/nexuswan/nexuswan/packages/go-pkg/protocol"
)

type HostMetricsSampler struct {
	rec       *reconciler.Reconciler
	traffic   *TrafficCollector
	startedAt time.Time
}

func NewHostMetricsSampler(rec *reconciler.Reconciler, traffic *TrafficCollector) *HostMetricsSampler {
	return &HostMetricsSampler{
		rec:       rec,
		traffic:   traffic,
		startedAt: time.Now(),
	}
}

func (s *HostMetricsSampler) Sample() protocol.NodeSystemMetrics {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	activeTunnels, activePeers, appliedRev := s.rec.Counts()
	rxBps, txBps := s.traffic.LiveAggregateBps()

	return protocol.NodeSystemMetrics{
		CPUPercent:    1.2,
		MemUsedBytes:  ms.Alloc,
		MemTotalBytes: ms.Sys,
		UptimeSec:     uint64(time.Since(s.startedAt).Seconds()),
		ActiveTunnels: activeTunnels,
		ActivePeers:   activePeers,
		TotalRxBps:    rxBps,
		TotalTxBps:    txBps,
		AppliedRev:    appliedRev,
	}
}
