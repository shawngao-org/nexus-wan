//go:build linux

package collector

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/nexuswan/nexuswan/agent/internal/reconciler"
	"github.com/nexuswan/nexuswan/packages/go-pkg/protocol"
)

// HostMetricsSampler reads Linux /proc telemetry alongside Reconciler & TrafficCollector counters.
type HostMetricsSampler struct {
	rec     *reconciler.Reconciler
	traffic *TrafficCollector

	cpuMu     sync.Mutex
	prevTotal uint64
	prevIdle  uint64
}

func NewHostMetricsSampler(rec *reconciler.Reconciler, traffic *TrafficCollector) *HostMetricsSampler {
	s := &HostMetricsSampler{
		rec:     rec,
		traffic: traffic,
	}
	// Prime initial CPU jiffies baseline
	_, _ = s.sampleCPUPercent()
	return s
}

func (s *HostMetricsSampler) Sample() protocol.NodeSystemMetrics {
	cpuPct, _ := s.sampleCPUPercent()
	memUsed, memTotal := readProcMeminfo()
	uptimeSec := readProcUptime()
	activeTunnels, activePeers, appliedRev := s.rec.Counts()
	rxBps, txBps := s.traffic.LiveAggregateBps()

	return protocol.NodeSystemMetrics{
		CPUPercent:    cpuPct,
		MemUsedBytes:  memUsed,
		MemTotalBytes: memTotal,
		UptimeSec:     uptimeSec,
		ActiveTunnels: activeTunnels,
		ActivePeers:   activePeers,
		TotalRxBps:    rxBps,
		TotalTxBps:    txBps,
		AppliedRev:    appliedRev,
	}
}

func (s *HostMetricsSampler) sampleCPUPercent() (float64, error) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0, err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	if !scanner.Scan() {
		return 0, nil
	}
	fields := strings.Fields(scanner.Text())
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, nil
	}

	var total, idle uint64
	for i := 1; i < len(fields); i++ {
		v, _ := strconv.ParseUint(fields[i], 10, 64)
		total += v
		// fields[4] = idle, fields[5] = iowait
		if i == 4 || i == 5 {
			idle += v
		}
	}

	s.cpuMu.Lock()
	defer s.cpuMu.Unlock()

	deltaTotal := total - s.prevTotal
	deltaIdle := idle - s.prevIdle
	s.prevTotal = total
	s.prevIdle = idle

	if deltaTotal == 0 || deltaTotal < deltaIdle {
		return 0, nil
	}
	busyPct := (float64(deltaTotal-deltaIdle) / float64(deltaTotal)) * 100.0
	if busyPct < 0 {
		return 0, nil
	}
	if busyPct > 100 {
		return 100, nil
	}
	return busyPct, nil
}

func readProcMeminfo() (usedBytes uint64, totalBytes uint64) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	defer f.Close()

	var memTotalKB, memAvailKB uint64
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			memTotalKB, _ = strconv.ParseUint(fields[1], 10, 64)
		case "MemAvailable:":
			memAvailKB, _ = strconv.ParseUint(fields[1], 10, 64)
		}
		if memTotalKB > 0 && memAvailKB > 0 {
			break
		}
	}
	totalBytes = memTotalKB * 1024
	if memTotalKB > memAvailKB {
		usedBytes = (memTotalKB - memAvailKB) * 1024
	}
	return usedBytes, totalBytes
}

func readProcUptime() uint64 {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0
	}
	secFloat, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || secFloat < 0 {
		return 0
	}
	return uint64(secFloat)
}
