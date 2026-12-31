//go:build !linux

package wireguard

import (
	"context"
	"log/slog"
	"runtime"
	"sync"

	"github.com/nexuswan/nexuswan/agent/internal/driver"
	"github.com/nexuswan/nexuswan/packages/go-pkg/protocol"
)

const AgentVersion = "0.1.2"

// Driver provides a clean simulation adapter on non-Linux developer workstations (macOS / Windows)
// while still validating nftables & tc batch script generation identically to production Linux.
type Driver struct {
	mu         sync.RWMutex
	interfaces map[string]*protocol.DesiredNetworkSpec
	log        *slog.Logger
}

func NewDriver(_ bool, _ bool, log *slog.Logger) (*Driver, protocol.NodeRuntimeCapabilities, error) {
	caps := protocol.NodeRuntimeCapabilities{
		AgentVersion:     AgentVersion,
		OS:               runtime.GOOS,
		Arch:             runtime.GOARCH,
		KernelRelease:    runtime.GOOS + "-dev-simulator",
		SupportedDrivers: []protocol.DriverType{protocol.DriverWireGuard},
		WGRuntimeBackend: "dev_simulator",
		QoSBackend:       QoSModeDisabled,
		NftablesReady:    false,
	}
	return &Driver{
		interfaces: make(map[string]*protocol.DesiredNetworkSpec),
		log:        log.With(slog.String("driver", "wireguard-sim")),
	}, caps, nil
}

func (d *Driver) Type() protocol.DriverType {
	return protocol.DriverWireGuard
}

func (d *Driver) Capabilities() protocol.Capabilities {
	return protocol.WireGuardCapabilities()
}

func (d *Driver) InterfaceHealthy(_ context.Context, ifaceName string) bool {
	d.mu.RLock()
	_, ok := d.interfaces[ifaceName]
	d.mu.RUnlock()
	return ok
}

func (d *Driver) ReconcileNetwork(_ context.Context, spec *protocol.DesiredNetworkSpec) error {
	if _, err := BuildNftablesTransaction(spec); err != nil {
		return err
	}
	_ = BuildEgressTCBatch(spec.InterfaceName, spec.Peers)
	d.mu.Lock()
	cp := *spec
	d.interfaces[spec.InterfaceName] = &cp
	d.mu.Unlock()
	d.log.Info("simulated wireguard network reconcile",
		slog.String("iface", spec.InterfaceName),
		slog.Int("peers", len(spec.Peers)),
	)
	return nil
}

func (d *Driver) TeardownNetwork(_ context.Context, ifaceName string) error {
	d.mu.Lock()
	delete(d.interfaces, ifaceName)
	d.mu.Unlock()
	return nil
}

func (d *Driver) CollectMetrics(_ context.Context, _ string) (map[string]driver.PeerRuntimeMetrics, error) {
	return map[string]driver.PeerRuntimeMetrics{}, nil
}

func (d *Driver) Close() error {
	return nil
}
