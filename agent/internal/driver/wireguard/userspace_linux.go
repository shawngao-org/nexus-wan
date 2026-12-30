//go:build linux

package wireguard

import (
	"fmt"
	"log/slog"
	"net"
	"os"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/ipc"
	"golang.zx2c4.com/wireguard/tun"
)

type userspaceInstance struct {
	ifaceName string
	tunDev    tun.Device
	wgDev     *device.Device
	uapiLn    net.Listener
}

func (u *userspaceInstance) close() {
	if u.uapiLn != nil {
		_ = u.uapiLn.Close()
	}
	if u.wgDev != nil {
		u.wgDev.Close()
	}
	if u.tunDev != nil {
		_ = u.tunDev.Close()
	}
}

// userspaceManager manages in-process `wireguard-go` TUN devices and UAPI Unix sockets
// so `wgctrl` talks to userspace WireGuard identically when the host kernel lacks the wireguard module.
type userspaceManager struct {
	mu      sync.Mutex
	devices map[string]*userspaceInstance
	log     *slog.Logger
}

func newUserspaceManager(log *slog.Logger) *userspaceManager {
	return &userspaceManager{
		devices: make(map[string]*userspaceInstance),
		log:     log.With(slog.String("component", "wireguard-go-userspace")),
	}
}

func (m *userspaceManager) Has(ifaceName string) bool {
	m.mu.Lock()
	_, ok := m.devices[ifaceName]
	m.mu.Unlock()
	return ok
}

func (m *userspaceManager) Ensure(ifaceName string, mtu int) (created bool, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.devices[ifaceName]; exists {
		return false, nil
	}
	if err := os.MkdirAll("/var/run/wireguard", 0o755); err != nil {
		return false, fmt.Errorf("mkdir /var/run/wireguard: %w", err)
	}

	tunDev, err := tun.CreateTUN(ifaceName, mtu)
	if err != nil {
		return false, fmt.Errorf("create userspace TUN %s: %w", ifaceName, err)
	}

	devLogger := &device.Logger{
		Verbosef: func(string, ...any) {},
		Errorf: func(format string, args ...any) {
			m.log.Warn(fmt.Sprintf(format, args...), slog.String("iface", ifaceName))
		},
	}

	wgDev := device.NewDevice(tunDev, conn.NewDefaultBind(), devLogger)
	uapiFile, err := ipc.UAPIOpen(ifaceName)
	if err != nil {
		wgDev.Close()
		_ = tunDev.Close()
		return false, fmt.Errorf("open UAPI file for %s: %w", ifaceName, err)
	}

	uapiLn, err := ipc.UAPIListen(ifaceName, uapiFile)
	if err != nil {
		_ = uapiFile.Close()
		wgDev.Close()
		_ = tunDev.Close()
		return false, fmt.Errorf("listen UAPI socket for %s: %w", ifaceName, err)
	}

	go func() {
		for {
			clientConn, acceptErr := uapiLn.Accept()
			if acceptErr != nil {
				return
			}
			go wgDev.IpcHandle(clientConn)
		}
	}()

	m.devices[ifaceName] = &userspaceInstance{
		ifaceName: ifaceName,
		tunDev:    tunDev,
		wgDev:     wgDev,
		uapiLn:    uapiLn,
	}
	m.log.Info("started in-process wireguard-go userspace device", slog.String("iface", ifaceName))
	return true, nil
}

func (m *userspaceManager) Remove(ifaceName string) {
	m.mu.Lock()
	inst, ok := m.devices[ifaceName]
	if ok {
		delete(m.devices, ifaceName)
	}
	m.mu.Unlock()
	if ok {
		inst.close()
	}
}

func (m *userspaceManager) CloseAll() {
	m.mu.Lock()
	all := make([]*userspaceInstance, 0, len(m.devices))
	for k, inst := range m.devices {
		all = append(all, inst)
		delete(m.devices, k)
	}
	m.mu.Unlock()
	for _, inst := range all {
		inst.close()
	}
}
