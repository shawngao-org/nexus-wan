//go:build linux

package wireguard

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/nexuswan/nexuswan/agent/internal/driver"
	"github.com/nexuswan/nexuswan/packages/go-pkg/ipam"
	"github.com/nexuswan/nexuswan/packages/go-pkg/protocol"
	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var nextWGIfaceEpoch atomic.Uint64

// Driver implements driver.NetworkDriver on Linux using wgctrl Netlink (with in-process wireguard-go fallback),
// dual-strategy Linux `tc` (HTB+IFB or Ingress Policing), and atomic `nftables` transactions.
type Driver struct {
	wgClient        *wgctrl.Client
	userspace       *userspaceManager
	preferUserspace bool
	dryRun          bool
	runtimeCaps     protocol.NodeRuntimeCapabilities
	log             *slog.Logger

	sessionMu        sync.RWMutex
	createdInSession map[string]bool
	ifaceEpoch       map[string]uint64
	addedPeers       map[string]map[string]bool // ifaceName -> pubKeyB64 -> added in this process session
}

func NewDriver(preferUserspace bool, dryRun bool, log *slog.Logger) (*Driver, protocol.NodeRuntimeCapabilities, error) {
	drvLog := log.With(slog.String("driver", "wireguard"))
	caps := probeLinuxCapabilities(preferUserspace, dryRun)

	var wgCli *wgctrl.Client
	if !dryRun {
		var err error
		wgCli, err = wgctrl.New()
		if err != nil {
			return nil, caps, fmt.Errorf("init wgctrl client: %w", err)
		}
	}

	d := &Driver{
		wgClient:         wgCli,
		userspace:        newUserspaceManager(drvLog),
		preferUserspace:  preferUserspace,
		dryRun:           dryRun,
		runtimeCaps:      caps,
		log:              drvLog,
		createdInSession: make(map[string]bool),
		ifaceEpoch:       make(map[string]uint64),
		addedPeers:       make(map[string]map[string]bool),
	}
	return d, caps, nil
}

func (d *Driver) Type() protocol.DriverType {
	return protocol.DriverWireGuard
}

func (d *Driver) Capabilities() protocol.Capabilities {
	return protocol.WireGuardCapabilities()
}

func (d *Driver) InterfaceHealthy(_ context.Context, ifaceName string) bool {
	if d.dryRun {
		return true
	}
	link, err := netlink.LinkByName(ifaceName)
	if err != nil || link == nil {
		return false
	}
	return link.Attrs().Flags&net.FlagUp != 0
}

func (d *Driver) ReconcileNetwork(ctx context.Context, spec *protocol.DesiredNetworkSpec) error {
	if err := ValidateInterfaceName(spec.InterfaceName); err != nil {
		return err
	}
	if d.dryRun {
		_, err := BuildNftablesTransaction(spec)
		return err
	}

	requiresFirewall := strings.EqualFold(spec.IsolationMode, "isolated") || len(spec.FirewallRules) > 0
	if !d.runtimeCaps.NftablesReady {
		if requiresFirewall {
			return fmt.Errorf("nftables is unavailable in container/host kernel, refusing to activate isolated/firewalled network %s fail-open", spec.InterfaceName)
		}
		d.log.Warn("nftables unavailable; proceeding with standard mesh WireGuard interface without kernel nftables rules",
			slog.String("iface", spec.InterfaceName),
		)
	}

	// 1. Atomically apply isolated nftables forward/NAT/firewall table FIRST (iifname/oifname match by name before link UP)
	if d.runtimeCaps.NftablesReady {
		if err := d.applyNftablesAtomic(ctx, spec); err != nil {
			return err
		}
	}

	// 2. Ensure WireGuard virtual interface (Kernel Netlink primary -> in-process wireguard-go fallback)
	link, newlyCreated, err := d.ensureWireGuardInterface(spec.InterfaceName, spec.MTU)
	if err != nil {
		return err
	}
	d.sessionMu.Lock()
	if newlyCreated {
		d.createdInSession[spec.InterfaceName] = true
		d.ifaceEpoch[spec.InterfaceName] = nextWGIfaceEpoch.Add(1)
	} else if d.ifaceEpoch[spec.InterfaceName] == 0 {
		d.ifaceEpoch[spec.InterfaceName] = nextWGIfaceEpoch.Add(1)
	}
	d.sessionMu.Unlock()

	// 3. Sync MTU, Gateway IPv4/IPv6 addresses, and bring link UP
	if err := d.syncLinkAddressesAndUp(link, spec); err != nil {
		return err
	}

	// 4. Zero-disruption diff sync of WireGuard private key, listen port, and peers via wgctrl
	if err := d.syncWireGuardPeersDiff(spec); err != nil {
		return err
	}

	// 5. Sync kernel routing table entries for Subnet Routes on this interface
	if err := d.syncKernelRoutes(link, spec.Routes); err != nil {
		return err
	}

	// 6. Reconcile per-peer Upload & Download bandwidth shaping via Linux `tc`
	if err := d.syncTrafficControlQoS(ctx, spec.InterfaceName, spec.Peers); err != nil {
		return err
	}

	return nil
}

func (d *Driver) TeardownNetwork(ctx context.Context, ifaceName string) error {
	if err := ValidateInterfaceName(ifaceName); err != nil {
		return err
	}
	if d.dryRun {
		return nil
	}

	// 1. Clean up isolated nftables table
	if d.runtimeCaps.NftablesReady {
		_ = runStdinCommand(ctx, "nft", []string{"-f", "-"}, BuildNftablesDeleteScript(ifaceName))
	}

	// 2. Remove QoS qdiscs and companion IFB link if present
	_ = clearRootAndIngressQdiscs(ctx, ifaceName)
	ifbName := IFBDeviceName(ifaceName)
	if ifbLink, err := netlink.LinkByName(ifbName); err == nil && ifbLink != nil {
		_ = netlink.LinkDel(ifbLink)
	}

	// 3. Stop userspace wireguard-go instance or delete kernel WireGuard link
	if d.userspace.Has(ifaceName) {
		d.userspace.Remove(ifaceName)
	} else if link, err := netlink.LinkByName(ifaceName); err == nil && link != nil {
		if delErr := netlink.LinkDel(link); delErr != nil {
			return fmt.Errorf("delete link %s: %w", ifaceName, delErr)
		}
	}

	d.sessionMu.Lock()
	delete(d.createdInSession, ifaceName)
	delete(d.ifaceEpoch, ifaceName)
	delete(d.addedPeers, ifaceName)
	d.sessionMu.Unlock()
	return nil
}

func (d *Driver) CollectMetrics(_ context.Context, ifaceName string) (map[string]driver.PeerRuntimeMetrics, error) {
	if d.dryRun || d.wgClient == nil {
		return map[string]driver.PeerRuntimeMetrics{}, nil
	}
	dev, err := d.wgClient.Device(ifaceName)
	if err != nil {
		return nil, err
	}

	d.sessionMu.RLock()
	createdHere := d.createdInSession[ifaceName]
	epoch := d.ifaceEpoch[ifaceName]
	peerAddedMap := d.addedPeers[ifaceName]
	d.sessionMu.RUnlock()

	out := make(map[string]driver.PeerRuntimeMetrics, len(dev.Peers))
	for _, p := range dev.Peers {
		pub := p.PublicKey.String()
		var hsPtr *time.Time
		if !p.LastHandshakeTime.IsZero() {
			ts := p.LastHandshakeTime.UTC()
			hsPtr = &ts
		}
		epStr := ""
		if p.Endpoint != nil {
			epStr = p.Endpoint.String()
		}
		out[pub] = driver.PeerRuntimeMetrics{
			PublicKey:        pub,
			RxBytes:          p.ReceiveBytes,
			TxBytes:          p.TransmitBytes,
			LastEndpoint:     epStr,
			LastHandshakeAt:  hsPtr,
			CreatedInSession: createdHere || (peerAddedMap != nil && peerAddedMap[pub]),
			InstanceEpoch:    epoch,
		}
	}
	return out, nil
}

func (d *Driver) Close() error {
	d.userspace.CloseAll()
	if d.wgClient != nil {
		return d.wgClient.Close()
	}
	return nil
}

// ============================================================================
// Internal Linux Netlink, wgctrl, tc, and nftables Implementations
// ============================================================================

func (d *Driver) ensureWireGuardInterface(ifaceName string, mtu int) (netlink.Link, bool, error) {
	if existing, err := netlink.LinkByName(ifaceName); err == nil && existing != nil {
		return existing, false, nil
	}

	if !d.preferUserspace {
		wgLink := &netlink.Wireguard{
			LinkAttrs: netlink.LinkAttrs{
				Name: ifaceName,
				MTU:  mtu,
			},
		}
		if err := netlink.LinkAdd(wgLink); err == nil {
			link, lErr := netlink.LinkByName(ifaceName)
			return link, true, lErr
		} else {
			d.log.Info("kernel wireguard netlink unavailable, falling back to in-process wireguard-go",
				slog.String("iface", ifaceName),
				slog.Any("reason", err),
			)
		}
	}

	created, err := d.userspace.Ensure(ifaceName, mtu)
	if err != nil {
		return nil, false, err
	}
	link, err := netlink.LinkByName(ifaceName)
	if err != nil {
		return nil, created, fmt.Errorf("locate userspace TUN link %s: %w", ifaceName, err)
	}
	return link, created, nil
}

func (d *Driver) syncLinkAddressesAndUp(link netlink.Link, spec *protocol.DesiredNetworkSpec) error {
	if spec.MTU > 0 && link.Attrs().MTU != spec.MTU {
		if err := netlink.LinkSetMTU(link, spec.MTU); err != nil {
			d.log.Warn("set link MTU warning", slog.String("iface", spec.InterfaceName), slog.Any("error", err))
		}
	}

	_, maskBits, err := ipam.GatewayIPv4(spec.CIDRv4)
	if err != nil {
		return err
	}
	desiredAddrStr := fmt.Sprintf("%s/%d", spec.GatewayIPv4, maskBits)
	desiredAddr, err := netlink.ParseAddr(desiredAddrStr)
	if err != nil {
		return fmt.Errorf("parse gateway address %s: %w", desiredAddrStr, err)
	}

	existingAddrs, err := netlink.AddrList(link, syscall.AF_INET)
	if err != nil {
		return fmt.Errorf("list ipv4 addrs on %s: %w", spec.InterfaceName, err)
	}
	hasDesired := false
	for _, a := range existingAddrs {
		if a.IPNet != nil && desiredAddr.IPNet != nil && a.IPNet.String() == desiredAddr.IPNet.String() {
			hasDesired = true
		} else {
			_ = netlink.AddrDel(link, &a)
		}
	}
	if !hasDesired {
		if err := netlink.AddrReplace(link, desiredAddr); err != nil {
			return fmt.Errorf("assign gateway IP %s on %s: %w", desiredAddrStr, spec.InterfaceName, err)
		}
	}

	// Optional Dual-Stack IPv6 Gateway Address (<prefix>::1/<bits>) — also clean up stale global IPv6 addrs
	var desiredAddr6 *netlink.Addr
	if trimmedV6 := strings.TrimSpace(spec.CIDRv6); trimmedV6 != "" {
		if p6, p6Err := netip.ParsePrefix(trimmedV6); p6Err == nil && p6.Addr().Is6() {
			masked6 := p6.Masked()
			b16 := masked6.Addr().As16()
			b16[15] |= 1
			gw6Str := fmt.Sprintf("%s/%d", netip.AddrFrom16(b16).String(), masked6.Bits())
			if addr6, a6Err := netlink.ParseAddr(gw6Str); a6Err == nil {
				desiredAddr6 = addr6
			}
		}
	}
	if existingV6, v6Err := netlink.AddrList(link, syscall.AF_INET6); v6Err == nil {
		hasV6 := false
		for _, a6 := range existingV6 {
			if a6.IP != nil && a6.IP.IsLinkLocalUnicast() {
				continue
			}
			if desiredAddr6 != nil && a6.IPNet != nil && desiredAddr6.IPNet != nil && a6.IPNet.String() == desiredAddr6.IPNet.String() {
				hasV6 = true
			} else {
				_ = netlink.AddrDel(link, &a6)
			}
		}
		if desiredAddr6 != nil && !hasV6 {
			_ = netlink.AddrReplace(link, desiredAddr6)
		}
	}

	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("bring link %s UP: %w", spec.InterfaceName, err)
	}
	return nil
}

// syncWireGuardPeersDiff updates ONLY changed device attributes and added/modified/removed peers,
// preserving active WireGuard handshakes and zero packet loss for untouched online sessions.
func (d *Driver) syncWireGuardPeersDiff(spec *protocol.DesiredNetworkSpec) error {
	privKey, err := wgtypes.ParseKey(strings.TrimSpace(spec.ServerPrivateKey))
	if err != nil {
		return fmt.Errorf("parse server private key: %w", err)
	}

	currentDev, devErr := d.wgClient.Device(spec.InterfaceName)
	currentPeers := make(map[string]wgtypes.Peer)
	var cfg wgtypes.Config

	if devErr != nil || currentDev == nil {
		cfg.PrivateKey = &privKey
		port := spec.ListenPort
		cfg.ListenPort = &port
	} else {
		if currentDev.PrivateKey != privKey {
			cfg.PrivateKey = &privKey
		}
		if currentDev.ListenPort != spec.ListenPort {
			port := spec.ListenPort
			cfg.ListenPort = &port
		}
		for _, p := range currentDev.Peers {
			currentPeers[p.PublicKey.String()] = p
		}
	}

	desiredByPub := make(map[string]struct{}, len(spec.Peers))
	var peerConfigs []wgtypes.PeerConfig

	for _, dp := range spec.Peers {
		pubKey, parseErr := wgtypes.ParseKey(strings.TrimSpace(dp.PublicKey))
		if parseErr != nil {
			d.log.Warn("skipping peer with invalid public key", slog.String("peer_id", dp.PeerID))
			continue
		}
		pubStr := pubKey.String()
		desiredByPub[pubStr] = struct{}{}

		var desiredPSK wgtypes.Key
		hasPSK := false
		if strings.TrimSpace(dp.PresharedKey) != "" {
			if psk, pErr := wgtypes.ParseKey(strings.TrimSpace(dp.PresharedKey)); pErr == nil {
				desiredPSK = psk
				hasPSK = true
			}
		}

		allowedNets := make([]net.IPNet, 0, len(dp.AllowedIPs))
		for _, cidr := range dp.AllowedIPs {
			if _, ipNet, cErr := net.ParseCIDR(strings.TrimSpace(cidr)); cErr == nil && ipNet != nil {
				allowedNets = append(allowedNets, *ipNet)
			}
		}

		keepalive := time.Duration(dp.PersistentKeepalive) * time.Second

		if existing, exists := currentPeers[pubStr]; exists {
			if peerMatchesKernel(existing, desiredPSK, hasPSK, allowedNets, keepalive) {
				continue // Untouched peer — leave active handshake completely undisturbed!
			}
		} else {
			d.sessionMu.Lock()
			if d.addedPeers[spec.InterfaceName] == nil {
				d.addedPeers[spec.InterfaceName] = make(map[string]bool)
			}
			d.addedPeers[spec.InterfaceName][pubStr] = true
			d.sessionMu.Unlock()
		}

		pc := wgtypes.PeerConfig{
			PublicKey:                   pubKey,
			UpdateOnly:                  false,
			ReplaceAllowedIPs:           true,
			AllowedIPs:                  allowedNets,
			PersistentKeepaliveInterval: &keepalive,
		}
		if hasPSK {
			pc.PresharedKey = &desiredPSK
		} else {
			var zeroKey wgtypes.Key
			pc.PresharedKey = &zeroKey
		}
		peerConfigs = append(peerConfigs, pc)
	}

	// Remove peers no longer present in desired state (deleted, disabled, expired, or quota-exhausted)
	for pubStr, existing := range currentPeers {
		if _, stillWanted := desiredByPub[pubStr]; !stillWanted {
			peerConfigs = append(peerConfigs, wgtypes.PeerConfig{
				PublicKey: existing.PublicKey,
				Remove:    true,
			})
		}
	}

	if cfg.PrivateKey == nil && cfg.ListenPort == nil && len(peerConfigs) == 0 {
		return nil
	}
	cfg.Peers = peerConfigs
	if err := d.wgClient.ConfigureDevice(spec.InterfaceName, cfg); err != nil {
		return fmt.Errorf("wgctrl configure %s: %w", spec.InterfaceName, err)
	}
	return nil
}

func peerMatchesKernel(existing wgtypes.Peer, desiredPSK wgtypes.Key, hasPSK bool, desiredAllowed []net.IPNet, keepalive time.Duration) bool {
	var zeroKey wgtypes.Key
	if hasPSK {
		if existing.PresharedKey != desiredPSK {
			return false
		}
	} else if existing.PresharedKey != zeroKey {
		return false
	}

	if existing.PersistentKeepaliveInterval != keepalive {
		return false
	}
	if len(existing.AllowedIPs) != len(desiredAllowed) {
		return false
	}
	existingSet := make(map[string]struct{}, len(existing.AllowedIPs))
	for _, n := range existing.AllowedIPs {
		existingSet[n.String()] = struct{}{}
	}
	for _, n := range desiredAllowed {
		if _, ok := existingSet[n.String()]; !ok {
			return false
		}
	}
	return true
}

func (d *Driver) syncKernelRoutes(link netlink.Link, desiredRoutes []protocol.DesiredRouteSpec) error {
	existingRoutes, err := netlink.RouteList(link, syscall.AF_INET)
	if err != nil {
		return fmt.Errorf("list routes on %s: %w", link.Attrs().Name, err)
	}

	wanted := make(map[string]struct{}, len(desiredRoutes))
	for _, rt := range desiredRoutes {
		if rt.ViaPeerID == "" {
			// Direct gateway LAN route already exists on host physical NIC
			continue
		}
		_, dstNet, parseErr := net.ParseCIDR(strings.TrimSpace(rt.DestinationCIDR))
		if parseErr != nil || dstNet == nil {
			continue
		}
		wanted[dstNet.String()] = struct{}{}
		nlRoute := &netlink.Route{
			LinkIndex: link.Attrs().Index,
			Dst:       dstNet,
			Scope:     netlink.SCOPE_LINK,
		}
		if err := netlink.RouteReplace(nlRoute); err != nil {
			d.log.Warn("route replace warning", slog.String("cidr", dstNet.String()), slog.Any("error", err))
		}
	}

	// Clean up stale kernel routes previously routed through this WireGuard interface (skip connected subnet route Proto == Kernel)
	for _, er := range existingRoutes {
		if er.Dst == nil || er.Protocol == syscall.RTPROT_KERNEL {
			continue
		}
		if _, keep := wanted[er.Dst.String()]; !keep {
			_ = netlink.RouteDel(&er)
		}
	}
	return nil
}

func (d *Driver) syncTrafficControlQoS(ctx context.Context, ifaceName string, peers []protocol.DesiredPeerSpec) error {
	if d.runtimeCaps.QoSBackend == QoSModeDisabled {
		return nil
	}

	_ = clearRootAndIngressQdiscs(ctx, ifaceName)

	// 1. Egress Download Shaping (HTB + fq_codel on wg interface)
	if egressBatch := BuildEgressTCBatch(ifaceName, peers); egressBatch != "" {
		if err := runStdinCommand(ctx, "tc", []string{"-batch", "-"}, egressBatch); err != nil {
			return fmt.Errorf("apply egress tc batch on %s: %w", ifaceName, err)
		}
	}

	// 2. Ingress Upload Shaping (IFB HTB primary, Ingress Policing fallback)
	ifbName := IFBDeviceName(ifaceName)
	if d.runtimeCaps.QoSBackend == QoSModeHTBIFB {
		ifaceScript, ifbScript := BuildIngressIFBTCBatch(ifaceName, ifbName, peers)
		if ifaceScript == "" {
			if ifbLink, err := netlink.LinkByName(ifbName); err == nil && ifbLink != nil {
				_ = netlink.LinkDel(ifbLink)
			}
			return nil
		}
		if err := ensureIFBLinkUp(ifbName); err == nil {
			_ = clearRootAndIngressQdiscs(ctx, ifbName)
			if err1 := runStdinCommand(ctx, "tc", []string{"-batch", "-"}, ifbScript); err1 == nil {
				if err2 := runStdinCommand(ctx, "tc", []string{"-batch", "-"}, ifaceScript); err2 == nil {
					return nil
				}
			}
		}
		// Graceful runtime fallback to ingress policing if IFB failed inside restricted container namespace
		d.log.Warn("IFB shaping failed at runtime, falling back to tc ingress policing", slog.String("iface", ifaceName))
		if ifbLink, err := netlink.LinkByName(ifbName); err == nil && ifbLink != nil {
			_ = netlink.LinkDel(ifbLink)
		}
		_ = clearRootAndIngressQdiscs(ctx, ifaceName)
		if egressBatch := BuildEgressTCBatch(ifaceName, peers); egressBatch != "" {
			if err := runStdinCommand(ctx, "tc", []string{"-batch", "-"}, egressBatch); err != nil {
				return fmt.Errorf("re-apply egress tc batch on %s: %w", ifaceName, err)
			}
		}
	}

	if policeBatch := BuildIngressPoliceTCBatch(ifaceName, peers); policeBatch != "" {
		if err := runStdinCommand(ctx, "tc", []string{"-batch", "-"}, policeBatch); err != nil {
			return fmt.Errorf("apply ingress policing tc batch on %s: %w", ifaceName, err)
		}
	}
	return nil
}

func (d *Driver) applyNftablesAtomic(ctx context.Context, spec *protocol.DesiredNetworkSpec) error {
	script, err := BuildNftablesTransaction(spec)
	if err != nil {
		return err
	}
	if err := runStdinCommand(ctx, "nft", []string{"-f", "-"}, script); err != nil {
		return fmt.Errorf("apply atomic nftables ruleset for %s: %w", spec.InterfaceName, err)
	}
	return nil
}

func ensureIFBLinkUp(ifbName string) error {
	link, err := netlink.LinkByName(ifbName)
	if err != nil || link == nil {
		_ = exec.Command("modprobe", "ifb").Run()
		if addErr := netlink.LinkAdd(&netlink.Ifb{LinkAttrs: netlink.LinkAttrs{Name: ifbName}}); addErr != nil {
			return addErr
		}
		link, err = netlink.LinkByName(ifbName)
		if err != nil {
			return err
		}
	}
	return netlink.LinkSetUp(link)
}

func clearRootAndIngressQdiscs(ctx context.Context, dev string) error {
	_ = exec.CommandContext(ctx, "tc", "qdisc", "del", "dev", dev, "root").Run()
	_ = exec.CommandContext(ctx, "tc", "qdisc", "del", "dev", dev, "ingress").Run()
	return nil
}

func runStdinCommand(ctx context.Context, bin string, args []string, stdinText string) error {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = strings.NewReader(stdinText)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %v failed: %w (%s)", bin, args, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func probeLinuxCapabilities(preferUserspace bool, dryRun bool) protocol.NodeRuntimeCapabilities {
	caps := protocol.NodeRuntimeCapabilities{
		AgentVersion:     protocol.BuildVersion,
		OS:               runtime.GOOS,
		Arch:             runtime.GOARCH,
		KernelRelease:    readKernelRelease(),
		SupportedDrivers: []protocol.DriverType{protocol.DriverWireGuard},
		WGRuntimeBackend: "userspace_wireguard_go",
		QoSBackend:       QoSModeDisabled,
		NftablesReady:    false,
	}
	if dryRun {
		caps.WGRuntimeBackend = "dry_run_simulator"
		return caps
	}

	// Probe kernel WireGuard support via temporary probe link if allowed, or /sys/module/wireguard check
	if !preferUserspace {
		if _, err := os.Stat("/sys/module/wireguard"); err == nil {
			caps.WGRuntimeBackend = "kernel_netlink"
		} else {
			probeName := "nxw_probe0"
			if err := netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: probeName}}); err == nil {
				if l, lErr := netlink.LinkByName(probeName); lErr == nil && l != nil {
					_ = netlink.LinkDel(l)
				}
				caps.WGRuntimeBackend = "kernel_netlink"
			}
		}
	}

	// Probe `tc` & `ifb` availability
	if _, err := exec.LookPath("tc"); err == nil {
		caps.QoSBackend = QoSModeIngressPolice
		probeIFB := "nxw_ifb0"
		_ = exec.Command("modprobe", "ifb").Run()
		if err := netlink.LinkAdd(&netlink.Ifb{LinkAttrs: netlink.LinkAttrs{Name: probeIFB}}); err == nil {
			if l, lErr := netlink.LinkByName(probeIFB); lErr == nil && l != nil {
				_ = netlink.LinkDel(l)
			}
			caps.QoSBackend = QoSModeHTBIFB
		} else if _, statErr := os.Stat("/sys/module/ifb"); statErr == nil {
			caps.QoSBackend = QoSModeHTBIFB
		}
	}

	// Probe `nft` availability and NET_ADMIN table permission
	if _, err := exec.LookPath("nft"); err == nil {
		if exec.Command("nft", "list", "tables").Run() == nil {
			caps.NftablesReady = true
		}
	}

	return caps
}

func readKernelRelease() string {
	var uts syscall.Utsname
	if err := syscall.Uname(&uts); err != nil {
		return "linux"
	}
	buf := make([]byte, 0, len(uts.Release))
	for _, c := range uts.Release {
		if c == 0 {
			break
		}
		buf = append(buf, byte(c))
	}
	return string(buf)
}
