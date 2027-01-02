package wireguard

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"

	"github.com/nexuswan/nexuswan/packages/go-pkg/ipam"
	"github.com/nexuswan/nexuswan/packages/go-pkg/protocol"
)

const (
	QoSModeHTBIFB        = "tc_htb_ifb"
	QoSModeIngressPolice = "tc_ingress_police"
	QoSModeDisabled      = "disabled"

	maxLinuxIfNameLen = 15
	unlimitedCeiling  = "10gbit"
)

// IFBDeviceName returns a deterministic IFB interface name guaranteed to satisfy Linux IFNAMSIZ (<= 15 chars).
func IFBDeviceName(ifaceName string) string {
	candidate := "ifb_" + strings.TrimSpace(ifaceName)
	if len(candidate) <= maxLinuxIfNameLen {
		return candidate
	}
	sum := sha256.Sum256([]byte(ifaceName))
	return "ifb_" + hex.EncodeToString(sum[:])[:10] // 14 chars
}

// BuildEgressTCBatch generates `tc -batch -` commands shaping packets leaving `iface` toward peers (Client Download).
func BuildEgressTCBatch(iface string, peers []protocol.DesiredPeerSpec) string {
	if ValidateInterfaceName(iface) != nil {
		return ""
	}
	seenMinors := make(map[int]struct{}, len(peers))
	var throttled []protocol.DesiredPeerSpec
	for _, p := range peers {
		if p.EffectiveRateDnKbps > 0 && isValidIPv4(p.AssignedIPv4) && isSafeMinor(p.TCClassMinor) {
			if _, dup := seenMinors[p.TCClassMinor]; dup {
				continue
			}
			seenMinors[p.TCClassMinor] = struct{}{}
			throttled = append(throttled, p)
		}
	}
	if len(throttled) == 0 {
		return ""
	}

	var b strings.Builder
	fmt.Fprintf(&b, "qdisc add dev %s root handle 1: htb default 2 r2q 100\n", iface)
	fmt.Fprintf(&b, "class add dev %s parent 1: classid 1:1 htb rate %s ceil %s\n", iface, unlimitedCeiling, unlimitedCeiling)
	fmt.Fprintf(&b, "class add dev %s parent 1:1 classid 1:2 htb rate %s ceil %s\n", iface, unlimitedCeiling, unlimitedCeiling)
	fmt.Fprintf(&b, "qdisc add dev %s parent 1:2 handle 2: fq_codel\n", iface)

	for _, p := range throttled {
		hexMinor := fmt.Sprintf("%x", p.TCClassMinor)
		fmt.Fprintf(&b, "class add dev %s parent 1:1 classid 1:%s htb rate %dkbit ceil %dkbit\n",
			iface, hexMinor, p.EffectiveRateDnKbps, p.EffectiveRateDnKbps)
		fmt.Fprintf(&b, "qdisc add dev %s parent 1:%s handle %s: fq_codel\n", iface, hexMinor, hexMinor)
		fmt.Fprintf(&b, "filter add dev %s parent 1: protocol ip prio 10 u32 match ip dst %s/32 flowid 1:%s\n",
			iface, p.AssignedIPv4, hexMinor)
	}
	return b.String()
}

// BuildIngressIFBTCBatch shapes packets arriving on `iface` from peers (Client Upload) via IFB mirred redirection + HTB.
func BuildIngressIFBTCBatch(iface string, ifbDev string, peers []protocol.DesiredPeerSpec) (ifaceScript string, ifbScript string) {
	if ValidateInterfaceName(iface) != nil || ValidateInterfaceName(ifbDev) != nil {
		return "", ""
	}
	seenMinors := make(map[int]struct{}, len(peers))
	var throttled []protocol.DesiredPeerSpec
	for _, p := range peers {
		if p.EffectiveRateUpKbps > 0 && isValidIPv4(p.AssignedIPv4) && isSafeMinor(p.TCClassMinor) {
			if _, dup := seenMinors[p.TCClassMinor]; dup {
				continue
			}
			seenMinors[p.TCClassMinor] = struct{}{}
			throttled = append(throttled, p)
		}
	}
	if len(throttled) == 0 {
		return "", ""
	}

	var ib strings.Builder
	fmt.Fprintf(&ib, "qdisc add dev %s handle ffff: ingress\n", iface)
	fmt.Fprintf(&ib, "filter add dev %s parent ffff: protocol ip prio 10 u32 match u32 0 0 action mirred egress redirect dev %s\n", iface, ifbDev)

	var fb strings.Builder
	fmt.Fprintf(&fb, "qdisc add dev %s root handle 1: htb default 2 r2q 100\n", ifbDev)
	fmt.Fprintf(&fb, "class add dev %s parent 1: classid 1:1 htb rate %s ceil %s\n", ifbDev, unlimitedCeiling, unlimitedCeiling)
	fmt.Fprintf(&fb, "class add dev %s parent 1:1 classid 1:2 htb rate %s ceil %s\n", ifbDev, unlimitedCeiling, unlimitedCeiling)
	fmt.Fprintf(&fb, "qdisc add dev %s parent 1:2 handle 2: fq_codel\n", ifbDev)

	for _, p := range throttled {
		hexMinor := fmt.Sprintf("%x", p.TCClassMinor)
		fmt.Fprintf(&fb, "class add dev %s parent 1:1 classid 1:%s htb rate %dkbit ceil %dkbit\n",
			ifbDev, hexMinor, p.EffectiveRateUpKbps, p.EffectiveRateUpKbps)
		fmt.Fprintf(&fb, "qdisc add dev %s parent 1:%s handle %s: fq_codel\n", ifbDev, hexMinor, hexMinor)
		fmt.Fprintf(&fb, "filter add dev %s parent 1: protocol ip prio 10 u32 match ip src %s/32 flowid 1:%s\n",
			ifbDev, p.AssignedIPv4, hexMinor)
	}
	return ib.String(), fb.String()
}

// BuildIngressPoliceTCBatch provides fallback upload policing when the container host kernel lacks the `ifb` module.
func BuildIngressPoliceTCBatch(iface string, peers []protocol.DesiredPeerSpec) string {
	if ValidateInterfaceName(iface) != nil {
		return ""
	}
	var throttled []protocol.DesiredPeerSpec
	for _, p := range peers {
		if p.EffectiveRateUpKbps > 0 && isValidIPv4(p.AssignedIPv4) {
			throttled = append(throttled, p)
		}
	}
	if len(throttled) == 0 {
		return ""
	}

	var b strings.Builder
	fmt.Fprintf(&b, "qdisc add dev %s handle ffff: ingress\n", iface)
	for _, p := range throttled {
		// ~500ms burst window in KiB prevents premature TCP congestion window collapse under policing
		burstKB := p.EffectiveRateUpKbps / 16
		if burstKB < 64 {
			burstKB = 64
		}
		fmt.Fprintf(&b, "filter add dev %s parent ffff: protocol ip prio 10 u32 match ip src %s/32 police rate %dkbit burst %dk drop flowid :1\n",
			iface, p.AssignedIPv4, p.EffectiveRateUpKbps, burstKB)
	}
	return b.String()
}

func isValidIPv4(ip string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	return err == nil && addr.Is4()
}

func isSafeMinor(minor int) bool {
	return minor >= ipam.MinTCClassMinor && minor <= ipam.MaxTCClassMinor
}
