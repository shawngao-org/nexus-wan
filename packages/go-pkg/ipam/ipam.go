package ipam

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"

	"github.com/nexuswan/nexuswan/packages/go-pkg/apperr"
)

const (
	MinTCClassMinor = 10
	MaxTCClassMinor = 65530
)

// ValidateCIDRv4 parses and normalizes an IPv4 subnet CIDR (must be between /16 and /30).
func ValidateCIDRv4(cidr string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil || !prefix.Addr().Is4() {
		return netip.Prefix{}, apperr.BadRequest(fmt.Sprintf("无效的 IPv4 CIDR 网段: %s", cidr))
	}
	masked := prefix.Masked()
	bits := masked.Bits()
	if bits < 16 || bits > 30 {
		return netip.Prefix{}, apperr.BadRequest("IPv4 组网网段掩码长度需在 /16 到 /30 之间")
	}
	return masked, nil
}

// ValidateOptionalCIDRv6 validates an optional IPv6 subnet CIDR when non-empty.
func ValidateOptionalCIDRv6(cidr string) (string, error) {
	trimmed := strings.TrimSpace(cidr)
	if trimmed == "" {
		return "", nil
	}
	prefix, err := netip.ParsePrefix(trimmed)
	if err != nil || !prefix.Addr().Is6() || prefix.Addr().Is4In6() {
		return "", apperr.BadRequest(fmt.Sprintf("无效的纯 IPv6 CIDR 网段: %s", cidr))
	}
	if prefix.Bits() < 48 || prefix.Bits() > 120 {
		return "", apperr.BadRequest("IPv6 组网网段掩码长度需在 /48 到 /120 之间")
	}
	return prefix.Masked().String(), nil
}

// ValidateRoutableSubnetCIDR validates a user-configured IPv4 subnet route (or 0.0.0.0/0 exit node),
// rejecting loopback (127.0.0.0/8), link-local/IMDS (169.254.0.0/16), multicast (224.0.0.0/4),
// broadcast (255.255.255.255/32), and non-default prefixes that overlap the network's own overlay CIDR.
func ValidateRoutableSubnetCIDR(cidr string, overlayCIDRv4 string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil || !prefix.Addr().Is4() {
		return netip.Prefix{}, apperr.BadRequest(fmt.Sprintf("无效的 IPv4 路由网段 CIDR: %s", cidr))
	}
	masked := prefix.Masked()
	addr := masked.Addr()

	// Allow explicit 0.0.0.0/0 full-tunnel Exit Node route
	if masked.Bits() == 0 {
		if !addr.IsUnspecified() {
			return netip.Prefix{}, apperr.BadRequest("全流量出口路由必须写为 0.0.0.0/0")
		}
		return masked, nil
	}

	if addr.IsLoopback() || netip.MustParsePrefix("127.0.0.0/8").Overlaps(masked) {
		return netip.Prefix{}, apperr.BadRequest("禁止将本地回环网段 (127.0.0.0/8) 配置为子网路由")
	}
	if addr.IsLinkLocalUnicast() || netip.MustParsePrefix("169.254.0.0/16").Overlaps(masked) {
		return netip.Prefix{}, apperr.BadRequest("禁止将链路本地/云元数据网段 (169.254.0.0/16) 配置为子网路由")
	}
	if addr.IsMulticast() || netip.MustParsePrefix("224.0.0.0/4").Overlaps(masked) {
		return netip.Prefix{}, apperr.BadRequest("禁止将组播网段 (224.0.0.0/4) 配置为子网路由")
	}
	if addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return netip.Prefix{}, apperr.BadRequest("禁止将受限广播地址配置为子网路由")
	}
	if overlayPfx, ovErr := netip.ParsePrefix(strings.TrimSpace(overlayCIDRv4)); ovErr == nil {
		if overlayPfx.Masked().Overlaps(masked) {
			return netip.Prefix{}, apperr.BadRequest(fmt.Sprintf("子网路由 (%s) 不能与当前虚拟专网网段 (%s) 重叠", masked.String(), overlayPfx.Masked().String()))
		}
	}
	return masked, nil
}

// GatewayIPv4 returns the first usable host address in the subnet (e.g. 10.100.0.1 for 10.100.0.0/24).
func GatewayIPv4(cidr string) (string, int, error) {
	prefix, err := ValidateCIDRv4(cidr)
	if err != nil {
		return "", 0, err
	}
	baseInt := ipv4ToUint32(prefix.Addr())
	gwAddr := uint32ToIPv4(baseInt + 1)
	return gwAddr.String(), prefix.Bits(), nil
}

// AllocateIPv4 selects a free IPv4 host address within cidr, skipping network (.0), gateway (.1), and broadcast addresses.
// If requestedIP is provided, it validates that requestedIP belongs to cidr and is currently unused.
func AllocateIPv4(cidr string, usedIPs []string, requestedIP string) (string, error) {
	prefix, err := ValidateCIDRv4(cidr)
	if err != nil {
		return "", err
	}

	netStart := ipv4ToUint32(prefix.Addr())
	hostBits := 32 - prefix.Bits()
	totalAddrs := uint32(1) << hostBits
	gateway := netStart + 1
	broadcast := netStart + totalAddrs - 1

	usedSet := make(map[uint32]struct{}, len(usedIPs)+2)
	usedSet[netStart] = struct{}{}
	usedSet[gateway] = struct{}{}
	usedSet[broadcast] = struct{}{}

	for _, raw := range usedIPs {
		ipStr := stripCIDRSuffix(raw)
		if addr, parseErr := netip.ParseAddr(ipStr); parseErr == nil && addr.Is4() {
			usedSet[ipv4ToUint32(addr)] = struct{}{}
		}
	}

	if trimmedReq := strings.TrimSpace(requestedIP); trimmedReq != "" {
		reqAddr, parseErr := netip.ParseAddr(stripCIDRSuffix(trimmedReq))
		if parseErr != nil || !reqAddr.Is4() {
			return "", apperr.BadRequest(fmt.Sprintf("无效的指定 IPv4 地址: %s", requestedIP))
		}
		if !prefix.Contains(reqAddr) {
			return "", apperr.BadRequest(fmt.Sprintf("指定 IP %s 不属于网络网段 %s", reqAddr.String(), prefix.String()))
		}
		reqInt := ipv4ToUint32(reqAddr)
		if reqInt == netStart || reqInt == gateway || reqInt == broadcast {
			return "", apperr.BadRequest("不能分配网络地址、网关地址或广播地址给终端设备")
		}
		if _, taken := usedSet[reqInt]; taken {
			return "", apperr.Conflict(fmt.Sprintf("IP 地址 %s 已被其他设备占用", reqAddr.String()))
		}
		return reqAddr.String(), nil
	}

	for candidate := netStart + 2; candidate < broadcast; candidate++ {
		if _, taken := usedSet[candidate]; !taken {
			return uint32ToIPv4(candidate).String(), nil
		}
	}

	return "", apperr.IPAMPoolExhausted(prefix.String())
}

// AllocateTCClassMinor assigns a unique Linux tc HTB class minor ID in [10..65530].
func AllocateTCClassMinor(usedMinors []int) (int, error) {
	used := make(map[int]struct{}, len(usedMinors))
	for _, m := range usedMinors {
		used[m] = struct{}{}
	}
	for id := MinTCClassMinor; id <= MaxTCClassMinor; id++ {
		if _, exists := used[id]; !exists {
			return id, nil
		}
	}
	return 0, apperr.Conflict("当前网络限速队列编号已耗尽")
}

func stripCIDRSuffix(ipOrCIDR string) string {
	if idx := strings.IndexByte(ipOrCIDR, '/'); idx != -1 {
		return ipOrCIDR[:idx]
	}
	return ipOrCIDR
}

func ipv4ToUint32(addr netip.Addr) uint32 {
	b := addr.As4()
	return binary.BigEndian.Uint32(b[:])
}

func uint32ToIPv4(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}
