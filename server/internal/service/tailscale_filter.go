package service

import (
	"encoding/binary"
	"math/bits"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/nexuswan/nexuswan/packages/go-pkg/protocol"
	"github.com/nexuswan/nexuswan/server/internal/model"
	"tailscale.com/tailcfg"
)

const (
	ipProtoICMPv4 = 1
	ipProtoTCP    = 6
	ipProtoUDP    = 17
)

type portSpan struct {
	first uint16
	last  uint16
}

type ipv4Span struct {
	lo uint32
	hi uint32
}

// compileTailscalePacketFilter translates NexusWAN's IsolationMode ("mesh" vs "isolated") and
// priority-ordered allow/drop FirewallRules into exact per-node Tailscale PacketFilter rules.
//
// To guarantee higher-priority DROP rules (e.g. a /32 peer drop or 10.0.0.0/8 private LAN drop)
// are never bypassed by coarser lower-priority ALLOW rules (e.g. /24 subnet or 0.0.0.0/0 exit node),
// source and destination IPv4 spaces are partitioned into elementary non-overlapping [lo, hi] spans
// split across all rule CIDR boundaries before rule evaluation, and adjacent allowed spans are
// re-merged into minimal canonical CIDRs.
func compileTailscalePacketFilter(
	netModel *model.Network,
	selfPeer *model.Peer,
	selfPrimaryRoutes []netip.Prefix,
	hasExitNodeRoute bool,
	activePeers []model.Peer,
	compiledRules []protocol.DesiredFirewallRuleSpec,
) []tailcfg.FilterRule {
	selfLoopIP := selfPeer.AssignedIPv4 + "/32"
	// Always keep a non-empty baseline self-loop rule so json.Marshal never omits MapResponse.PacketFilter
	// due to tailcfg's `json:",omitempty"` slice tag when blocking peer-to-peer traffic.
	baseline := tailcfg.FilterRule{
		SrcIPs: []string{selfLoopIP},
		DstPorts: []tailcfg.NetPortRange{
			{IP: selfLoopIP, Ports: tailcfg.PortRangeAny},
		},
	}

	isDefaultAllow := netModel.IsolationMode != model.IsolationIsolated

	// Fast path when no custom firewall rules are configured on the network.
	if len(compiledRules) == 0 {
		if isDefaultAllow {
			return []tailcfg.FilterRule{
				{
					SrcIPs: []string{"*"},
					DstPorts: []tailcfg.NetPortRange{
						{IP: "*", Ports: tailcfg.PortRangeAny},
					},
				},
			}
		}
		out := []tailcfg.FilterRule{baseline}
		for _, rt := range selfPrimaryRoutes {
			out = append(out, tailcfg.FilterRule{
				SrcIPs: []string{"*"},
				DstPorts: []tailcfg.NetPortRange{
					{IP: rt.Masked().String(), Ports: tailcfg.PortRangeAny},
				},
			})
		}
		return out
	}

	rules := append([]protocol.DesiredFirewallRuleSpec(nil), compiledRules...)
	sort.SliceStable(rules, func(i, j int) bool {
		return rules[i].Priority < rules[j].Priority
	})

	// 1. Build base source IPv4 spans (all sibling active peers + explicit allow rule source CIDRs)
	var baseSrcSpans []ipv4Span
	var srcSplitSpans []ipv4Span
	for i := range activePeers {
		p := &activePeers[i]
		if p.ID == selfPeer.ID {
			continue
		}
		if addr, err := netip.ParseAddr(p.AssignedIPv4); err == nil && addr.Is4() {
			u := addr4ToU32(addr)
			sp := ipv4Span{lo: u, hi: u}
			baseSrcSpans = append(baseSrcSpans, sp)
			srcSplitSpans = append(srcSplitSpans, sp)
		}
	}
	for _, r := range rules {
		for _, raw := range r.SrcCIDRs {
			if sp, ok := parseRuleCIDRToSpan(raw); ok {
				srcSplitSpans = append(srcSplitSpans, sp)
				if r.Action == "allow" && !(sp.lo == 0 && sp.hi == 0xffffffff) {
					baseSrcSpans = append(baseSrcSpans, sp)
				}
			}
		}
	}
	elemSrcs := partitionUnionIntoElementarySpans(baseSrcSpans, srcSplitSpans)

	// 2. Build base destination IPv4 spans owned/routed by selfPeer
	var baseDstSpans []ipv4Span
	var dstSplitSpans []ipv4Span
	if selfAddr, err := netip.ParseAddr(selfPeer.AssignedIPv4); err == nil && selfAddr.Is4() {
		u := addr4ToU32(selfAddr)
		sp := ipv4Span{lo: u, hi: u}
		baseDstSpans = append(baseDstSpans, sp)
		dstSplitSpans = append(dstSplitSpans, sp)
	}
	for _, rt := range selfPrimaryRoutes {
		if rt.Addr().Is4() {
			sp := prefix4ToSpan(rt.Masked())
			baseDstSpans = append(baseDstSpans, sp)
			dstSplitSpans = append(dstSplitSpans, sp)
		}
	}
	if hasExitNodeRoute {
		baseDstSpans = append(baseDstSpans, ipv4Span{lo: 0, hi: 0xffffffff})
	}
	for _, r := range rules {
		for _, raw := range r.DstCIDRs {
			if sp, ok := parseRuleCIDRToSpan(raw); ok {
				dstSplitSpans = append(dstSplitSpans, sp)
			}
		}
	}
	elemDsts := partitionUnionIntoElementarySpans(baseDstSpans, dstSplitSpans)

	type dstGrantKey struct {
		proto int
		first uint16
		last  uint16
		srcs  string // canonical comma-joined SrcIPs
	}
	// First collect allowed elementary source spans per (elemDstIdx, proto, portSpan)
	type perDstProtoPort struct {
		dstIdx int
		proto  int
		first  uint16
		last   uint16
	}
	allowedSrcsByDst := make(map[perDstProtoPort][]ipv4Span)
	var perDstOrder []perDstProtoPort

	recordAllowedSrc := func(dstIdx int, proto int, first, last uint16, srcSpan ipv4Span) {
		k := perDstProtoPort{dstIdx: dstIdx, proto: proto, first: first, last: last}
		if _, exists := allowedSrcsByDst[k]; !exists {
			perDstOrder = append(perDstOrder, k)
		}
		allowedSrcsByDst[k] = append(allowedSrcsByDst[k], srcSpan)
	}

	for dstIdx, dstSp := range elemDsts {
		for _, srcSp := range elemSrcs {
			if evalICMPAllowSpan(srcSp, dstSp, rules, isDefaultAllow) {
				recordAllowedSrc(dstIdx, ipProtoICMPv4, 0, 65535, srcSp)
			}
			for _, sp := range evalPortProtoAllowSpan(srcSp, dstSp, "tcp", rules, isDefaultAllow) {
				recordAllowedSrc(dstIdx, ipProtoTCP, sp.first, sp.last, srcSp)
			}
			for _, sp := range evalPortProtoAllowSpan(srcSp, dstSp, "udp", rules, isDefaultAllow) {
				recordAllowedSrc(dstIdx, ipProtoUDP, sp.first, sp.last, srcSp)
			}
		}
	}

	// Merge adjacent allowed destination spans that share the exact same (proto, portSpan, mergedSrcCIDRs)
	dstSpansByGroup := make(map[dstGrantKey][]ipv4Span)
	srcListByGroup := make(map[dstGrantKey][]string)
	var groupOrder []dstGrantKey

	for _, item := range perDstOrder {
		srcCIDRs := spansToCanonicalCIDRStrings(mergeIPv4Spans(allowedSrcsByDst[item]), false)
		if len(srcCIDRs) == 0 {
			continue
		}
		gk := dstGrantKey{
			proto: item.proto,
			first: item.first,
			last:  item.last,
			srcs:  strings.Join(srcCIDRs, ","),
		}
		if _, exists := dstSpansByGroup[gk]; !exists {
			groupOrder = append(groupOrder, gk)
			srcListByGroup[gk] = srcCIDRs
		}
		dstSpansByGroup[gk] = append(dstSpansByGroup[gk], elemDsts[item.dstIdx])
	}

	out := make([]tailcfg.FilterRule, 0, len(groupOrder)+1)
	out = append(out, baseline)
	for _, gk := range groupOrder {
		dstCIDRs := spansToCanonicalCIDRStrings(mergeIPv4Spans(dstSpansByGroup[gk]), true)
		if len(dstCIDRs) == 0 {
			continue
		}
		dstPorts := make([]tailcfg.NetPortRange, 0, len(dstCIDRs))
		for _, dStr := range dstCIDRs {
			dstPorts = append(dstPorts, tailcfg.NetPortRange{
				IP: dStr,
				Ports: tailcfg.PortRange{
					First: gk.first,
					Last:  gk.last,
				},
			})
		}
		out = append(out, tailcfg.FilterRule{
			SrcIPs:   srcListByGroup[gk],
			IPProto:  []int{gk.proto},
			DstPorts: dstPorts,
		})
	}
	return out
}

func evalICMPAllowSpan(src, dst ipv4Span, rules []protocol.DesiredFirewallRuleSpec, defaultAllow bool) bool {
	for _, r := range rules {
		if r.Protocol != "all" && r.Protocol != "icmp" {
			continue
		}
		// A rule with an explicit L4 port range applies only to TCP/UDP, never ICMP
		if pr := strings.TrimSpace(r.PortRange); pr != "" && pr != "*" {
			continue
		}
		if !spanMatchesRuleList(src, r.SrcCIDRs) || !spanMatchesRuleList(dst, r.DstCIDRs) {
			continue
		}
		return r.Action == "allow"
	}
	return defaultAllow
}

func evalPortProtoAllowSpan(src, dst ipv4Span, protoName string, rules []protocol.DesiredFirewallRuleSpec, defaultAllow bool) []portSpan {
	uncovered := []portSpan{{first: 0, last: 65535}}
	var allowed []portSpan

	for _, r := range rules {
		if len(uncovered) == 0 {
			break
		}
		if r.Protocol != "all" && r.Protocol != protoName {
			continue
		}
		if !spanMatchesRuleList(src, r.SrcCIDRs) || !spanMatchesRuleList(dst, r.DstCIDRs) {
			continue
		}
		targetSpan, ok := parseFirewallPortSpan(r.PortRange)
		if !ok {
			continue
		}

		var nextUncovered []portSpan
		for _, cur := range uncovered {
			inter, hasInter := intersectPortSpan(cur, targetSpan)
			if !hasInter {
				nextUncovered = append(nextUncovered, cur)
				continue
			}
			if r.Action == "allow" {
				allowed = append(allowed, inter)
			}
			if cur.first < inter.first {
				nextUncovered = append(nextUncovered, portSpan{first: cur.first, last: inter.first - 1})
			}
			if cur.last > inter.last {
				nextUncovered = append(nextUncovered, portSpan{first: inter.last + 1, last: cur.last})
			}
		}
		uncovered = nextUncovered
	}

	if defaultAllow && len(uncovered) > 0 {
		allowed = append(allowed, uncovered...)
	}
	return mergePortSpans(allowed)
}

// spanMatchesRuleList checks whether an elementary span (already split on all rule boundaries)
// falls inside any CIDR in ruleCIDRs.
func spanMatchesRuleList(candidate ipv4Span, ruleCIDRs []string) bool {
	for _, raw := range ruleCIDRs {
		if sp, ok := parseRuleCIDRToSpan(raw); ok {
			if sp.lo <= candidate.lo && candidate.hi <= sp.hi {
				return true
			}
		}
	}
	return false
}

func parseRuleCIDRToSpan(raw string) (ipv4Span, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "*" || trimmed == "0.0.0.0/0" {
		return ipv4Span{lo: 0, hi: 0xffffffff}, true
	}
	if pfx, err := netip.ParsePrefix(trimmed); err == nil && pfx.Addr().Is4() {
		return prefix4ToSpan(pfx.Masked()), true
	}
	if addr, err := netip.ParseAddr(trimmed); err == nil && addr.Is4() {
		u := addr4ToU32(addr)
		return ipv4Span{lo: u, hi: u}, true
	}
	return ipv4Span{}, false
}

func addr4ToU32(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

func prefix4ToSpan(pfx netip.Prefix) ipv4Span {
	masked := pfx.Masked()
	b := masked.Bits()
	if b <= 0 {
		return ipv4Span{lo: 0, hi: 0xffffffff}
	}
	lo := addr4ToU32(masked.Addr())
	hostMask := uint32((uint64(1) << (32 - b)) - 1)
	return ipv4Span{lo: lo, hi: lo | hostMask}
}

func mergeIPv4Spans(spans []ipv4Span) []ipv4Span {
	if len(spans) <= 1 {
		return append([]ipv4Span(nil), spans...)
	}
	sorted := append([]ipv4Span(nil), spans...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].lo == sorted[j].lo {
			return sorted[i].hi < sorted[j].hi
		}
		return sorted[i].lo < sorted[j].lo
	})
	out := []ipv4Span{sorted[0]}
	for _, cur := range sorted[1:] {
		last := &out[len(out)-1]
		if uint64(cur.lo) <= uint64(last.hi)+1 {
			if cur.hi > last.hi {
				last.hi = cur.hi
			}
		} else {
			out = append(out, cur)
		}
	}
	return out
}

// partitionUnionIntoElementarySpans takes the union of baseSpans and splits it at every boundary
// of splitSpans so each resulting span is atomic with respect to every firewall rule CIDR.
func partitionUnionIntoElementarySpans(baseSpans []ipv4Span, splitSpans []ipv4Span) []ipv4Span {
	mergedBase := mergeIPv4Spans(baseSpans)
	if len(mergedBase) == 0 {
		return nil
	}

	boundsSet := make(map[uint64]struct{}, (len(mergedBase)+len(splitSpans))*2)
	for _, sp := range mergedBase {
		boundsSet[uint64(sp.lo)] = struct{}{}
		boundsSet[uint64(sp.hi)+1] = struct{}{}
	}
	for _, sp := range splitSpans {
		boundsSet[uint64(sp.lo)] = struct{}{}
		boundsSet[uint64(sp.hi)+1] = struct{}{}
	}

	bounds := make([]uint64, 0, len(boundsSet))
	for b := range boundsSet {
		bounds = append(bounds, b)
	}
	sort.Slice(bounds, func(i, j int) bool { return bounds[i] < bounds[j] })

	var out []ipv4Span
	baseIdx := 0
	for i := 0; i+1 < len(bounds); i++ {
		segLo := bounds[i]
		segHi := bounds[i+1] - 1
		if segLo > segHi || segHi > 0xffffffff {
			continue
		}
		for baseIdx < len(mergedBase) && uint64(mergedBase[baseIdx].hi) < segLo {
			baseIdx++
		}
		if baseIdx < len(mergedBase) && uint64(mergedBase[baseIdx].lo) <= segLo && segHi <= uint64(mergedBase[baseIdx].hi) {
			out = append(out, ipv4Span{lo: uint32(segLo), hi: uint32(segHi)})
		}
	}
	return out
}

func spansToCanonicalCIDRStrings(spans []ipv4Span, useStarForAll bool) []string {
	var out []string
	for _, sp := range spans {
		if useStarForAll && sp.lo == 0 && sp.hi == 0xffffffff {
			out = append(out, "*")
			continue
		}
		for _, pfx := range ipv4SpanToPrefixes(sp.lo, sp.hi) {
			if useStarForAll && pfx.Bits() == 0 {
				out = append(out, "*")
			} else {
				out = append(out, pfx.String())
			}
		}
	}
	return dedupStrings(out)
}

func ipv4SpanToPrefixes(lo, hi uint32) []netip.Prefix {
	var out []netip.Prefix
	cur := lo
	for cur <= hi {
		maxAlignBits := 32
		if cur != 0 {
			maxAlignBits = bits.TrailingZeros32(cur)
		}
		rem := uint64(hi) - uint64(cur) + 1
		maxSizeBits := bits.Len64(rem) - 1
		hostBits := maxAlignBits
		if maxSizeBits < hostBits {
			hostBits = maxSizeBits
		}
		pfxLen := 32 - hostBits
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], cur)
		out = append(out, netip.PrefixFrom(netip.AddrFrom4(b), pfxLen))
		step := uint64(1) << hostBits
		if uint64(cur)+step > 0xffffffff {
			break
		}
		cur += uint32(step)
	}
	return out
}

func parseFirewallPortSpan(raw string) (portSpan, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "*" {
		return portSpan{first: 0, last: 65535}, true
	}
	if strings.Contains(s, "-") {
		parts := strings.SplitN(s, "-", 2)
		lo, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		hi, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
			return portSpan{}, false
		}
		return portSpan{first: uint16(lo), last: uint16(hi)}, true
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return portSpan{}, false
	}
	return portSpan{first: uint16(p), last: uint16(p)}, true
}

func intersectPortSpan(a, b portSpan) (portSpan, bool) {
	lo := a.first
	if b.first > lo {
		lo = b.first
	}
	hi := a.last
	if b.last < hi {
		hi = b.last
	}
	if lo > hi {
		return portSpan{}, false
	}
	return portSpan{first: lo, last: hi}, true
}

func mergePortSpans(spans []portSpan) []portSpan {
	if len(spans) <= 1 {
		return spans
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].first == spans[j].first {
			return spans[i].last < spans[j].last
		}
		return spans[i].first < spans[j].first
	})
	out := []portSpan{spans[0]}
	for _, cur := range spans[1:] {
		last := &out[len(out)-1]
		if uint32(cur.first) <= uint32(last.last)+1 {
			if cur.last > last.last {
				last.last = cur.last
			}
		} else {
			out = append(out, cur)
		}
	}
	return out
}

func dedupStrings(in []string) []string {
	if len(in) <= 1 {
		return in
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}
