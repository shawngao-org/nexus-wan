package service

import (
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

// compileTailscalePacketFilter translates NexusWAN's IsolationMode ("mesh" vs "isolated") and
// priority-ordered allow/drop FirewallRules into exact per-node Tailscale PacketFilter rules.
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
		// In client-isolated mode, still allow peers to reach explicitly enabled subnet routes or exit-node via selfPeer,
		// while blocking direct peer-to-peer access to selfPeer's virtual IP.
		if hasExitNodeRoute {
			// Allow transit traffic except to selfPeer's own virtual IP by permitting non-virtual subnets if needed;
			// for strict isolation without rules, only explicit PrimaryRoutes are opened automatically.
		}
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

	// Build candidate source IPv4 prefixes (all active peers + explicit rule source CIDRs).
	srcSet := make(map[netip.Prefix]struct{})
	for i := range activePeers {
		p := &activePeers[i]
		if p.ID == selfPeer.ID {
			continue
		}
		if addr, err := netip.ParseAddr(p.AssignedIPv4); err == nil && addr.Is4() {
			srcSet[netip.PrefixFrom(addr, 32)] = struct{}{}
		}
	}
	for _, r := range rules {
		if r.Action == "allow" {
			for _, raw := range r.SrcCIDRs {
				if pfx, err := netip.ParsePrefix(raw); err == nil && pfx.Addr().Is4() && pfx.Bits() > 0 {
					srcSet[pfx.Masked()] = struct{}{}
				}
			}
		}
	}

	// Build candidate destination IPv4 prefixes owned/routed by selfPeer.
	dstSet := make(map[netip.Prefix]struct{})
	if selfAddr, err := netip.ParseAddr(selfPeer.AssignedIPv4); err == nil && selfAddr.Is4() {
		dstSet[netip.PrefixFrom(selfAddr, 32)] = struct{}{}
	}
	for _, rt := range selfPrimaryRoutes {
		if rt.Addr().Is4() {
			dstSet[rt.Masked()] = struct{}{}
		}
	}
	if hasExitNodeRoute {
		dstSet[netip.MustParsePrefix("0.0.0.0/0")] = struct{}{}
		for _, r := range rules {
			for _, raw := range r.DstCIDRs {
				if pfx, err := netip.ParsePrefix(raw); err == nil && pfx.Addr().Is4() {
					dstSet[pfx.Masked()] = struct{}{}
				}
			}
		}
	}

	srcs := make([]netip.Prefix, 0, len(srcSet))
	for s := range srcSet {
		srcs = append(srcs, s)
	}
	sort.Slice(srcs, func(i, j int) bool { return srcs[i].String() < srcs[j].String() })

	dsts := make([]netip.Prefix, 0, len(dstSet))
	for d := range dstSet {
		dsts = append(dsts, d)
	}
	sort.Slice(dsts, func(i, j int) bool { return dsts[i].String() < dsts[j].String() })

	type grantKey struct {
		dst   string
		proto int
		first uint16
		last  uint16
	}
	grantSrcs := make(map[grantKey][]string)
	var grantOrder []grantKey

	addGrant := func(src string, dst string, proto int, first, last uint16) {
		k := grantKey{dst: dst, proto: proto, first: first, last: last}
		if _, exists := grantSrcs[k]; !exists {
			grantOrder = append(grantOrder, k)
		}
		grantSrcs[k] = append(grantSrcs[k], src)
	}

	for _, srcPfx := range srcs {
		srcStr := srcPfx.String()
		for _, dstPfx := range dsts {
			dstStr := dstPfx.String()
			if dstPfx.Bits() == 0 {
				dstStr = "*"
			}

			// 1. Evaluate ICMPv4
			if evalICMPAllow(srcPfx, dstPfx, rules, isDefaultAllow) {
				addGrant(srcStr, dstStr, ipProtoICMPv4, 0, 65535)
			}

			// 2. Evaluate TCP
			for _, sp := range evalPortProtoAllow(srcPfx, dstPfx, "tcp", rules, isDefaultAllow) {
				addGrant(srcStr, dstStr, ipProtoTCP, sp.first, sp.last)
			}

			// 3. Evaluate UDP
			for _, sp := range evalPortProtoAllow(srcPfx, dstPfx, "udp", rules, isDefaultAllow) {
				addGrant(srcStr, dstStr, ipProtoUDP, sp.first, sp.last)
			}
		}
	}

	out := make([]tailcfg.FilterRule, 0, len(grantOrder)+1)
	out = append(out, baseline)
	for _, k := range grantOrder {
		out = append(out, tailcfg.FilterRule{
			SrcIPs:  dedupStrings(grantSrcs[k]),
			IPProto: []int{k.proto},
			DstPorts: []tailcfg.NetPortRange{
				{
					IP: k.dst,
					Ports: tailcfg.PortRange{
						First: k.first,
						Last:  k.last,
					},
				},
			},
		})
	}
	return out
}

func evalICMPAllow(src, dst netip.Prefix, rules []protocol.DesiredFirewallRuleSpec, defaultAllow bool) bool {
	for _, r := range rules {
		if r.Protocol != "all" && r.Protocol != "icmp" {
			continue
		}
		if !prefixMatchesRuleList(src, r.SrcCIDRs) || !prefixMatchesRuleList(dst, r.DstCIDRs) {
			continue
		}
		return r.Action == "allow"
	}
	return defaultAllow
}

func evalPortProtoAllow(src, dst netip.Prefix, protoName string, rules []protocol.DesiredFirewallRuleSpec, defaultAllow bool) []portSpan {
	uncovered := []portSpan{{first: 0, last: 65535}}
	var allowed []portSpan

	for _, r := range rules {
		if len(uncovered) == 0 {
			break
		}
		if r.Protocol != "all" && r.Protocol != protoName {
			continue
		}
		if !prefixMatchesRuleList(src, r.SrcCIDRs) || !prefixMatchesRuleList(dst, r.DstCIDRs) {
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

func prefixMatchesRuleList(candidate netip.Prefix, ruleCIDRs []string) bool {
	for _, raw := range ruleCIDRs {
		if raw == "*" || raw == "0.0.0.0/0" {
			return true
		}
		rulePfx, err := netip.ParsePrefix(raw)
		if err != nil || !rulePfx.Addr().Is4() {
			continue
		}
		rulePfx = rulePfx.Masked()
		// A rule prefix covers candidate if rulePfx.Bits <= candidate.Bits and rulePfx contains candidate.Addr().
		if candidate.Bits() == 0 {
			if rulePfx.Bits() == 0 {
				return true
			}
			continue
		}
		if rulePfx.Bits() <= candidate.Bits() && rulePfx.Contains(candidate.Addr()) {
			return true
		}
	}
	return false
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
		if err1 != nil || err2 != nil || lo < 0 || hi > 65535 || lo > hi {
			return portSpan{}, false
		}
		return portSpan{first: uint16(lo), last: uint16(hi)}, true
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 0 || p > 65535 {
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
