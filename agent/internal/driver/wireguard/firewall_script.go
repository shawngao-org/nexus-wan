package wireguard

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/nexuswan/nexuswan/packages/go-pkg/protocol"
)

var safeIdentifierRe = regexp.MustCompile(`^[a-zA-Z0-9_]+$`)

func nftTableName(ifaceName string) string {
	sanitized := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			return r
		}
		return '_'
	}, ifaceName)
	return "nexuswan_" + sanitized
}

// BuildNftablesTransaction generates an atomic, human-readable `nft -f -` transaction script
// isolating each virtual network in its own `table inet nexuswan_<iface>` namespace.
func BuildNftablesTransaction(spec *protocol.DesiredNetworkSpec) (string, error) {
	iface := strings.TrimSpace(spec.InterfaceName)
	table := nftTableName(iface)
	if !safeIdentifierRe.MatchString(table) {
		return "", fmt.Errorf("unsafe interface name for nftables: %q", iface)
	}
	netPrefix, err := netip.ParsePrefix(strings.TrimSpace(spec.CIDRv4))
	if err != nil {
		return "", fmt.Errorf("invalid network CIDR %q: %w", spec.CIDRv4, err)
	}

	var b strings.Builder
	// Idempotent atomic table creation + flush + rebuild in a single kernel transaction
	fmt.Fprintf(&b, "add table inet %s\n", table)
	fmt.Fprintf(&b, "flush table inet %s\n", table)
	fmt.Fprintf(&b, "table inet %s {\n", table)

	// 1. Forward filter chain
	b.WriteString("  chain forward {\n")
	b.WriteString("    type filter hook forward priority filter; policy accept;\n")
	// Never interfere with unrelated host or container interfaces
	fmt.Fprintf(&b, "    iifname != %q oifname != %q accept\n", iface, iface)
	b.WriteString("    ct state established,related accept\n")
	b.WriteString("    ct state invalid drop\n")

	// Custom data-plane firewall rules sorted by ascending priority
	sortedRules := make([]protocol.DesiredFirewallRuleSpec, len(spec.FirewallRules))
	copy(sortedRules, spec.FirewallRules)
	sort.SliceStable(sortedRules, func(i, j int) bool {
		return sortedRules[i].Priority < sortedRules[j].Priority
	})

	for _, rule := range sortedRules {
		line, ruleErr := formatNftFirewallRule(iface, rule)
		if ruleErr != nil {
			continue
		}
		fmt.Fprintf(&b, "    %s\n", line)
	}

	// Explicitly authorized Subnet Routes (placed BEFORE isolation drop so isolated peers can still access shared LAN gateways)
	var directGatewayRouteCIDRs []string
	for _, rt := range spec.Routes {
		rtPrefix, parseErr := netip.ParsePrefix(strings.TrimSpace(rt.DestinationCIDR))
		if parseErr != nil || !rtPrefix.Addr().Is4() {
			continue
		}
		cidrStr := rtPrefix.Masked().String()
		fmt.Fprintf(&b, "    iifname %q ip daddr %s accept\n", iface, cidrStr)
		if rt.ViaPeerID == "" {
			directGatewayRouteCIDRs = append(directGatewayRouteCIDRs, cidrStr)
			fmt.Fprintf(&b, "    oifname %q ip saddr %s accept\n", iface, cidrStr)
		} else {
			fmt.Fprintf(&b, "    iifname %q oifname %q ip saddr %s accept\n", iface, iface, cidrStr)
		}
	}

	// Block unsolicited external packets attempting to route directly into the private virtual subnet from public NICs
	fmt.Fprintf(&b, "    iifname != %q oifname %q drop\n", iface, iface)

	// Intra-network Peer-to-Peer Topology Policy (mesh vs isolated)
	if strings.EqualFold(spec.IsolationMode, "isolated") {
		fmt.Fprintf(&b, "    iifname %q oifname %q drop\n", iface, iface)
	} else {
		fmt.Fprintf(&b, "    iifname %q oifname %q accept\n", iface, iface)
	}

	// Outbound Exit Node vs Restricted LAN Forwarding
	if spec.EnableNATExit {
		fmt.Fprintf(&b, "    iifname %q oifname != %q accept\n", iface, iface)
	} else {
		// Prevent non-exit networks from being abused as unauthorized full-tunnel internet proxies
		fmt.Fprintf(&b, "    iifname %q oifname != %q drop\n", iface, iface)
	}
	b.WriteString("  }\n\n")

	// 2. Postrouting NAT chain (Exit Node Masquerade & Direct Gateway Subnet Masquerade)
	b.WriteString("  chain postrouting {\n")
	b.WriteString("    type nat hook postrouting priority srcnat; policy accept;\n")
	if spec.EnableNATExit {
		fmt.Fprintf(&b, "    iifname %q oifname != %q ip saddr %s masquerade\n", iface, iface, netPrefix.Masked().String())
	} else if len(directGatewayRouteCIDRs) > 0 {
		fmt.Fprintf(&b, "    iifname %q oifname != %q ip saddr %s ip daddr { %s } masquerade\n",
			iface, iface, netPrefix.Masked().String(), strings.Join(directGatewayRouteCIDRs, ", "))
	}
	b.WriteString("  }\n")
	b.WriteString("}\n")

	return b.String(), nil
}

func BuildNftablesDeleteScript(ifaceName string) string {
	table := nftTableName(strings.TrimSpace(ifaceName))
	// `add table` before `delete table` makes deletion 100% idempotent even if the table does not exist.
	return fmt.Sprintf("add table inet %s\ndelete table inet %s\n", table, table)
}

func formatNftFirewallRule(_ string, rule protocol.DesiredFirewallRuleSpec) (string, error) {
	verdict := "drop"
	if strings.EqualFold(rule.Action, "allow") {
		verdict = "accept"
	}

	srcExpr, err := formatCIDRSetExpr("ip saddr", rule.SrcCIDRs)
	if err != nil {
		return "", err
	}
	dstExpr, err := formatCIDRSetExpr("ip daddr", rule.DstCIDRs)
	if err != nil {
		return "", err
	}

	protoExpr, err := formatProtoPortExpr(rule.Protocol, rule.PortRange)
	if err != nil {
		return "", err
	}

	var parts []string
	if srcExpr != "" {
		parts = append(parts, srcExpr)
	}
	if dstExpr != "" {
		parts = append(parts, dstExpr)
	}
	if protoExpr != "" {
		parts = append(parts, protoExpr)
	}
	parts = append(parts, verdict)
	return strings.Join(parts, " "), nil
}

func formatCIDRSetExpr(field string, cidrs []string) (string, error) {
	cleaned := make([]string, 0, len(cidrs))
	for _, raw := range cidrs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "0.0.0.0/0" {
			return "", nil // Matches all IPv4 addresses
		}
		if p, err := netip.ParsePrefix(trimmed); err == nil && p.Addr().Is4() {
			cleaned = append(cleaned, p.Masked().String())
			continue
		}
		if a, err := netip.ParseAddr(trimmed); err == nil && a.Is4() {
			cleaned = append(cleaned, a.String())
			continue
		}
		return "", fmt.Errorf("invalid CIDR selector %q", raw)
	}
	if len(cleaned) == 0 {
		return "", fmt.Errorf("empty CIDR set")
	}
	if len(cleaned) == 1 {
		return fmt.Sprintf("%s %s", field, cleaned[0]), nil
	}
	return fmt.Sprintf("%s { %s }", field, strings.Join(cleaned, ", ")), nil
}

func formatProtoPortExpr(protocolName, portRange string) (string, error) {
	proto := strings.ToLower(strings.TrimSpace(protocolName))
	switch proto {
	case "", "all":
		return "", nil
	case "icmp":
		return "ip protocol icmp", nil
	case "tcp", "udp":
		ports := strings.TrimSpace(portRange)
		if ports == "" {
			return "meta l4proto " + proto, nil
		}
		validatedPorts, err := normalizeNftPortSet(ports)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%s dport %s", proto, validatedPorts), nil
	default:
		return "", fmt.Errorf("unsupported firewall protocol %q", protocolName)
	}
}

func normalizeNftPortSet(raw string) (string, error) {
	tokens := strings.Split(raw, ",")
	normalized := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if strings.Contains(tok, "-") {
			bounds := strings.Split(tok, "-")
			if len(bounds) != 2 {
				return "", fmt.Errorf("invalid port range %q", tok)
			}
			start, err1 := parsePort(bounds[0])
			end, err2 := parsePort(bounds[1])
			if err1 != nil || err2 != nil || start > end {
				return "", fmt.Errorf("invalid port range %q", tok)
			}
			normalized = append(normalized, fmt.Sprintf("%d-%d", start, end))
		} else {
			p, err := parsePort(tok)
			if err != nil {
				return "", err
			}
			normalized = append(normalized, strconv.Itoa(p))
		}
	}
	if len(normalized) == 0 {
		return "", fmt.Errorf("empty port range")
	}
	if len(normalized) == 1 {
		return normalized[0], nil
	}
	return "{ " + strings.Join(normalized, ", ") + " }", nil
}

func parsePort(s string) (int, error) {
	p, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return p, nil
}
