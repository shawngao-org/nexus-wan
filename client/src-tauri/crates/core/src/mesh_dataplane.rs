use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey as BtPublicKey, StaticSecret as BtStaticSecret};
use crypto_box::SecretKey as BoxSecretKey;
use rand::RngCore;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

use crate::crypto::decode_key_32;
use crate::derp_client::{resolve_relay_socket_addr, spawn_derp_client, SocketProtector};
use crate::disco_stun::{
    build_stun_binding_request, derive_disco_keypair, discover_local_lan_endpoints,
    is_disco_packet, is_stun_packet, open_disco_message, parse_disco_public_key,
    parse_stun_binding_response, seal_disco_message, DiscoMessage,
};
use crate::mesh_types::{
    CompiledFirewallRuleSpec, DerpRelaySpec, Ipv4Cidr, MeshPeerSpec, MeshTelemetrySnapshot,
    PublicTunnelSpec,
};

const MAX_PACKET_BUF: usize = 65536;
const DIRECT_PATH_LEASE: Duration = Duration::from_secs(45);
const DISCO_PROBE_COOLDOWN: Duration = Duration::from_secs(3);
const DISCO_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const TCP_FLOW_CACHE_TTL: Duration = Duration::from_secs(7500);
const UDP_FLOW_CACHE_TTL: Duration = Duration::from_secs(90);
const ICMP_FLOW_CACHE_TTL: Duration = Duration::from_secs(15);
const MAX_CACHED_PEER_ADDRS: usize = 4096;
const MAX_QUARANTINED_ENDPOINTS: usize = 1024;
const MAX_PENDING_DISCO_PINGS: usize = 64;

type Ipv4Prefix = Ipv4Cidr;

struct PeerSession {
    slot_idx: u32,
    disco_pub: Option<[u8; 32]>,
    tunn: Tunn,
    allowed_prefixes: Vec<Ipv4Prefix>,
    known_endpoints: Vec<SocketAddr>,
    best_addr: Option<(SocketAddr, Instant)>,
    pending_pings: HashMap<[u8; 12], (SocketAddr, Instant)>,
    last_disco_probe: Option<Instant>,
    disco_rtt_ms: Option<u32>,
}

impl PeerSession {
    fn has_active_direct_path(&self, now: Instant) -> Option<SocketAddr> {
        self.best_addr.and_then(|(addr, seen_at)| {
            if now.duration_since(seen_at) <= DIRECT_PATH_LEASE {
                Some(addr)
            } else {
                None
            }
        })
    }

    fn merge_endpoint(&mut self, addr: SocketAddr) -> bool {
        if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_loopback() {
            return false;
        }
        if !self.known_endpoints.contains(&addr) {
            if self.known_endpoints.len() >= 16 {
                self.known_endpoints.remove(0);
            }
            self.known_endpoints.push(addr);
            return true;
        }
        false
    }

    fn matches_ip(&self, ip: Ipv4Addr) -> Option<u8> {
        self.allowed_prefixes
            .iter()
            .filter(|pfx| pfx.contains(ip))
            .map(|pfx| pfx.prefix_len)
            .max()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CidrSelector {
    Any,
    Prefixes(Vec<Ipv4Prefix>),
    NoneMatched,
}

impl CidrSelector {
    fn matches(&self, ip: Ipv4Addr) -> bool {
        match self {
            Self::Any => true,
            Self::Prefixes(list) => list.iter().any(|p| p.contains(ip)),
            Self::NoneMatched => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PortSelector {
    Any,
    Range(u16, u16),
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CompiledRule {
    priority: i32,
    allow: bool,
    proto: RuleProto,
    srcs: CidrSelector,
    dsts: CidrSelector,
    port_range: PortSelector,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleProto {
    All,
    Tcp,
    Udp,
    Icmp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    proto: u8,
    local_ip: Ipv4Addr,
    remote_ip: Ipv4Addr,
    local_port: u16,
    remote_port: u16,
}

#[derive(Debug, Clone, Copy)]
struct ParsedIpv4Packet {
    proto: u8,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    sport: u16,
    dport: u16,
    l4_flags: u8,
    is_non_initial_frag: bool,
    is_tiny_frag: bool,
}

#[inline]
fn flow_ttl_for_proto(proto: u8) -> Duration {
    match proto {
        6 => TCP_FLOW_CACHE_TTL,
        1 => ICMP_FLOW_CACHE_TTL,
        _ => UDP_FLOW_CACHE_TTL,
    }
}

struct FirewallEngine {
    isolated: bool,
    rules: Vec<CompiledRule>,
    outbound_flows: HashMap<FlowKey, Instant>,
}

impl FirewallEngine {
    fn from_spec(spec: &PublicTunnelSpec) -> Self {
        let mut engine = Self {
            isolated: false,
            rules: Vec::new(),
            outbound_flows: HashMap::new(),
        };
        engine.reload(spec);
        engine
    }

    fn reload(&mut self, spec: &PublicTunnelSpec) {
        let next_isolated = spec.isolation_mode.eq_ignore_ascii_case("isolated");
        let mut parsed: Vec<CompiledRule> = spec
            .firewall_rules
            .iter()
            .map(Self::compile_one)
            .collect();
        parsed.sort_by_key(|r| r.priority);
        self.isolated = next_isolated;
        self.rules = parsed;
    }

    fn compile_one(raw: &CompiledFirewallRuleSpec) -> CompiledRule {
        let proto = match raw.protocol.trim().to_ascii_lowercase().as_str() {
            "tcp" => RuleProto::Tcp,
            "udp" => RuleProto::Udp,
            "icmp" => RuleProto::Icmp,
            "" | "*" | "all" | "any" => RuleProto::All,
            _ => RuleProto::All,
        };
        let srcs = parse_cidr_selector(&raw.src_cidrs);
        let dsts = parse_cidr_selector(&raw.dst_cidrs);
        let port_range = parse_port_selector(&raw.port_range);
        CompiledRule {
            priority: raw.priority,
            allow: raw.action.trim().is_empty() || raw.action.trim().eq_ignore_ascii_case("allow"),
            proto,
            srcs,
            dsts,
            port_range,
        }
    }

    fn record_outbound(&mut self, pkt: &[u8], now: Instant) {
        let Some(p) = parse_ipv4_l4(pkt) else {
            return;
        };
        if p.is_non_initial_frag || p.is_tiny_frag {
            return;
        }
        if self.outbound_flows.len() >= 4096 {
            self.outbound_flows
                .retain(|k, ts| now.duration_since(*ts) <= flow_ttl_for_proto(k.proto));
        }

        match p.proto {
            6 => {
                // Record locally-originated non-RST TCP packets from our own OS TUN so active or long-idle
                // local TCP connections (SSH, DB, WebSockets) never freeze across hot-reloads or idle periods.
                if (p.l4_flags & 0x04) == 0 {
                    let key = FlowKey {
                        proto: 6,
                        local_ip: p.src_ip,
                        remote_ip: p.dst_ip,
                        local_port: p.sport,
                        remote_port: p.dport,
                    };
                    self.outbound_flows.insert(key, now);
                }
            }
            17 => {
                let key = FlowKey {
                    proto: 17,
                    local_ip: p.src_ip,
                    remote_ip: p.dst_ip,
                    local_port: p.sport,
                    remote_port: p.dport,
                };
                self.outbound_flows.insert(key, now);
            }
            1 if p.l4_flags == 8 => {
                // Outbound ICMP Echo Request
                let key = FlowKey {
                    proto: 1,
                    local_ip: p.src_ip,
                    remote_ip: p.dst_ip,
                    local_port: 0,
                    remote_port: 0,
                };
                self.outbound_flows.insert(key, now);
            }
            _ => {}
        }
    }

    fn allow_inbound(&mut self, pkt: &[u8], now: Instant) -> bool {
        let Some(p) = parse_ipv4_l4(pkt) else {
            // Reject non-IPv4 / malformed frames on the IPv4 overlay dataplane
            return false;
        };
        if p.is_tiny_frag {
            // Block RFC 1858 / RFC 3128 tiny-fragment L4 header-split attacks unconditionally
            return false;
        }

        // 1. Stateful return traffic strictly matching locally originated outbound flows
        if !p.is_non_initial_frag {
            match p.proto {
                1 => {
                    if p.l4_flags == 0 {
                        let echo_key = FlowKey {
                            proto: 1,
                            local_ip: p.dst_ip,
                            remote_ip: p.src_ip,
                            local_port: 0,
                            remote_port: 0,
                        };
                        if let Some(seen) = self.outbound_flows.get_mut(&echo_key) {
                            if now.duration_since(*seen) <= ICMP_FLOW_CACHE_TTL {
                                return true;
                            }
                        }
                    } else if p.l4_flags == 3 || p.l4_flags == 11 {
                        let has_active_peer_flow = self.outbound_flows.iter().any(|(k, ts)| {
                            k.local_ip == p.dst_ip
                                && k.remote_ip == p.src_ip
                                && now.duration_since(*ts) <= UDP_FLOW_CACHE_TTL
                        });
                        if has_active_peer_flow {
                            return true;
                        }
                    }
                }
                6 | 17 => {
                    let reverse_key = FlowKey {
                        proto: p.proto,
                        local_ip: p.dst_ip,
                        remote_ip: p.src_ip,
                        local_port: p.dport,
                        remote_port: p.sport,
                    };
                    let ttl = flow_ttl_for_proto(p.proto);
                    if let Some(seen) = self.outbound_flows.get_mut(&reverse_key) {
                        if now.duration_since(*seen) <= ttl {
                            *seen = now;
                            return true;
                        }
                    }
                }
                _ => {}
            }
        } else {
            // Reassembly fragments (`frag_offset > 0`) for active locally-originated outbound flows
            let ttl = flow_ttl_for_proto(p.proto);
            let has_matching_flow = self.outbound_flows.iter().any(|(k, ts)| {
                k.proto == p.proto
                    && k.local_ip == p.dst_ip
                    && k.remote_ip == p.src_ip
                    && now.duration_since(*ts) <= ttl
            });
            if has_matching_flow {
                return true;
            }
        }

        // 2. Priority-ordered ACL rules
        for rule in &self.rules {
            let proto_ok = match rule.proto {
                RuleProto::All => true,
                RuleProto::Tcp => p.proto == 6,
                RuleProto::Udp => p.proto == 17,
                RuleProto::Icmp => p.proto == 1,
            };
            if !proto_ok {
                continue;
            }
            if !rule.srcs.matches(p.src_ip) || !rule.dsts.matches(p.dst_ip) {
                continue;
            }
            match rule.port_range {
                PortSelector::Any => {}
                PortSelector::Invalid => {
                    if !rule.allow {
                        return false;
                    }
                    continue;
                }
                PortSelector::Range(p_start, p_end) => {
                    if p.proto != 6 && p.proto != 17 {
                        continue;
                    }
                    if p.is_non_initial_frag {
                        // Fail-closed: non-initial fragments carry no L4 destination port, so they must
                        // never bypass a matching IP/proto DROP rule nor satisfy a port-restricted ALLOW rule.
                        if !rule.allow {
                            return false;
                        }
                        continue;
                    }
                    if p.dport < p_start || p.dport > p_end {
                        continue;
                    }
                }
            }
            return rule.allow;
        }

        // 3. Default policy (`mesh` => allow, `isolated` => drop)
        !self.isolated
    }
}

fn parse_cidr_selector(raw_list: &[String]) -> CidrSelector {
    if raw_list.is_empty() {
        return CidrSelector::Any;
    }
    let mut out = Vec::new();
    let mut had_non_empty = false;
    for item in raw_list {
        let t = item.trim();
        if t.is_empty() {
            continue;
        }
        had_non_empty = true;
        if t == "*" || t.eq_ignore_ascii_case("any") || t == "0.0.0.0/0" {
            return CidrSelector::Any;
        }
        if let Some(pfx) = Ipv4Prefix::parse(t) {
            out.push(pfx);
        }
    }
    if !had_non_empty {
        CidrSelector::Any
    } else if out.is_empty() {
        CidrSelector::NoneMatched
    } else {
        CidrSelector::Prefixes(out)
    }
}

fn parse_port_selector(raw: &str) -> PortSelector {
    let t = raw.trim();
    if t.is_empty() || t == "*" || t.eq_ignore_ascii_case("any") || t == "0" {
        return PortSelector::Any;
    }
    if let Some((a, b)) = t.split_once('-').or_else(|| t.split_once(':')) {
        if let (Ok(start), Ok(end)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
            if start > 0 && end >= start {
                return PortSelector::Range(start, end);
            }
        }
        return PortSelector::Invalid;
    }
    match t.parse::<u16>() {
        Ok(single) if single > 0 => PortSelector::Range(single, single),
        _ => PortSelector::Invalid,
    }
}

/// Parses an IPv4 packet with total-length & fragmentation inspection.
fn parse_ipv4_l4(pkt: &[u8]) -> Option<ParsedIpv4Packet> {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if ihl < 20 || total_len < ihl || pkt.len() < total_len {
        return None;
    }
    let pkt = &pkt[..total_len];
    let frag_field = u16::from_be_bytes([pkt[6], pkt[7]]);
    let more_frags = (frag_field & 0x2000) != 0;
    let frag_offset = frag_field & 0x1fff;
    let proto = pkt[9];
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let l4 = &pkt[ihl..];

    if frag_offset != 0 {
        return Some(ParsedIpv4Packet {
            proto,
            src_ip,
            dst_ip,
            sport: 0,
            dport: 0,
            l4_flags: 0,
            is_non_initial_frag: true,
            is_tiny_frag: false,
        });
    }

    let min_l4_hdr = match proto {
        6 => 20,
        17 | 1 => 8,
        _ => 0,
    };
    if more_frags && l4.len() < min_l4_hdr {
        return Some(ParsedIpv4Packet {
            proto,
            src_ip,
            dst_ip,
            sport: 0,
            dport: 0,
            l4_flags: 0,
            is_non_initial_frag: false,
            is_tiny_frag: true,
        });
    }

    match proto {
        6 if l4.len() >= 14 => {
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            let flags = l4[13];
            Some(ParsedIpv4Packet {
                proto,
                src_ip,
                dst_ip,
                sport,
                dport,
                l4_flags: flags,
                is_non_initial_frag: false,
                is_tiny_frag: false,
            })
        }
        17 if l4.len() >= 8 => {
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            Some(ParsedIpv4Packet {
                proto,
                src_ip,
                dst_ip,
                sport,
                dport,
                l4_flags: 0,
                is_non_initial_frag: false,
                is_tiny_frag: false,
            })
        }
        1 if !l4.is_empty() => Some(ParsedIpv4Packet {
            proto,
            src_ip,
            dst_ip,
            sport: 0,
            dport: 0,
            l4_flags: l4[0],
            is_non_initial_frag: false,
            is_tiny_frag: false,
        }),
        _ => Some(ParsedIpv4Packet {
            proto,
            src_ip,
            dst_ip,
            sport: 0,
            dport: 0,
            l4_flags: 0,
            is_non_initial_frag: false,
            is_tiny_frag: false,
        }),
    }
}

struct MeshState {
    self_priv: [u8; 32],
    self_node_pub: [u8; 32],
    self_disco_sec: BoxSecretKey,
    self_disco_pub: [u8; 32],
    self_disco_str: String,
    assigned_ipv4: Option<Ipv4Addr>,
    has_socket_protector: bool,
    keepalive_sec: u16,
    next_slot_idx: u32,
    peers_by_pub: HashMap<[u8; 32], PeerSession>,
    slots_to_pub: HashMap<u32, [u8; 32]>,
    disco_to_pub: HashMap<[u8; 32], [u8; 32]>,
    addr_to_pub: HashMap<SocketAddr, [u8; 32]>,
    firewall: FirewallEngine,
    local_udp_port: u16,
    stun_target: Option<SocketAddr>,
    stun_mapped: Option<SocketAddr>,
    discovered_endpoints: Vec<SocketAddr>,
    /// Prefixes currently routed into our TUN device (`spec.addresses`, `spec.allowed_ips`, `mesh_peers[*].allowed_ips`).
    /// Sending outer WireGuard/Disco UDP frames to any IP inside these prefixes on an unprotected OS socket
    /// would route back into our own TUN interface and trigger a recursive tunnel-in-tunnel loop!
    tunnel_routed_prefixes: Vec<Ipv4Prefix>,
    /// Subnets advertised by THIS node as a LAN Subnet Router (`spec.routed_subnets`).
    /// Remote peers route these subnets into the overlay tunnel, so our internal LAN IP on these subnets
    /// must never be advertised as a public/underlay P2P Disco candidate endpoint.
    self_routed_prefixes: Vec<Ipv4Prefix>,
    block_all_direct_underlay: bool,
    /// Dynamic runtime quarantine set for any SocketAddr ever observed looping back through our TUN device.
    looped_endpoints: HashSet<SocketAddr>,
}

impl MeshState {
    fn new(
        self_priv: [u8; 32],
        local_udp_port: u16,
        assigned_ipv4: Option<Ipv4Addr>,
        has_socket_protector: bool,
        initial_spec: &PublicTunnelSpec,
        initial_stun_target: Option<SocketAddr>,
    ) -> Self {
        let bt_sec = BtStaticSecret::from(self_priv);
        let self_node_pub = *BtPublicKey::from(&bt_sec).as_bytes();
        let (self_disco_sec, self_disco_pub, self_disco_str) = derive_disco_keypair(&self_priv);

        let mut state = Self {
            self_priv,
            self_node_pub,
            self_disco_sec,
            self_disco_pub,
            self_disco_str,
            assigned_ipv4,
            has_socket_protector,
            keepalive_sec: initial_spec.persistent_keepalive.max(25),
            next_slot_idx: 1,
            peers_by_pub: HashMap::new(),
            slots_to_pub: HashMap::new(),
            disco_to_pub: HashMap::new(),
            addr_to_pub: HashMap::new(),
            firewall: FirewallEngine::from_spec(initial_spec),
            local_udp_port,
            stun_target: initial_stun_target,
            stun_mapped: None,
            discovered_endpoints: Vec::new(),
            tunnel_routed_prefixes: Vec::new(),
            self_routed_prefixes: Vec::new(),
            block_all_direct_underlay: false,
            looped_endpoints: HashSet::new(),
        };
        state.apply_topology(initial_spec, initial_stun_target);
        state
    }

    fn rebuild_route_filters(&mut self, spec: &PublicTunnelSpec) {
        let mut tunnel_pfxs: Vec<Ipv4Prefix> = Vec::new();
        let mut push_unique = |pfx: Ipv4Prefix| {
            if !tunnel_pfxs
                .iter()
                .any(|x| x.network == pfx.network && x.prefix_len == pfx.prefix_len)
            {
                tunnel_pfxs.push(pfx);
            }
        };

        let mut has_default_exit_route = false;

        for addr_cidr in &spec.addresses {
            if let Some(pfx) = Ipv4Prefix::parse(addr_cidr) {
                if pfx.prefix_len > 0 {
                    push_unique(pfx);
                }
            }
        }

        // Always exclude peers' virtual overlay /32 IPs from outer underlay endpoints.
        for mp in &spec.mesh_peers {
            if let Some(self_ip) = Ipv4Prefix::parse(&mp.assigned_ip_v4) {
                if self_ip.prefix_len > 0 {
                    push_unique(self_ip);
                }
            }
        }

        // Only block physical LAN subnet routes (`spec.allowed_ips` / `mp.allowed_ips`) when the outer
        // UDP socket is NOT bound/protected to a physical NIC (`!self.has_socket_protector`).
        // When `has_socket_protector` is true (macOS `IP_BOUND_IF`, Linux `SO_BINDTODEVICE`, Android
        // `VpnService.protect`), outer WireGuard/Disco UDP frames bypass the virtual TUN routing table,
        // allowing Direct P2P to a single-NIC Subnet Router (e.g. `192.168.100.107` advertising `192.168.100.0/24`)!
        if !self.has_socket_protector {
            for raw in &spec.allowed_ips {
                let trimmed = raw.trim();
                if trimmed == "0.0.0.0/0" || trimmed == "::/0" {
                    has_default_exit_route = true;
                    continue;
                }
                if let Some(pfx) = Ipv4Prefix::parse(trimmed) {
                    if pfx.prefix_len == 0 {
                        has_default_exit_route = true;
                    } else {
                        push_unique(pfx);
                    }
                }
            }
            for mp in &spec.mesh_peers {
                for raw in &mp.allowed_ips {
                    let trimmed = raw.trim();
                    if trimmed == "0.0.0.0/0" || trimmed == "::/0" {
                        continue;
                    }
                    if let Some(pfx) = Ipv4Prefix::parse(trimmed) {
                        if pfx.prefix_len > 0 {
                            push_unique(pfx);
                        }
                    }
                }
            }
        }

        self.tunnel_routed_prefixes = tunnel_pfxs;
        self.self_routed_prefixes.clear();
        self.block_all_direct_underlay = has_default_exit_route && !self.has_socket_protector;
    }

    /// Validates that sending an outer WireGuard / Disco UDP packet to `addr` will NOT route back
    /// into our own virtual TUN interface or hit virtual overlay / Fake-IP / loopback ranges.
    fn is_allowed_underlay_endpoint(&self, addr: SocketAddr) -> bool {
        if self.block_all_direct_underlay {
            return false;
        }
        if addr.port() == 0
            || addr.ip().is_unspecified()
            || addr.ip().is_loopback()
            || addr.ip().is_multicast()
        {
            return false;
        }
        if self.looped_endpoints.contains(&addr) {
            return false;
        }
        match addr.ip() {
            IpAddr::V4(v4) => {
                if v4.is_broadcast() || Some(v4) == self.assigned_ipv4 {
                    return false;
                }
                let oct = v4.octets();
                // Link-local 169.254.0.0/16, CGNAT 100.64.0.0/10, Fake-IP 198.18.0.0/15
                if (oct[0] == 169 && oct[1] == 254)
                    || (oct[0] == 100 && (oct[1] & 0b1100_0000) == 64)
                    || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19))
                {
                    return false;
                }
                if self.tunnel_routed_prefixes.iter().any(|pfx| pfx.contains(v4)) {
                    return false;
                }
                true
            }
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return self.is_allowed_underlay_endpoint(SocketAddr::new(
                        IpAddr::V4(v4),
                        addr.port(),
                    ));
                }
                true
            }
        }
    }

    fn is_advertisable_self_endpoint(&self, addr: SocketAddr) -> bool {
        if !self.is_allowed_underlay_endpoint(addr) {
            return false;
        }
        if let IpAddr::V4(v4) = addr.ip() {
            if self.self_routed_prefixes.iter().any(|pfx| pfx.contains(v4)) {
                return false;
            }
        }
        true
    }

    fn has_peer_endpoint(&self, addr: SocketAddr) -> bool {
        self.addr_to_pub.contains_key(&addr)
            || self.peers_by_pub.values().any(|p| {
                p.best_addr.map(|(a, _)| a == addr).unwrap_or(false)
                    || p.known_endpoints.contains(&addr)
            })
    }

    fn cache_peer_addr(&mut self, addr: SocketAddr, pk: [u8; 32]) {
        if !self.addr_to_pub.contains_key(&addr) && self.addr_to_pub.len() >= MAX_CACHED_PEER_ADDRS
        {
            let active_addrs: HashSet<SocketAddr> = self
                .peers_by_pub
                .values()
                .flat_map(|p| {
                    p.best_addr
                        .map(|(a, _)| a)
                        .into_iter()
                        .chain(p.known_endpoints.iter().copied())
                })
                .collect();
            self.addr_to_pub.retain(|a, _| active_addrs.contains(a));
            if self.addr_to_pub.len() >= MAX_CACHED_PEER_ADDRS {
                self.addr_to_pub.clear();
            }
        }
        self.addr_to_pub.insert(addr, pk);
    }

    fn quarantine_looped_endpoint(&mut self, addr: SocketAddr) {
        if self.looped_endpoints.len() >= MAX_QUARANTINED_ENDPOINTS
            && !self.looped_endpoints.contains(&addr)
        {
            self.looped_endpoints.clear();
        }
        if self.looped_endpoints.insert(addr) {
            warn!(
                looped_endpoint = %addr,
                "Detected outer UDP packet looping into TUN interface; quarantining endpoint and falling back cleanly"
            );
        }
        self.addr_to_pub.remove(&addr);
        for peer in self.peers_by_pub.values_mut() {
            peer.known_endpoints.retain(|ep| *ep != addr);
            if peer.best_addr.map(|(a, _)| a == addr).unwrap_or(false) {
                peer.best_addr = None;
            }
        }
    }

    fn apply_topology(&mut self, spec: &PublicTunnelSpec, stun_target: Option<SocketAddr>) {
        self.keepalive_sec = if spec.persistent_keepalive > 0 {
            spec.persistent_keepalive
        } else {
            25
        };
        self.firewall.reload(spec);
        self.rebuild_route_filters(spec);
        self.stun_target = stun_target;
        self.refresh_discovered_endpoints();

        let mut wanted_pubs = HashMap::<[u8; 32], &MeshPeerSpec>::new();
        for mp in &spec.mesh_peers {
            if let Ok(pub_bytes) = decode_key_32(&mp.public_key) {
                if pub_bytes != self.self_node_pub && pub_bytes != [0u8; 32] {
                    wanted_pubs.insert(pub_bytes, mp);
                }
            }
        }

        // Prune removed peers
        let stale: Vec<[u8; 32]> = self
            .peers_by_pub
            .keys()
            .copied()
            .filter(|k| !wanted_pubs.contains_key(k))
            .collect();
        for k in stale {
            if let Some(removed) = self.peers_by_pub.remove(&k) {
                self.slots_to_pub.remove(&removed.slot_idx);
                if let Some(dk) = removed.disco_pub {
                    self.disco_to_pub.remove(&dk);
                }
            }
            self.addr_to_pub.retain(|_, v| *v != k);
        }

        // Evict any cached endpoints that now overlap newly enabled subnet routes!
        let bad_cached_addrs: Vec<SocketAddr> = self
            .addr_to_pub
            .keys()
            .copied()
            .filter(|a| !self.is_allowed_underlay_endpoint(*a))
            .collect();
        for bad in bad_cached_addrs {
            self.addr_to_pub.remove(&bad);
        }

        // Upsert active peers while keeping established Noise sessions & valid direct UDP paths alive!
        for (pub_bytes, mp) in wanted_pubs {
            let prefixes = parse_peer_prefixes(mp);
            let parsed_disco = parse_disco_public_key(&mp.disco_key);
            let parsed_eps: Vec<SocketAddr> = parse_endpoint_list(&mp.endpoints)
                .into_iter()
                .filter(|ep| self.is_allowed_underlay_endpoint(*ep))
                .collect();

            let tunnel_pfxs = self.tunnel_routed_prefixes.clone();
            let block_all = self.block_all_direct_underlay;
            let looped = self.looped_endpoints.clone();
            let assigned = self.assigned_ipv4;
            let check_addr = |a: SocketAddr| -> bool {
                if block_all || looped.contains(&a) {
                    return false;
                }
                match a.ip() {
                    IpAddr::V4(v4) => {
                        Some(v4) != assigned && !tunnel_pfxs.iter().any(|p| p.contains(v4))
                    }
                    _ => true,
                }
            };

            if let Some(existing) = self.peers_by_pub.get_mut(&pub_bytes) {
                existing.allowed_prefixes = prefixes;
                existing.known_endpoints.retain(|ep| check_addr(*ep));
                if let Some((cur_best, _)) = existing.best_addr {
                    if !check_addr(cur_best) {
                        existing.best_addr = None;
                    }
                }
                if let Some(new_dk) = parsed_disco {
                    if existing.disco_pub != Some(new_dk) {
                        if let Some(old_dk) = existing.disco_pub {
                            self.disco_to_pub.remove(&old_dk);
                        }
                        existing.disco_pub = Some(new_dk);
                        self.disco_to_pub.insert(new_dk, pub_bytes);
                    }
                }
                for ep in parsed_eps {
                    existing.merge_endpoint(ep);
                }
            } else {
                let slot_idx = self.next_slot_idx;
                self.next_slot_idx = self.next_slot_idx.wrapping_add(1).max(1);
                let tunn = Tunn::new(
                    BtStaticSecret::from(self.self_priv),
                    BtPublicKey::from(pub_bytes),
                    None,
                    Some(self.keepalive_sec),
                    slot_idx,
                    None,
                );
                if let Some(dk) = parsed_disco {
                    self.disco_to_pub.insert(dk, pub_bytes);
                }
                let mut session = PeerSession {
                    slot_idx,
                    disco_pub: parsed_disco,
                    tunn,
                    allowed_prefixes: prefixes,
                    known_endpoints: Vec::new(),
                    best_addr: None,
                    pending_pings: HashMap::new(),
                    last_disco_probe: None,
                    disco_rtt_ms: None,
                };
                for ep in parsed_eps {
                    session.merge_endpoint(ep);
                }
                self.slots_to_pub.insert(slot_idx, pub_bytes);
                self.peers_by_pub.insert(pub_bytes, session);
            }
        }
    }

    fn refresh_discovered_endpoints(&mut self) {
        let mut eps: Vec<SocketAddr> = discover_local_lan_endpoints(
            self.local_udp_port,
            self.stun_target,
            self.assigned_ipv4,
        )
        .into_iter()
        .filter(|ep| self.is_advertisable_self_endpoint(*ep))
        .collect();

        if let Some(stun_ep) = self.stun_mapped {
            if self.is_advertisable_self_endpoint(stun_ep) && !eps.contains(&stun_ep) {
                eps.push(stun_ep);
            }
        }
        self.discovered_endpoints = eps;
    }

    fn route_peer_for_dst_v4(&self, dst_ip: Ipv4Addr) -> Option<[u8; 32]> {
        let mut best: Option<([u8; 32], u8)> = None;
        for (pub_key, peer) in &self.peers_by_pub {
            if let Some(pfx_len) = peer.matches_ip(dst_ip) {
                if best.map(|(_, cur_max)| pfx_len > cur_max).unwrap_or(true) {
                    best = Some((*pub_key, pfx_len));
                }
            }
        }
        best.map(|(k, _)| k)
    }
}

fn parse_peer_prefixes(mp: &MeshPeerSpec) -> Vec<Ipv4Prefix> {
    let mut out = Vec::new();
    if let Some(self_ip) = Ipv4Prefix::parse(&mp.assigned_ip_v4) {
        out.push(self_ip);
    }
    for raw in &mp.allowed_ips {
        if let Some(pfx) = Ipv4Prefix::parse(raw) {
            if !out.iter().any(|x| x.network == pfx.network && x.prefix_len == pfx.prefix_len) {
                out.push(pfx);
            }
        }
    }
    out
}

fn parse_endpoint_list(raw_list: &[String]) -> Vec<SocketAddr> {
    raw_list
        .iter()
        .filter_map(|s| s.trim().parse::<SocketAddr>().ok())
        .collect()
}

async fn resolve_stun_addr_async(derp: Option<&DerpRelaySpec>) -> Option<SocketAddr> {
    let relay = derp?;
    if relay.endpoint.trim().is_empty() {
        return None;
    }
    resolve_relay_socket_addr(relay, 3478)
        .await
        .ok()
        .map(|(addr, _)| addr)
}

/// Runs the unified multi-peer Tailscale/Headscale P2P BoringTun + TLS DERP + STUN + Disco dataplane loop.
#[allow(clippy::too_many_arguments)]
pub async fn run_mesh_dataplane_loop(
    self_priv_32: [u8; 32],
    assigned_ipv4: Option<Ipv4Addr>,
    udp: Arc<UdpSocket>,
    mut topology_rx: watch::Receiver<Arc<PublicTunnelSpec>>,
    mut tun_outbound_rx: mpsc::Receiver<Vec<u8>>,
    tun_inbound_tx: mpsc::Sender<Vec<u8>>,
    telemetry: Arc<RwLock<MeshTelemetrySnapshot>>,
    protector: Option<SocketProtector>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let local_udp_port = udp.local_addr().map(|a| a.port()).unwrap_or(0);
    let initial_spec = topology_rx.borrow().clone();

    let has_protector = protector.is_some();
    let udp_protector = protector.clone();
    #[cfg(unix)]
    if let Some(ref protect_fn) = udp_protector {
        use std::os::fd::AsRawFd;
        let _ = protect_fn(udp.as_raw_fd());
    }
    let (derp_spec_tx, derp_spec_rx) = watch::channel(initial_spec.derp_relay.clone());
    let (derp_in_tx, mut derp_in_rx) = mpsc::channel::<([u8; 32], Vec<u8>)>(4096);
    let derp_handle = spawn_derp_client(
        self_priv_32,
        derp_spec_rx,
        derp_in_tx,
        protector,
        stop_rx.clone(),
    );

    let initial_stun_target = resolve_stun_addr_async(initial_spec.derp_relay.as_ref()).await;
    let mut state = MeshState::new(
        self_priv_32,
        local_udp_port,
        assigned_ipv4,
        has_protector,
        &initial_spec,
        initial_stun_target,
    );

    // Publish initial Disco key & local LAN endpoints immediately before first STUN reply arrives
    if let Ok(mut snap) = telemetry.write() {
        snap.disco_public_key = Some(state.self_disco_str.clone());
        snap.discovered_endpoints = state
            .discovered_endpoints
            .iter()
            .map(ToString::to_string)
            .collect();
    }

    // Track last 4 sent STUN transaction IDs so retries never overwrite an in-flight STUN response
    // and unsolicited spoofed STUN packets are strictly rejected.
    let mut recent_stun_txs: [Option<[u8; 12]>; 4] = [None; 4];
    let mut stun_tx_slot: usize = 0;
    if let Some(stun_addr) = state.stun_target {
        let (tx_id, req_pkt) = build_stun_binding_request();
        recent_stun_txs[stun_tx_slot] = Some(tx_id);
        stun_tx_slot = (stun_tx_slot + 1) % recent_stun_txs.len();
        let _ = udp.send_to(&req_pkt, stun_addr).await;
    }

    let mut udp_buf = vec![0u8; MAX_PACKET_BUF];
    let mut scratch_buf = vec![0u8; MAX_PACKET_BUF];

    let mut wg_timer = tokio::time::interval(Duration::from_millis(250));
    wg_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut stats_timer = tokio::time::interval(Duration::from_secs(1));
    stats_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut stun_timer = tokio::time::interval(Duration::from_secs(25));
    stun_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let _ = stun_timer.tick().await;

    let mut early_stun_retry = Box::pin(tokio::time::sleep(Duration::from_millis(700)));
    let mut early_stun_done = false;

    let mut prev_rx_bytes: u64 = 0;
    let mut prev_tx_bytes: u64 = 0;
    let mut prev_tick = Instant::now();

    info!(
        disco = %state.self_disco_str,
        peers = state.peers_by_pub.len(),
        udp_port = local_udp_port,
        "NexusWAN Tailscale P2P + DERP mesh dataplane started"
    );

    loop {
        tokio::select! {
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    break;
                }
            }

            _ = &mut early_stun_retry, if !early_stun_done => {
                early_stun_done = true;
                if state.stun_mapped.is_none() {
                    if let Some(stun_addr) = state.stun_target {
                        let (tx_id, req_pkt) = build_stun_binding_request();
                        recent_stun_txs[stun_tx_slot] = Some(tx_id);
                        stun_tx_slot = (stun_tx_slot + 1) % recent_stun_txs.len();
                        let _ = udp.send_to(&req_pkt, stun_addr).await;
                    }
                }
            }

            // 0ms dynamic topology / peer / route / firewall hot-reload
            changed = topology_rx.changed() => {
                if changed.is_ok() {
                    let next_spec = topology_rx.borrow().clone();
                    let _ = derp_spec_tx.send(next_spec.derp_relay.clone());
                    let next_stun = resolve_stun_addr_async(next_spec.derp_relay.as_ref()).await;
                    state.apply_topology(&next_spec, next_stun);
                }
            }

            // Outbound IP packet from local OS TUN / Subnet Router / Android TUN
            maybe_plain = tun_outbound_rx.recv() => {
                let Some(plain_pkt) = maybe_plain else {
                    break;
                };
                if plain_pkt.len() < 20 || (plain_pkt[0] >> 4) != 4 {
                    continue;
                }

                // Hard runtime loop breaker: if an outer UDP packet sent by our own `local_udp_port`
                // ever gets routed back into the TUN interface by the OS kernel, drop it on the very
                // first packet and quarantine that destination endpoint immediately!
                if state.local_udp_port > 0 {
                    if let Some(p) = parse_ipv4_l4(&plain_pkt) {
                        if p.proto == 17
                            && !p.is_non_initial_frag
                            && p.sport == state.local_udp_port
                            && (state.assigned_ipv4.is_none() || Some(p.src_ip) == state.assigned_ipv4)
                        {
                            let ihl = ((plain_pkt[0] & 0x0f) as usize) * 4;
                            let udp_payload = if plain_pkt.len() >= ihl + 8 {
                                &plain_pkt[ihl + 8..]
                            } else {
                                &[]
                            };
                            let looped_dst = SocketAddr::new(IpAddr::V4(p.dst_ip), p.dport);
                            if is_disco_packet(udp_payload)
                                || is_stun_packet(udp_payload)
                                || state.has_peer_endpoint(looped_dst)
                            {
                                state.quarantine_looped_endpoint(looped_dst);
                                continue;
                            }
                        }
                    }
                }

                let now = Instant::now();
                state.firewall.record_outbound(&plain_pkt, now);

                let dst_ip = Ipv4Addr::new(plain_pkt[16], plain_pkt[17], plain_pkt[18], plain_pkt[19]);
                let Some(peer_pub) = state.route_peer_for_dst_v4(dst_ip) else {
                    continue;
                };

                let mut to_send: Option<Vec<u8>> = None;
                if let Some(peer) = state.peers_by_pub.get_mut(&peer_pub) {
                    if let TunnResult::WriteToNetwork(enc) =
                        peer.tunn.encapsulate(&plain_pkt, &mut scratch_buf)
                    {
                        to_send = Some(enc.to_vec());
                    }
                }
                if let Some(enc_pkt) = to_send {
                    let derp_up = derp_handle.connected.load(Ordering::Relaxed);
                    dispatch_encrypted_to_peer(
                        &mut state,
                        peer_pub,
                        &enc_pkt,
                        &udp,
                        &derp_handle.outbound_tx,
                        derp_up,
                        now,
                    )
                    .await;
                }
            }

            // Inbound packet over outer UDP socket (STUN, Disco P2P, or Direct WireGuard)
            udp_res = udp.recv_from(&mut udp_buf) => {
                if let Ok((n, src_addr)) = udp_res {
                    if n > 0 {
                        let pkt = &udp_buf[..n];
                        let now = Instant::now();
                        if is_stun_packet(pkt) {
                            if let Some((rx_txid, mapped)) = parse_stun_binding_response(pkt) {
                                if recent_stun_txs.contains(&Some(rx_txid))
                                    && state.stun_mapped != Some(mapped)
                                {
                                    info!(stun_endpoint = %mapped, "Discovered public UDP endpoint via STUN");
                                    state.stun_mapped = Some(mapped);
                                    state.refresh_discovered_endpoints();
                                }
                            }
                        } else if is_disco_packet(pkt) {
                            handle_inbound_disco_udp(
                                &mut state,
                                pkt,
                                src_addr,
                                &udp,
                                now,
                            )
                            .await;
                        } else if n >= 32 {
                            handle_inbound_wg_udp(
                                &mut state,
                                pkt,
                                src_addr,
                                &mut scratch_buf,
                                &udp,
                                &tun_inbound_tx,
                                now,
                            )
                            .await;
                        }
                    }
                }
            }

            // Inbound packet relayed over self-hosted TLS DERP (Disco signaling or Relayed WireGuard)
            Some((src_peer_pub, pkt)) = derp_in_rx.recv() => {
                let now = Instant::now();
                if is_disco_packet(&pkt) {
                    handle_inbound_disco_derp(
                        &mut state,
                        src_peer_pub,
                        &pkt,
                        &udp,
                        &derp_handle.outbound_tx,
                        now,
                    )
                    .await;
                } else if pkt.len() >= 32 {
                    handle_inbound_wg_derp(
                        &mut state,
                        src_peer_pub,
                        &pkt,
                        &mut scratch_buf,
                        &udp,
                        &derp_handle.outbound_tx,
                        &tun_inbound_tx,
                        now,
                    )
                    .await;
                }
            }

            // 250ms per-peer WireGuard timers + Disco direct-path NAT keepalives
            _ = wg_timer.tick() => {
                let now = Instant::now();
                let peer_keys: Vec<[u8; 32]> = state.peers_by_pub.keys().copied().collect();
                for pk in peer_keys {
                    let mut timer_pkt: Option<Vec<u8>> = None;
                    let mut need_disco_keepalive: Option<(SocketAddr, [u8; 32])> = None;

                    if let Some(peer) = state.peers_by_pub.get_mut(&pk) {
                        if let TunnResult::WriteToNetwork(packet) =
                            peer.tunn.update_timers(&mut scratch_buf)
                        {
                            timer_pkt = Some(packet.to_vec());
                        }
                        peer.pending_pings
                            .retain(|_, (_, sent)| now.duration_since(*sent) <= Duration::from_secs(10));

                        if let (Some(direct_addr), Some(peer_dk)) =
                            (peer.has_active_direct_path(now), peer.disco_pub)
                        {
                            let due = peer
                                .last_disco_probe
                                .map(|t| now.duration_since(t) >= DISCO_KEEPALIVE_INTERVAL)
                                .unwrap_or(true);
                            if due {
                                peer.last_disco_probe = Some(now);
                                need_disco_keepalive = Some((direct_addr, peer_dk));
                            }
                        }
                    }

                    if let Some(pkt) = timer_pkt {
                        let derp_up = derp_handle.connected.load(Ordering::Relaxed);
                        dispatch_encrypted_to_peer(
                            &mut state,
                            pk,
                            &pkt,
                            &udp,
                            &derp_handle.outbound_tx,
                            derp_up,
                            now,
                        )
                        .await;
                    }

                    if let Some((direct_addr, peer_dk)) = need_disco_keepalive {
                        send_disco_ping_udp(&mut state, pk, peer_dk, direct_addr, &udp, now).await;
                    }
                }
            }

            // 25s periodic STUN refresh (maintains NAT mapping & adapts to Wi-Fi/5G/Ethernet NIC roam)
            _ = stun_timer.tick() => {
                #[cfg(unix)]
                if let Some(ref protect_fn) = udp_protector {
                    use std::os::fd::AsRawFd;
                    let _ = protect_fn(udp.as_raw_fd());
                }
                state.refresh_discovered_endpoints();
                if let Some(stun_addr) = state.stun_target {
                    let (tx_id, req_pkt) = build_stun_binding_request();
                    recent_stun_txs[stun_tx_slot] = Some(tx_id);
                    stun_tx_slot = (stun_tx_slot + 1) % recent_stun_txs.len();
                    let _ = udp.send_to(&req_pkt, stun_addr).await;
                }
            }

            // 1s aggregate telemetry & P2P direct peer counter
            _ = stats_timer.tick() => {
                let now = Instant::now();
                let elapsed = now.duration_since(prev_tick).as_secs_f64().max(0.2);
                prev_tick = now;

                let mut total_rx: u64 = 0;
                let mut total_tx: u64 = 0;
                let mut min_hs_age: Option<u64> = None;
                let mut best_rtt: Option<u32> = None;
                let mut direct_count: u32 = 0;
                let mut max_loss: f32 = 0.0;

                for peer in state.peers_by_pub.values() {
                    let (last_hs, tx_usize, rx_usize, loss, wg_rtt) = peer.tunn.stats();
                    total_rx = total_rx.saturating_add(rx_usize as u64);
                    total_tx = total_tx.saturating_add(tx_usize as u64);

                    if let Some(age) = last_hs.map(|d| d.as_secs()) {
                        min_hs_age = Some(min_hs_age.map(|cur| cur.min(age)).unwrap_or(age));
                    }
                    if peer.has_active_direct_path(now).is_some() {
                        direct_count += 1;
                    }
                    if let Some(rtt) = peer.disco_rtt_ms.or(wg_rtt) {
                        best_rtt = Some(best_rtt.map(|cur| cur.min(rtt)).unwrap_or(rtt));
                    }
                    max_loss = max_loss.max((loss * 100.0).clamp(0.0, 100.0));
                }

                let rx_bps = ((total_rx.saturating_sub(prev_rx_bytes)) as f64 / elapsed) as u64;
                let tx_bps = ((total_tx.saturating_sub(prev_tx_bytes)) as f64 / elapsed) as u64;
                prev_rx_bytes = total_rx;
                prev_tx_bytes = total_tx;

                if let Ok(mut snap) = telemetry.write() {
                    snap.rx_bytes = total_rx;
                    snap.tx_bytes = total_tx;
                    snap.rx_bps = rx_bps;
                    snap.tx_bps = tx_bps;
                    snap.last_handshake_ago_sec = min_hs_age;
                    snap.handshake_rtt_ms = best_rtt;
                    snap.packet_loss_pct = max_loss;
                    snap.disco_public_key = Some(state.self_disco_str.clone());
                    snap.discovered_endpoints = state
                        .discovered_endpoints
                        .iter()
                        .map(ToString::to_string)
                        .collect();
                    snap.derp_connected = derp_handle.connected.load(Ordering::Relaxed);
                    snap.p2p_direct_peers = direct_count;
                }
            }
        }
    }
}

async fn dispatch_encrypted_to_peer(
    state: &mut MeshState,
    peer_pub: [u8; 32],
    encrypted: &[u8],
    udp: &UdpSocket,
    derp_tx: &mpsc::Sender<([u8; 32], Vec<u8>)>,
    derp_connected: bool,
    now: Instant,
) {
    let mut direct_target: Option<SocketAddr> = None;
    let mut stale_best_addr: Option<SocketAddr> = None;
    let mut all_known_eps: Vec<SocketAddr> = Vec::new();
    let mut probe_plan: Option<(Option<[u8; 32]>, Vec<SocketAddr>)> = None;

    if let Some(peer) = state.peers_by_pub.get_mut(&peer_pub) {
        stale_best_addr = peer.best_addr.map(|(a, _)| a);
        all_known_eps = peer.known_endpoints.clone();
        if let Some(addr) = peer.has_active_direct_path(now) {
            direct_target = Some(addr);
        } else {
            let should_probe = peer
                .last_disco_probe
                .map(|t| now.duration_since(t) >= DISCO_PROBE_COOLDOWN)
                .unwrap_or(true);
            if should_probe {
                peer.last_disco_probe = Some(now);
                probe_plan = Some((peer.disco_pub, peer.known_endpoints.clone()));
            }
        }
    }

    if let Some(addr) = direct_target {
        if state.is_allowed_underlay_endpoint(addr) {
            let _ = udp.send_to(encrypted, addr).await;
            // Mirror tiny WireGuard Handshake packets (Type 1/2) over DERP only when DERP is actually online.
            if derp_connected && matches!(encrypted.first(), Some(1 | 2)) {
                let _ = derp_tx.try_send((peer_pub, encrypted.to_vec()));
            }
            return;
        }
        state.quarantine_looped_endpoint(addr);
    }

    if derp_connected {
        // Immediate 0ms DERP relay fallback while Disco re-verifies direct UDP
        let _ = derp_tx.try_send((peer_pub, encrypted.to_vec()));
        // Also optimistically send to last-known direct UDP endpoint on handshakes or expired leases for 0ms latency
        if let Some(prev_addr) = stale_best_addr.filter(|a| state.is_allowed_underlay_endpoint(*a)) {
            let _ = udp.send_to(encrypted, prev_addr).await;
        }
    } else {
        // DERP relay is offline/unreachable: NEVER drop packets into disconnected `derp_tx`!
        // Dispatch directly over UDP to last-known `best_addr` or known candidate endpoints immediately.
        if let Some(prev_addr) = stale_best_addr.filter(|a| state.is_allowed_underlay_endpoint(*a)) {
            let _ = udp.send_to(encrypted, prev_addr).await;
        } else {
            for ep in all_known_eps
                .iter()
                .filter(|a| state.is_allowed_underlay_endpoint(**a))
                .take(3)
            {
                let _ = udp.send_to(encrypted, *ep).await;
            }
        }
    }

    // Concurrently trigger Disco UDP hole-punching (+ CallMeMaybe over DERP if DERP is online)
    if let Some((maybe_disco_pub, candidate_eps)) = probe_plan {
        if let Some(peer_dk) = maybe_disco_pub {
            for ep in &candidate_eps {
                if state.is_allowed_underlay_endpoint(*ep) {
                    send_disco_ping_udp(state, peer_pub, peer_dk, *ep, udp, now).await;
                }
            }
            if derp_connected && !state.discovered_endpoints.is_empty() {
                let cmm = DiscoMessage::CallMeMaybe {
                    my_number: state.discovered_endpoints.clone(),
                };
                if let Some(sealed) = seal_disco_message(
                    &state.self_disco_sec,
                    &state.self_disco_pub,
                    &peer_dk,
                    &cmm,
                ) {
                    let _ = derp_tx.try_send((peer_pub, sealed));
                }
            }
        } else if derp_connected && encrypted.first() == Some(&1) {
            if let Some(first_ep) = candidate_eps
                .iter()
                .find(|ep| state.is_allowed_underlay_endpoint(**ep))
            {
                let _ = udp.send_to(encrypted, *first_ep).await;
            }
        }
    }
}

async fn send_disco_ping_udp(
    state: &mut MeshState,
    peer_pub: [u8; 32],
    peer_disco_pub: [u8; 32],
    target_addr: SocketAddr,
    udp: &UdpSocket,
    now: Instant,
) {
    if !state.is_allowed_underlay_endpoint(target_addr) {
        return;
    }
    let mut tx_id = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut tx_id);
    let ping = DiscoMessage::Ping {
        tx_id,
        node_key: Some(state.self_node_pub),
    };
    if let Some(sealed) = seal_disco_message(
        &state.self_disco_sec,
        &state.self_disco_pub,
        &peer_disco_pub,
        &ping,
    ) {
        if let Some(peer) = state.peers_by_pub.get_mut(&peer_pub) {
            if peer.pending_pings.len() >= MAX_PENDING_DISCO_PINGS {
                peer.pending_pings
                    .retain(|_, (_, sent)| now.duration_since(*sent) <= Duration::from_secs(5));
                if peer.pending_pings.len() >= MAX_PENDING_DISCO_PINGS {
                    peer.pending_pings.clear();
                }
            }
            peer.pending_pings.insert(tx_id, (target_addr, now));
        }
        let _ = udp.send_to(&sealed, target_addr).await;
    }
}

async fn handle_inbound_disco_udp(
    state: &mut MeshState,
    pkt: &[u8],
    src_addr: SocketAddr,
    udp: &UdpSocket,
    now: Instant,
) {
    if !state.is_allowed_underlay_endpoint(src_addr) {
        return;
    }
    let Some((sender_disco_pub, msg)) = open_disco_message(&state.self_disco_sec, pkt) else {
        return;
    };
    if sender_disco_pub == state.self_disco_pub {
        return;
    }

    // Resolve peer by known Disco key, or learn Disco key dynamically from authenticated netmap NodeKey in Ping!
    let mut resolved_pub = state.disco_to_pub.get(&sender_disco_pub).copied();
    if resolved_pub.is_none() {
        if let DiscoMessage::Ping {
            node_key: Some(nk), ..
        } = &msg
        {
            if *nk != state.self_node_pub {
                if let Some(peer) = state.peers_by_pub.get_mut(nk) {
                    peer.disco_pub = Some(sender_disco_pub);
                    state.disco_to_pub.insert(sender_disco_pub, *nk);
                    resolved_pub = Some(*nk);
                }
            }
        }
    }

    match msg {
        DiscoMessage::Ping { tx_id, .. } => {
            // Always reply with Disco Pong over UDP echoing caller's observed SocketAddr
            let pong = DiscoMessage::Pong {
                tx_id,
                src: src_addr,
            };
            if let Some(sealed) = seal_disco_message(
                &state.self_disco_sec,
                &state.self_disco_pub,
                &sender_disco_pub,
                &pong,
            ) {
                let _ = udp.send_to(&sealed, src_addr).await;
            }

            if let Some(pk) = resolved_pub {
                let need_reverse_ping = if let Some(peer) = state.peers_by_pub.get_mut(&pk) {
                    peer.merge_endpoint(src_addr);
                    let recently_pinged = peer.pending_pings.values().any(|(a, sent)| {
                        *a == src_addr && now.duration_since(*sent) < Duration::from_secs(1)
                    });
                    peer.has_active_direct_path(now) != Some(src_addr) && !recently_pinged
                } else {
                    false
                };
                if need_reverse_ping {
                    send_disco_ping_udp(state, pk, sender_disco_pub, src_addr, udp, now).await;
                }
            }
        }
        DiscoMessage::Pong { tx_id, .. } => {
            if let Some(pk) = resolved_pub {
                if let Some(peer) = state.peers_by_pub.get_mut(&pk) {
                    let measured_rtt = peer.pending_pings.remove(&tx_id).map(|(_, sent_at)| {
                        now.duration_since(sent_at).as_millis().min(60_000) as u32
                    });
                    let cur_direct = peer.has_active_direct_path(now);
                    let should_adopt = match (cur_direct, peer.disco_rtt_ms, measured_rtt) {
                        (None, _, _) => true,
                        (Some(cur_addr), _, _) if cur_addr == src_addr => true,
                        (Some(_), Some(cur_rtt), Some(new_rtt)) => new_rtt <= cur_rtt.saturating_add(2),
                        (Some(_), None, _) => true,
                        _ => false,
                    };
                    peer.merge_endpoint(src_addr);
                    if should_adopt {
                        if let Some(rtt) = measured_rtt {
                            peer.disco_rtt_ms = Some(rtt);
                        }
                        peer.best_addr = Some((src_addr, now));
                        if cur_direct.is_none() {
                            info!(
                                peer_addr = %src_addr,
                                rtt_ms = ?peer.disco_rtt_ms,
                                "Upgraded Tailscale peer path from DERP relay to Direct P2P UDP"
                            );
                        }
                    }
                }
                if state
                    .peers_by_pub
                    .get(&pk)
                    .and_then(|p| p.best_addr)
                    .map(|(a, _)| a == src_addr)
                    .unwrap_or(false)
                {
                    state.cache_peer_addr(src_addr, pk);
                }
            }
        }
        DiscoMessage::CallMeMaybe { my_number } => {
            if let Some(pk) = resolved_pub {
                let valid_eps: Vec<SocketAddr> = my_number
                    .into_iter()
                    .filter(|addr| state.is_allowed_underlay_endpoint(*addr))
                    .collect();
                let mut targets = Vec::new();
                if let Some(peer) = state.peers_by_pub.get_mut(&pk) {
                    for addr in valid_eps {
                        peer.merge_endpoint(addr);
                    }
                    targets = peer.known_endpoints.clone();
                }
                for ep in targets {
                    send_disco_ping_udp(state, pk, sender_disco_pub, ep, udp, now).await;
                }
            }
        }
    }
}

async fn handle_inbound_disco_derp(
    state: &mut MeshState,
    src_peer_pub: [u8; 32],
    pkt: &[u8],
    udp: &UdpSocket,
    derp_tx: &mpsc::Sender<([u8; 32], Vec<u8>)>,
    now: Instant,
) {
    let Some((sender_disco_pub, msg)) = open_disco_message(&state.self_disco_sec, pkt) else {
        return;
    };
    if sender_disco_pub == state.self_disco_pub {
        return;
    }

    // DERP cryptographically authenticates `src_peer_pub`, so we can safely bind `sender_disco_pub` to this peer!
    let Some(known_peer) = state.peers_by_pub.get_mut(&src_peer_pub) else {
        return;
    };
    if known_peer.disco_pub != Some(sender_disco_pub) {
        if let Some(old_dk) = known_peer.disco_pub {
            state.disco_to_pub.remove(&old_dk);
        }
        known_peer.disco_pub = Some(sender_disco_pub);
        state.disco_to_pub.insert(sender_disco_pub, src_peer_pub);
    }

    match msg {
        DiscoMessage::Ping { tx_id, .. } => {
            let pong = DiscoMessage::Pong {
                tx_id,
                src: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            };
            if let Some(sealed) = seal_disco_message(
                &state.self_disco_sec,
                &state.self_disco_pub,
                &sender_disco_pub,
                &pong,
            ) {
                let _ = derp_tx.try_send((src_peer_pub, sealed));
            }
        }
        DiscoMessage::CallMeMaybe { my_number } => {
            let valid_eps: Vec<SocketAddr> = my_number
                .into_iter()
                .filter(|addr| state.is_allowed_underlay_endpoint(*addr))
                .collect();
            let mut targets = Vec::new();
            if let Some(peer) = state.peers_by_pub.get_mut(&src_peer_pub) {
                if !valid_eps.is_empty() {
                    if let Some((cur_best, _)) = peer.best_addr {
                        if !valid_eps.contains(&cur_best) {
                            // Peer reconnected on a new ephemeral UDP port or roamed networks; invalidate stale UDP target
                            peer.best_addr = None;
                        }
                    }
                }
                for addr in valid_eps {
                    peer.merge_endpoint(addr);
                }
                targets = peer.known_endpoints.clone();
            }
            for ep in targets {
                send_disco_ping_udp(state, src_peer_pub, sender_disco_pub, ep, udp, now).await;
            }
        }
        DiscoMessage::Pong { .. } => {}
    }
}

async fn handle_inbound_wg_udp(
    state: &mut MeshState,
    pkt: &[u8],
    src_addr: SocketAddr,
    scratch_buf: &mut [u8],
    udp: &UdpSocket,
    tun_inbound_tx: &mpsc::Sender<Vec<u8>>,
    now: Instant,
) {
    if !state.is_allowed_underlay_endpoint(src_addr) {
        return;
    }
    let msg_type = pkt[0];
    let target_peer_pub: Option<[u8; 32]> = match msg_type {
        2 if pkt.len() >= 12 => {
            let idx = u32::from_le_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]) >> 8;
            state.slots_to_pub.get(&idx).copied()
        }
        3 | 4 if pkt.len() >= 8 => {
            let idx = u32::from_le_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]) >> 8;
            state.slots_to_pub.get(&idx).copied()
        }
        1 => {
            // WireGuard Type 1 HandshakeInitiation: try cached addr fast-path, else scan active mesh peers
            let mut matched = None;
            if let Some(cached_pk) = state.addr_to_pub.get(&src_addr).copied() {
                if let Some(peer) = state.peers_by_pub.get_mut(&cached_pk) {
                    if let TunnResult::WriteToNetwork(reply) =
                        peer.tunn.decapsulate(Some(src_addr.ip()), pkt, scratch_buf)
                    {
                        let reply_vec = reply.to_vec();
                        peer.merge_endpoint(src_addr);
                        peer.best_addr = Some((src_addr, now));
                        let _ = udp.send_to(&reply_vec, src_addr).await;
                        flush_queued_wg_udp(peer, src_addr, scratch_buf, udp).await;
                        return;
                    }
                }
            }
            for (pk, peer) in state.peers_by_pub.iter_mut() {
                if let TunnResult::WriteToNetwork(reply) =
                    peer.tunn.decapsulate(Some(src_addr.ip()), pkt, scratch_buf)
                {
                    let reply_vec = reply.to_vec();
                    peer.merge_endpoint(src_addr);
                    peer.best_addr = Some((src_addr, now));
                    let _ = udp.send_to(&reply_vec, src_addr).await;
                    flush_queued_wg_udp(peer, src_addr, scratch_buf, udp).await;
                    matched = Some(*pk);
                    break;
                }
            }
            if let Some(pk) = matched {
                state.cache_peer_addr(src_addr, pk);
            }
            return;
        }
        _ => None,
    };

    let Some(pk) = target_peer_pub else {
        return;
    };

    let mut plain_deliver: Option<Vec<u8>> = None;
    let mut refresh_cached_addr = false;
    if let Some(peer) = state.peers_by_pub.get_mut(&pk) {
        match peer.tunn.decapsulate(Some(src_addr.ip()), pkt, scratch_buf) {
            TunnResult::WriteToNetwork(reply) => {
                let reply_vec = reply.to_vec();
                peer.merge_endpoint(src_addr);
                peer.best_addr = Some((src_addr, now));
                refresh_cached_addr = true;
                let _ = udp.send_to(&reply_vec, src_addr).await;
                flush_queued_wg_udp(peer, src_addr, scratch_buf, udp).await;
            }
            TunnResult::WriteToTunnelV4(plain_ip, src_v4) => {
                peer.merge_endpoint(src_addr);
                peer.best_addr = Some((src_addr, now));
                refresh_cached_addr = true;
                if peer.matches_ip(src_v4).is_some() {
                    plain_deliver = Some(plain_ip.to_vec());
                } else {
                    debug!(%src_v4, "Dropped spoofed source IP from mesh peer over UDP");
                }
            }
            TunnResult::WriteToTunnelV6(_, src_v6) => {
                debug!(%src_v6, "Dropped unconfigured IPv6 packet from mesh peer over UDP");
            }
            TunnResult::Done if msg_type == 4 => {
                // Authenticated WireGuard empty keepalive packet: refresh direct UDP lease
                peer.merge_endpoint(src_addr);
                peer.best_addr = Some((src_addr, now));
                refresh_cached_addr = true;
            }
            _ => {}
        }
    }
    if refresh_cached_addr {
        state.cache_peer_addr(src_addr, pk);
    }

    if let Some(plain_pkt) = plain_deliver {
        if state.firewall.allow_inbound(&plain_pkt, now) {
            let _ = tun_inbound_tx.try_send(plain_pkt);
        }
    }
}

async fn flush_queued_wg_udp(
    peer: &mut PeerSession,
    dst_addr: SocketAddr,
    scratch_buf: &mut [u8],
    udp: &UdpSocket,
) {
    while let TunnResult::WriteToNetwork(queued) = peer.tunn.decapsulate(None, &[], scratch_buf) {
        let vec = queued.to_vec();
        let _ = udp.send_to(&vec, dst_addr).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_inbound_wg_derp(
    state: &mut MeshState,
    src_peer_pub: [u8; 32],
    pkt: &[u8],
    scratch_buf: &mut [u8],
    udp: &UdpSocket,
    derp_tx: &mpsc::Sender<([u8; 32], Vec<u8>)>,
    tun_inbound_tx: &mpsc::Sender<Vec<u8>>,
    now: Instant,
) {
    let mut outbound_replies: Vec<Vec<u8>> = Vec::new();
    let mut plain_deliver: Option<Vec<u8>> = None;

    if let Some(peer) = state.peers_by_pub.get_mut(&src_peer_pub) {
        match peer.tunn.decapsulate(None, pkt, scratch_buf) {
            TunnResult::WriteToNetwork(reply) => {
                outbound_replies.push(reply.to_vec());
                while let TunnResult::WriteToNetwork(queued) =
                    peer.tunn.decapsulate(None, &[], scratch_buf)
                {
                    outbound_replies.push(queued.to_vec());
                }
            }
            TunnResult::WriteToTunnelV4(plain_ip, src_v4) => {
                if peer.matches_ip(src_v4).is_some() {
                    plain_deliver = Some(plain_ip.to_vec());
                } else {
                    debug!(%src_v4, "Dropped spoofed source IP from mesh peer over DERP");
                }
            }
            TunnResult::WriteToTunnelV6(_, src_v6) => {
                debug!(%src_v6, "Dropped unconfigured IPv6 packet from mesh peer over DERP");
            }
            _ => {}
        }
    }

    for reply_pkt in outbound_replies {
        // Peer reached us over DERP (e.g. fresh HandshakeInitiation after port change or network roam):
        // always mirror handshake/control replies back over DERP if `dispatch_encrypted_to_peer` took a cached UDP fast-path!
        let had_direct = state
            .peers_by_pub
            .get(&src_peer_pub)
            .and_then(|p| p.has_active_direct_path(now))
            .is_some();
        dispatch_encrypted_to_peer(state, src_peer_pub, &reply_pkt, udp, derp_tx, true, now).await;
        if had_direct {
            let _ = derp_tx.try_send((src_peer_pub, reply_pkt));
        }
    }

    if let Some(plain_pkt) = plain_deliver {
        if state.firewall.allow_inbound(&plain_pkt, now) {
            let _ = tun_inbound_tx.try_send(plain_pkt);
        }
    }
}
