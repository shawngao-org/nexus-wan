use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::error::{ClientError, ClientResult};

pub fn default_driver_type() -> String {
    "wireguard".to_string()
}

pub fn is_tailscale_mesh_driver(driver: &str) -> bool {
    driver.eq_ignore_ascii_case("headscale") || driver.eq_ignore_ascii_case("tailscale")
}

/// Returns `true` if `ip` is loopback, link-local (including `169.254.169.254` cloud IMDS),
/// `0.0.0.0/8`, multicast, or broadcast, and therefore must never be forwarded by a LAN Subnet Router.
#[inline]
pub fn is_forbidden_subnet_router_dst_v4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_broadcast()
        || oct[0] == 0
        || (oct[0] == 169 && oct[1] == 254)
}

/// Shared parsed IPv4 CIDR representation used across routing, firewall, and subnet router modules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Cidr {
    pub ip: Ipv4Addr,
    pub network: u32,
    pub mask: u32,
    pub prefix_len: u8,
}

impl Ipv4Cidr {
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.contains(':') {
            return None;
        }
        let (ip_str, pfx_len) = match trimmed.split_once('/') {
            Some((ip_part, bits_part)) => (ip_part.trim(), bits_part.trim().parse::<u8>().ok()?),
            None => (trimmed, 32),
        };
        if pfx_len > 32 {
            return None;
        }
        let ip: Ipv4Addr = ip_str.parse().ok()?;
        let mask = if pfx_len == 0 {
            0
        } else {
            u32::MAX << (32 - pfx_len)
        };
        let network = u32::from(ip) & mask;
        Some(Self {
            ip,
            network,
            mask,
            prefix_len: pfx_len,
        })
    }

    pub fn parse_strict(raw: &str) -> ClientResult<Self> {
        Self::parse(raw).ok_or_else(|| {
            ClientError::InvalidConfig(format!("无效的 IPv4 CIDR 地址: {}", raw.trim()))
        })
    }

    #[inline]
    pub fn netmask_v4(self) -> Ipv4Addr {
        Ipv4Addr::from(self.mask)
    }

    #[inline]
    pub fn canonical_subnet(self) -> String {
        format!("{}/{}", Ipv4Addr::from(self.network), self.prefix_len)
    }

    #[inline]
    pub fn contains(self, addr: Ipv4Addr) -> bool {
        (u32::from(addr) & self.mask) == self.network
    }
}

pub fn default_isolation_mode() -> String {
    "mesh".to_string()
}

pub fn default_mtu() -> u16 {
    1420
}

pub fn default_keepalive() -> u16 {
    25
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerpRelaySpec {
    #[serde(default)]
    pub region_id: i32,
    #[serde(default)]
    pub region_code: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub derp_port: u16,
    #[serde(default)]
    pub cert_sha256: String,
    #[serde(default)]
    pub server_public_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshPeerSpec {
    pub peer_id: String,
    #[serde(default)]
    pub name: String,
    pub public_key: String,
    #[serde(default)]
    pub disco_key: String,
    #[serde(default)]
    pub assigned_ip_v4: String,
    #[serde(default)]
    pub endpoints: Vec<String>,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub online: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledFirewallRuleSpec {
    #[serde(default)]
    pub rule_id: String,
    #[serde(default)]
    pub priority: i32,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub src_cidrs: Vec<String>,
    #[serde(default)]
    pub dst_cidrs: Vec<String>,
    #[serde(default)]
    pub port_range: String,
}

/// Public tunnel parameters received from NexusWAN Server (shared across Daemon, CLI, Desktop GUI, and Android JNI).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicTunnelSpec {
    pub network_id: String,
    pub network_name: String,
    #[serde(default = "default_driver_type")]
    pub driver_type: String,
    pub config_version: i32,
    #[serde(default)]
    pub topology_hash: String,
    #[serde(default = "default_isolation_mode")]
    pub isolation_mode: String,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub dns: Vec<String>,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default)]
    pub server_public_key: String,
    #[serde(default)]
    pub preshared_key: Option<String>,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub routed_subnets: Vec<String>,
    #[serde(default = "default_keepalive")]
    pub persistent_keepalive: u16,
    #[serde(default)]
    pub derp_relay: Option<DerpRelaySpec>,
    #[serde(default)]
    pub mesh_peers: Vec<MeshPeerSpec>,
    #[serde(default)]
    pub firewall_rules: Vec<CompiledFirewallRuleSpec>,
}

impl PublicTunnelSpec {
    pub fn is_tailscale_mesh(&self) -> bool {
        is_tailscale_mesh_driver(&self.driver_type)
    }

    pub fn primary_underlay_endpoint(&self) -> &str {
        if self.is_tailscale_mesh() {
            self.derp_relay
                .as_ref()
                .map(|r| r.endpoint.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or(self.endpoint.trim())
        } else {
            self.endpoint.trim()
        }
    }

    pub fn has_ipv6_allowed_ips(&self) -> bool {
        self.allowed_ips.iter().any(|cidr| cidr.contains(':'))
    }
}

/// Live telemetry snapshot populated by `MeshEngine` across Desktop/CLI Daemon and Android JNI.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MeshTelemetrySnapshot {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub last_handshake_ago_sec: Option<u64>,
    pub handshake_rtt_ms: Option<u32>,
    pub packet_loss_pct: f32,
    pub disco_public_key: Option<String>,
    pub discovered_endpoints: Vec<String>,
    pub derp_connected: bool,
    pub p2p_direct_peers: u32,
}
