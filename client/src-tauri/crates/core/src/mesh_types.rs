use serde::{Deserialize, Serialize};

pub fn default_driver_type() -> String {
    "wireguard".to_string()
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
        self.driver_type.eq_ignore_ascii_case("headscale")
            || self.driver_type.eq_ignore_ascii_case("tailscale")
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
