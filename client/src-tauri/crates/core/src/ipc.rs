use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex as StdMutex, OnceLock};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::control_api::{ClientQuotaSnapshot, ClientTunnelConfig, LanPeerEntry};
use crate::error::{ClientError, ClientResult};
pub use crate::mesh_types::{
    CompiledFirewallRuleSpec, DerpRelaySpec, MeshPeerSpec, PublicTunnelSpec,
};

/// Maximum IPC binary frame size (256 KiB).
/// Using raw u32-big-endian length-prefixed frames completely defeats browser HTTP SSRF / DNS-rebinding attacks!
pub const MAX_IPC_FRAME_BYTES: usize = 256 * 1024;

#[cfg(unix)]
pub const UNIX_SOCKET_PATH: &str = "/var/run/nexuswan-daemon.sock";

pub const WINDOWS_LOOPBACK_ADDR: &str = "127.0.0.1:39993";

#[cfg(windows)]
pub const WINDOWS_SECRET_PATH: &str = r"C:\ProgramData\NexusWAN\ipc.secret";

/// Complete tunnel specification sent over authenticated local IPC to `nexuswan-daemon`.
/// The client's private_key is injected inside the Tauri Rust host or Daemon store and NEVER exposed to Webview JavaScript.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonTunnelSpec {
    pub profile_id: String,
    pub private_key: String,
    pub public: PublicTunnelSpec,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatusReport {
    pub running: bool,
    pub version: String,
    pub connected: bool,
    pub active_profile_id: Option<String>,
    pub active_network_name: Option<String>,
    pub interface_name: Option<String>,
    pub assigned_ip: Option<String>,
    #[serde(default)]
    pub binary_sha256: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub needs_upgrade: bool,
}

pub fn daemon_capabilities() -> Vec<String> {
    vec!["wireguard".to_string(), "headscale".to_string()]
}

/// Streams a file in 64 KiB chunks and returns its lowercase SHA-256 hex digest.
pub fn compute_file_sha256_hex(path: &Path) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Some(digest.iter().map(|b| format!("{b:02x}")).collect())
}

/// Returns the cached SHA-256 digest of the currently running executable.
pub fn current_executable_sha256() -> &'static str {
    static SELF_HASH: OnceLock<String> = OnceLock::new();
    SELF_HASH
        .get_or_init(|| {
            std::env::current_exe()
                .ok()
                .and_then(|p| compute_file_sha256_hex(&p))
                .unwrap_or_default()
        })
        .as_str()
}

/// Locates a bundled `nexuswan-daemon` binary shipped alongside the GUI or CLI executable
/// (e.g. `/Applications/NexusWAN.app/Contents/MacOS/nexuswan-daemon` or portable tarball dir).
pub fn locate_bundled_daemon_binary() -> Option<PathBuf> {
    let bin_name = if cfg!(windows) {
        "nexuswan-daemon.exe"
    } else {
        "nexuswan-daemon"
    };
    let current_exe = std::env::current_exe().ok()?;
    let dir = current_exe.parent()?;
    let sibling = dir.join(bin_name);
    if sibling.exists() && sibling != current_exe {
        return Some(sibling);
    }
    let resources = dir.join("../Resources").join(bin_name);
    if resources.exists() {
        return Some(resources);
    }
    None
}

/// Computes the SHA-256 of the bundled `nexuswan-daemon` binary, cached by `(path, len, mtime)`
/// so repeated 1-second UI polls incur zero disk reads while still detecting in-place `.app` updates.
pub fn bundled_daemon_sha256() -> Option<String> {
    type CacheKey = (PathBuf, u64, Option<SystemTime>);
    static CACHE: OnceLock<StdMutex<Option<(CacheKey, String)>>> = OnceLock::new();

    let bundled = locate_bundled_daemon_binary()?;
    let meta = std::fs::metadata(&bundled).ok()?;
    let key: CacheKey = (bundled.clone(), meta.len(), meta.modified().ok());

    let lock = CACHE.get_or_init(|| StdMutex::new(None));
    if let Ok(guard) = lock.lock() {
        if let Some((cached_key, cached_hash)) = guard.as_ref() {
            if *cached_key == key {
                return Some(cached_hash.clone());
            }
        }
    }

    let computed = compute_file_sha256_hex(&bundled)?;
    if let Ok(mut guard) = lock.lock() {
        *guard = Some((key, computed.clone()));
    }
    Some(computed)
}

/// Determines whether a running `nexuswan-daemon` is older than or mismatched with the caller's bundled daemon/version.
pub fn is_daemon_report_outdated(
    report: &DaemonStatusReport,
    expected_version: &str,
    bundled_sha256: Option<&str>,
) -> bool {
    if !report.running {
        return false;
    }
    if let Some(expected_hash) = bundled_sha256.filter(|h| !h.is_empty()) {
        if report.binary_sha256 != expected_hash {
            return true;
        }
    }
    if report.version != expected_version {
        return true;
    }
    if !report.capabilities.iter().any(|c| c == "headscale") {
        return true;
    }
    false
}

/// Evaluates and populates `report.needs_upgrade` against the caller's version and bundled daemon digest.
pub fn evaluate_daemon_upgrade_flag(report: &mut DaemonStatusReport, expected_version: &str) {
    let bundled_hash = bundled_daemon_sha256();
    report.needs_upgrade =
        is_daemon_report_outdated(report, expected_version, bundled_hash.as_deref());
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TunnelLiveMetrics {
    pub connected: bool,
    pub profile_id: Option<String>,
    pub interface_name: Option<String>,
    pub assigned_ip: Option<String>,
    #[serde(default)]
    pub driver_type: String,
    pub uptime_sec: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub last_handshake_ago_sec: Option<u64>,
    pub handshake_rtt_ms: Option<u32>,
    pub packet_loss_pct: f32,
    #[serde(default)]
    pub disco_public_key: Option<String>,
    #[serde(default)]
    pub discovered_endpoints: Vec<String>,
    #[serde(default)]
    pub derp_connected: bool,
    #[serde(default)]
    pub p2p_direct_peers: u32,
}

// --- Headless CLI Autonomous Management Payloads ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliJoinTokenInput {
    pub enroll_input: String,
    pub server_url: Option<String>,
    pub device_name: Option<String>,
    pub auto_connect: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliJoinLoginInput {
    pub server_url: String,
    pub access_token: String,
    pub network_id: String,
    pub device_name: Option<String>,
    pub auto_connect: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeadlessProfileView {
    pub profile_id: String,
    pub server_url: String,
    pub device_name: String,
    pub peer_id: String,
    pub public_key: String,
    pub sync_interval_sec: u64,
    pub auto_connect: bool,
    pub config: ClientTunnelConfig,
    pub quota_snapshot: ClientQuotaSnapshot,
    pub lan_peers: Vec<LanPeerEntry>,
    pub last_synced_epoch_sec: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliStateSnapshot {
    pub daemon: DaemonStatusReport,
    pub metrics: TunnelLiveMetrics,
    pub active_profile_id: Option<String>,
    pub profiles: Vec<HeadlessProfileView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", content = "payload")]
pub enum DaemonRequest {
    // Shared / Tauri GUI commands
    Status,
    Connect(DaemonTunnelSpec),
    HotReload(DaemonTunnelSpec),
    Disconnect,
    Metrics,

    // Headless CLI autonomous commands
    CliState,
    CliJoinToken(CliJoinTokenInput),
    CliJoinLogin(CliJoinLoginInput),
    CliUp { selector: Option<String> },
    CliDown,
    CliSync,
    CliLeave { selector: Option<String> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthDaemonEnvelope {
    pub ipc_secret: Option<String>,
    pub request: DaemonRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data")]
pub enum DaemonResponse {
    OkStatus(DaemonStatusReport),
    OkMetrics(TunnelLiveMetrics),
    OkCliState(Box<CliStateSnapshot>),
    OkAck { message: String },
    Error { message: String },
}

/// Writes a length-prefixed JSON frame (`[u32_be_len][json_bytes]`).
pub async fn write_ipc_frame<W, T>(writer: &mut W, msg: &T) -> ClientResult<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(msg)?;
    if payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(ClientError::InvalidConfig("IPC 消息体超出安全大小上限".into()));
    }
    let len = payload.len() as u32;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads a length-prefixed JSON frame (`[u32_be_len][json_bytes]`), rejecting malformed or HTTP headers immediately.
pub async fn read_ipc_frame<R, T>(reader: &mut R) -> ClientResult<T>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let frame_len = u32::from_be_bytes(len_buf) as usize;
    if frame_len == 0 || frame_len > MAX_IPC_FRAME_BYTES {
        return Err(ClientError::InvalidConfig(format!(
            "非法 IPC 帧长度: {frame_len}"
        )));
    }
    let mut buf = vec![0u8; frame_len];
    reader.read_exact(&mut buf).await?;
    let decoded = serde_json::from_slice(&buf)?;
    Ok(decoded)
}

/// Shared authenticated IPC client used by both Tauri GUI (`nexuswan-client`) and Headless CLI (`nexuswan`).
pub async fn send_daemon_request(request: DaemonRequest) -> ClientResult<DaemonResponse> {
    #[cfg(unix)]
    {
        use tokio::net::UnixStream;

        let mut stream = match tokio::time::timeout(
            Duration::from_millis(1500),
            UnixStream::connect(UNIX_SOCKET_PATH),
        )
        .await
        {
            Ok(Ok(s)) => s,
            _ => return Err(ClientError::DaemonUnavailable),
        };

        let envelope = AuthDaemonEnvelope {
            ipc_secret: None,
            request,
        };

        tokio::time::timeout(Duration::from_secs(20), async {
            write_ipc_frame(&mut stream, &envelope).await?;
            read_ipc_frame(&mut stream).await
        })
        .await
        .map_err(|_| ClientError::TunnelError("与后台守护服务通信超时".into()))?
    }

    #[cfg(windows)]
    {
        use tokio::net::TcpStream;

        let secret = std::fs::read_to_string(WINDOWS_SECRET_PATH)
            .map(|s| s.trim().to_string())
            .map_err(|_| ClientError::DaemonUnavailable)?;

        let mut stream = match tokio::time::timeout(
            Duration::from_millis(1500),
            TcpStream::connect(WINDOWS_LOOPBACK_ADDR),
        )
        .await
        {
            Ok(Ok(s)) => s,
            _ => return Err(ClientError::DaemonUnavailable),
        };

        let envelope = AuthDaemonEnvelope {
            ipc_secret: Some(secret),
            request,
        };

        tokio::time::timeout(Duration::from_secs(20), async {
            write_ipc_frame(&mut stream, &envelope).await?;
            read_ipc_frame(&mut stream).await
        })
        .await
        .map_err(|_| ClientError::TunnelError("与后台守护服务通信超时".into()))?
    }
}

/// Queries daemon status gracefully, returning `running: false` instead of throwing when daemon is offline.
pub async fn query_daemon_status_graceful() -> DaemonStatusReport {
    match send_daemon_request(DaemonRequest::Status).await {
        Ok(DaemonResponse::OkStatus(mut report)) => {
            evaluate_daemon_upgrade_flag(&mut report, env!("CARGO_PKG_VERSION"));
            report
        }
        _ => DaemonStatusReport {
            running: false,
            version: env!("CARGO_PKG_VERSION").to_string(),
            connected: false,
            active_profile_id: None,
            active_network_name: None,
            interface_name: None,
            assigned_ip: None,
            binary_sha256: String::new(),
            capabilities: Vec::new(),
            needs_upgrade: false,
        },
    }
}
