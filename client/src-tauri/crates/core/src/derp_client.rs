use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use crypto_box::aead::Aead;
use crypto_box::{Nonce, PublicKey as BoxPublicKey, SalsaBox, SecretKey as BoxSecretKey};
use rand::RngCore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

use crate::crypto::constant_time_eq;
use crate::mesh_types::DerpRelaySpec;

/// DERP v2 magic header: `"DERP🔑"` (`0x44 0x45 0x52 0x50 0xf0 0x9f 0x94 0x91`).
const DERP_MAGIC: [u8; 8] = [0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91];
const MAX_DERP_FRAME_LEN: usize = 256 * 1024;
const MAX_HTTP_LINE_BYTES: usize = 4096;
const MAX_HTTP_HEADER_LINES: usize = 48;

const FRAME_SERVER_KEY: u8 = 0x01;
const FRAME_CLIENT_INFO: u8 = 0x02;
const FRAME_SERVER_INFO: u8 = 0x03;
const FRAME_SEND_PACKET: u8 = 0x04;
const FRAME_RECV_PACKET: u8 = 0x05;
const FRAME_KEEP_ALIVE: u8 = 0x06;
const FRAME_NOTE_PREFERRED: u8 = 0x07;
const FRAME_PEER_GONE: u8 = 0x08;
const FRAME_PEER_PRESENT: u8 = 0x09;
const FRAME_PING: u8 = 0x12;
const FRAME_PONG: u8 = 0x13;
const FRAME_HEALTH: u8 = 0x14;
const FRAME_RESTARTING: u8 = 0x15;

#[cfg(unix)]
pub type SocketProtector = Arc<dyn Fn(RawFd) -> Result<(), String> + Send + Sync>;

#[cfg(not(unix))]
pub type SocketProtector = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;

/// Creates an OS-native physical outbound interface binder (`IP_BOUND_IF` on macOS,
/// `SO_BINDTODEVICE` on Linux) for outer WireGuard / Disco UDP and DERP TCP sockets.
///
/// Binding outer underlay sockets directly to the physical default-route NIC (e.g. `en0` or `eth0`)
/// guarantees two critical properties simultaneously:
/// 1. Outer P2P UDP packets targeting a Subnet Router's physical LAN IP (e.g. `192.168.100.107` when
///    `192.168.100.0/24 -> utun5/nxw0` is active) exit via the physical NIC instead of looping into TUN.
/// 2. Outer DERP TCP & STUN UDP packets bypass third-party Fake-IP TUN proxies (e.g. Clash/Surge `utun4`).
#[cfg(target_os = "macos")]
pub fn create_physical_socket_protector() -> Option<SocketProtector> {
    use std::sync::Mutex as StdMutex;
    use std::time::Instant;

    let initial_idx = detect_macos_physical_default_ifindex()?;
    info!(
        ifindex = initial_idx,
        "Initialized macOS IP_BOUND_IF physical interface protector for underlay UDP/DERP sockets"
    );
    let cache = Arc::new(StdMutex::new((Instant::now(), initial_idx)));

    Some(Arc::new(move |fd: RawFd| -> Result<(), String> {
        let mut ifindex = initial_idx;
        if let Ok(mut guard) = cache.lock() {
            if guard.0.elapsed() >= Duration::from_secs(3) {
                if let Some(fresh) = detect_macos_physical_default_ifindex() {
                    *guard = (Instant::now(), fresh);
                    ifindex = fresh;
                } else {
                    guard.0 = Instant::now();
                    ifindex = guard.1;
                }
            } else {
                ifindex = guard.1;
            }
        }
        bind_macos_fd_to_ifindex(fd, ifindex)
    }))
}

#[cfg(target_os = "macos")]
fn detect_macos_physical_default_ifindex() -> Option<u32> {
    let out = std::process::Command::new("/usr/sbin/netstat")
        .args(["-rn", "-f", "inet"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 && (cols[0] == "default" || cols[0] == "0.0.0.0") {
            let ifname = cols[3];
            if !crate::disco_stun::is_virtual_or_bridge_ifname(ifname) {
                if let Ok(c_name) = std::ffi::CString::new(ifname) {
                    let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
                    if idx > 0 {
                        return Some(idx);
                    }
                }
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn bind_macos_fd_to_ifindex(fd: RawFd, ifindex: u32) -> Result<(), String> {
    const MACOS_IP_BOUND_IF: libc::c_int = 25;
    const MACOS_IPV6_BOUND_IF: libc::c_int = 125;

    unsafe {
        let mut storage: libc::sockaddr_storage = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        let family = if libc::getsockname(
            fd,
            &mut storage as *mut _ as *mut libc::sockaddr,
            &mut len,
        ) == 0
        {
            storage.ss_family as libc::c_int
        } else {
            libc::AF_INET
        };

        let (level, opt) = if family == libc::AF_INET6 {
            (libc::IPPROTO_IPV6, MACOS_IPV6_BOUND_IF)
        } else {
            (libc::IPPROTO_IP, MACOS_IP_BOUND_IF)
        };

        let rc = libc::setsockopt(
            fd,
            level,
            opt,
            &ifindex as *const u32 as *const libc::c_void,
            std::mem::size_of::<u32>() as libc::socklen_t,
        );
        if rc != 0 {
            return Err(format!(
                "setsockopt(IP_BOUND_IF={ifindex}) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn create_physical_socket_protector() -> Option<SocketProtector> {
    use std::sync::Mutex as StdMutex;
    use std::time::Instant;

    let initial_ifname = detect_linux_physical_default_ifname()?;
    info!(
        iface = %initial_ifname,
        "Initialized Linux SO_BINDTODEVICE physical interface protector for underlay UDP/DERP sockets"
    );
    let cache = Arc::new(StdMutex::new((Instant::now(), initial_ifname.clone())));

    Some(Arc::new(move |fd: RawFd| -> Result<(), String> {
        let mut ifname = initial_ifname.clone();
        if let Ok(mut guard) = cache.lock() {
            if guard.0.elapsed() >= Duration::from_secs(3) {
                if let Some(fresh) = detect_linux_physical_default_ifname() {
                    *guard = (Instant::now(), fresh.clone());
                    ifname = fresh;
                } else {
                    guard.0 = Instant::now();
                    ifname = guard.1.clone();
                }
            } else {
                ifname = guard.1.clone();
            }
        }
        if let Ok(c_name) = std::ffi::CString::new(ifname.as_str()) {
            let bytes = c_name.as_bytes_with_nul();
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_BINDTODEVICE,
                    bytes.as_ptr() as *const libc::c_void,
                    bytes.len() as libc::socklen_t,
                )
            };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                debug!(iface = %ifname, error = %err, "SO_BINDTODEVICE best-effort warning");
            }
        }
        Ok(())
    }))
}

#[cfg(target_os = "linux")]
fn detect_linux_physical_default_ifname() -> Option<String> {
    let content = std::fs::read_to_string("/proc/net/route").ok()?;
    let mut best: Option<(u32, String)> = None;
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let iface = cols[0];
        let dest = cols[1];
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        let metric = cols[6].parse::<u32>().unwrap_or(u32::MAX);
        let mask = cols[7];
        if dest == "00000000"
            && mask == "00000000"
            && (flags & 0x0001) != 0
            && !crate::disco_stun::is_virtual_or_bridge_ifname(iface)
        {
            if best.as_ref().map(|(m, _)| metric < *m).unwrap_or(true) {
                best = Some((metric, iface.to_string()));
            }
        }
    }
    best.map(|(_, name)| name)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn create_physical_socket_protector() -> Option<SocketProtector> {
    None
}

/// Verifies self-hosted Edge Agent DERP TLS X.509 certificates by SHA-256 DER digest pinning
/// (`sha256-raw:<hex>`) plus full TLS 1.2 / 1.3 handshake signature verification.
#[derive(Debug)]
struct Sha256PinnedCertVerifier {
    expected_sha256: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl Sha256PinnedCertVerifier {
    fn new(expected_sha256: [u8; 32], provider: Arc<CryptoProvider>) -> Self {
        Self {
            expected_sha256,
            provider,
        }
    }
}

impl ServerCertVerifier for Sha256PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let digest = Sha256::digest(end_entity.as_ref());
        if !constant_time_eq(digest.as_slice(), &self.expected_sha256) {
            return Err(TlsError::General(
                "DERP TLS certificate SHA-256 pin mismatch".into(),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub struct DerpClientHandle {
    pub outbound_tx: mpsc::Sender<([u8; 32], Vec<u8>)>,
    pub connected: Arc<AtomicBool>,
}

/// Spawns a persistent, auto-reconnecting async Tailscale DERP v2 TLS relay client.
pub fn spawn_derp_client(
    self_wg_priv_32: [u8; 32],
    mut relay_rx: watch::Receiver<Option<DerpRelaySpec>>,
    inbound_tx: mpsc::Sender<([u8; 32], Vec<u8>)>,
    protector: Option<SocketProtector>,
    mut stop_rx: watch::Receiver<bool>,
) -> DerpClientHandle {
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<([u8; 32], Vec<u8>)>(2048);
    let connected = Arc::new(AtomicBool::new(false));
    let connected_flag = Arc::clone(&connected);

    let mut clamped_priv = self_wg_priv_32;
    clamped_priv[0] &= 248;
    clamped_priv[31] &= 127;
    clamped_priv[31] |= 64;
    let self_box_secret = BoxSecretKey::from(clamped_priv);
    let self_node_pub = *self_box_secret.public_key().as_bytes();

    tokio::spawn(async move {
        let mut backoff_ms: u64 = 400;

        loop {
            if *stop_rx.borrow() {
                break;
            }

            let relay_opt = relay_rx.borrow().clone();
            let Some(relay) = relay_opt.filter(|r| !r.endpoint.trim().is_empty()) else {
                connected_flag.store(false, Ordering::Relaxed);
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    changed = relay_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                    }
                }
                continue;
            };

            let session_res = run_single_derp_session(
                &relay,
                &self_box_secret,
                &self_node_pub,
                &mut outbound_rx,
                &inbound_tx,
                &connected_flag,
                protector.as_ref(),
                &mut relay_rx,
                &mut stop_rx,
            )
            .await;

            connected_flag.store(false, Ordering::Relaxed);
            // Drain any stale queued packets so expired frames never burst out after a reconnect
            while outbound_rx.try_recv().is_ok() {}

            if *stop_rx.borrow() {
                break;
            }

            match session_res {
                Ok(()) => {
                    backoff_ms = 400;
                }
                Err(err) => {
                    debug!(endpoint = %relay.endpoint, error = %err, "DERP session disconnected; scheduling reconnect");
                    tokio::select! {
                        changed = stop_rx.changed() => {
                            if changed.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                        _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                    }
                    backoff_ms = (backoff_ms * 2).min(5000);
                }
            }
        }

        connected_flag.store(false, Ordering::Relaxed);
    });

    DerpClientHandle {
        outbound_tx,
        connected,
    }
}

fn parse_cert_sha256(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("sha256-raw:")
        .unwrap_or(trimmed)
        .trim();
    let decoded = hex::decode(hex_part)
        .map_err(|e| format!("无效的 DERP TLS 证书指纹 ({trimmed}): {e}"))?;
    if decoded.len() != 32 {
        return Err(format!(
            "DERP TLS 证书指纹长度非法 (期望 32 字节, 实际 {})",
            decoded.len()
        ));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&decoded);
    if arr == [0u8; 32] {
        return Err("DERP TLS 证书指纹不能为全零".into());
    }
    Ok(arr)
}

fn parse_expected_server_pub(raw: &str) -> Result<Option<[u8; 32]>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let stripped = trimmed
        .rsplit_once(':')
        .map(|(_, rhs)| rhs.trim())
        .unwrap_or(trimmed);
    let bytes = if stripped.len() == 64 {
        hex::decode(stripped).map_err(|e| format!("无效的 DERP 节点公钥 hex: {e}"))?
    } else {
        BASE64
            .decode(stripped)
            .map_err(|e| format!("无效的 DERP 节点公钥编码: {e}"))?
    };
    if bytes.len() != 32 {
        return Err(format!("DERP 节点公钥长度非法 ({})", bytes.len()));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    if arr == [0u8; 32] {
        return Err("DERP 节点公钥不能为全零".into());
    }
    Ok(Some(arr))
}

/// Formats `(lookup_host_port, sanitized_host)` for DERP TCP / STUN UDP endpoints, handling bare IPv4,
/// bare IPv6 (`2001:db8::1`), bracketed IPv6 (`[2001:db8::1]:51821`), and `hostname[:port]`.
pub fn format_relay_host_port(endpoint: &str, override_port: u16, default_port: u16) -> Result<(String, String), String> {
    let mut raw = endpoint.trim();
    if let Some(rest) = raw.strip_prefix("https://").or_else(|| raw.strip_prefix("http://")) {
        raw = rest.split('/').next().unwrap_or(rest).trim();
    }
    if raw.is_empty() {
        return Err("DERP 节点地址为空".into());
    }
    let fallback_port = if override_port > 0 {
        override_port
    } else {
        default_port
    };

    let (host_part, port) = if let Ok(sa) = raw.parse::<SocketAddr>() {
        (sa.ip().to_string(), sa.port())
    } else if let Ok(ip) = raw.parse::<IpAddr>() {
        (ip.to_string(), fallback_port)
    } else if let Some(rest) = raw.strip_prefix('[') {
        let (h, tail) = rest
            .split_once(']')
            .ok_or_else(|| format!("无效的 IPv6 DERP 地址 ({raw})"))?;
        let p = tail
            .strip_prefix(':')
            .and_then(|p_str| p_str.parse::<u16>().ok())
            .filter(|&p| p > 0)
            .unwrap_or(fallback_port);
        (h.to_string(), p)
    } else if let Some((h, p_str)) = raw.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(p) = p_str.parse::<u16>() {
                if p > 0 {
                    (h.to_string(), p)
                } else {
                    (h.to_string(), fallback_port)
                }
            } else {
                (raw.to_string(), fallback_port)
            }
        } else {
            (raw.to_string(), fallback_port)
        }
    } else {
        (raw.to_string(), fallback_port)
    };

    let clean_host: String = host_part
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace())
        .collect();
    if clean_host.is_empty() {
        return Err("DERP 主机名无效".into());
    }

    let lookup = if clean_host.contains(':') {
        format!("[{clean_host}]:{port}")
    } else {
        format!("{clean_host}:{port}")
    };
    Ok((lookup, clean_host))
}

/// Asynchronously resolves a DERP or STUN relay endpoint without blocking Tokio worker threads.
pub async fn resolve_relay_socket_addr(
    relay: &DerpRelaySpec,
    default_port: u16,
) -> Result<(SocketAddr, String), String> {
    let (addr_str, host_only) = format_relay_host_port(&relay.endpoint, relay.derp_port, default_port)?;
    let resolved = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host(&addr_str),
    )
    .await
    .map_err(|_| format!("解析 DERP 节点地址 ({addr_str}) 超时"))?
    .map_err(|e| format!("解析 DERP 节点地址 ({addr_str}) 失败: {e}"))?;

    let addrs: Vec<SocketAddr> = resolved.collect();
    if let Some(v4) = addrs.iter().find(|a| a.is_ipv4()) {
        return Ok((*v4, host_only));
    }
    addrs
        .into_iter()
        .next()
        .map(|a| (a, host_only))
        .ok_or_else(|| format!("DERP 节点地址 ({addr_str}) 未返回有效 IP"))
}

async fn read_bounded_http_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<String, String> {
    let mut out = Vec::new();
    loop {
        let buf = reader
            .fill_buf()
            .await
            .map_err(|e| format!("读取 DERP HTTP 响应失败: {e}"))?;
        if buf.is_empty() {
            break;
        }
        if let Some(nl_pos) = buf.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if out.len() + take > max_bytes {
                return Err("DERP HTTP 响应行长度超出安全上限".into());
            }
            out.extend_from_slice(&buf[..take]);
            reader.consume(take);
            break;
        }
        let chunk_len = buf.len();
        if out.len() + chunk_len > max_bytes {
            return Err("DERP HTTP 响应行长度超出安全上限".into());
        }
        out.extend_from_slice(buf);
        reader.consume(chunk_len);
    }
    String::from_utf8(out).map_err(|e| format!("DERP HTTP 响应包含非法 UTF-8: {e}"))
}

async fn connect_protected_tcp(
    target: SocketAddr,
    protector: Option<&SocketProtector>,
) -> Result<TcpStream, String> {
    let domain = if target.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .map_err(|e| format!("创建 DERP TCP 套接字失败: {e}"))?;
    let _ = sock.set_tcp_nodelay(true);
    sock.set_nonblocking(true)
        .map_err(|e| format!("设置 DERP TCP 非阻塞失败: {e}"))?;

    let skip_physical_bind = cfg!(any(target_os = "macos", target_os = "linux"))
        && crate::disco_stun::is_local_host_ip(target.ip());
    if !skip_physical_bind {
        #[cfg(unix)]
        if let Some(protect_fn) = protector {
            protect_fn(sock.as_raw_fd())?;
        }
        #[cfg(not(unix))]
        if let Some(protect_fn) = protector {
            protect_fn()?;
        }
    }

    match sock.connect(&target.into()) {
        Ok(()) => {}
        Err(err) => {
            let in_progress = err.kind() == std::io::ErrorKind::WouldBlock
                || err.raw_os_error() == Some(115) // Linux EINPROGRESS
                || err.raw_os_error() == Some(36); // macOS EINPROGRESS
            if !in_progress {
                return Err(format!("连接 DERP TCP ({target}) 失败: {err}"));
            }
        }
    }

    let std_stream: std::net::TcpStream = sock.into();
    let stream = TcpStream::from_std(std_stream)
        .map_err(|e| format!("转换异步 DERP TCP 流失败: {e}"))?;

    tokio::time::timeout(Duration::from_secs(6), stream.writable())
        .await
        .map_err(|_| format!("连接 DERP 节点 ({target}) 超时"))?
        .map_err(|e| format!("等待 DERP TCP 就绪失败: {e}"))?;

    if let Some(so_err) = stream
        .take_error()
        .map_err(|e| format!("检查 DERP TCP 状态失败: {e}"))?
    {
        return Err(format!("DERP TCP 握手失败 ({target}): {so_err}"));
    }

    Ok(stream)
}

#[allow(clippy::too_many_arguments)]
async fn run_single_derp_session(
    relay: &DerpRelaySpec,
    self_box_secret: &BoxSecretKey,
    self_node_pub: &[u8; 32],
    outbound_rx: &mut mpsc::Receiver<([u8; 32], Vec<u8>)>,
    inbound_tx: &mpsc::Sender<([u8; 32], Vec<u8>)>,
    connected_flag: &Arc<AtomicBool>,
    protector: Option<&SocketProtector>,
    relay_rx: &mut watch::Receiver<Option<DerpRelaySpec>>,
    stop_rx: &mut watch::Receiver<bool>,
) -> Result<(), String> {
    let expected_sha256 = parse_cert_sha256(&relay.cert_sha256)?;
    let expected_server_pub = parse_expected_server_pub(&relay.server_public_key)?;
    let (target_addr, host_header) = resolve_relay_socket_addr(relay, 443).await?;
    let tcp = connect_protected_tcp(target_addr, protector).await?;

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(Sha256PinnedCertVerifier::new(
        expected_sha256,
        Arc::clone(&provider),
    ));
    let tls_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("初始化 DERP TLS 协议栈失败: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let sni = ServerName::try_from("derp.nexuswan.internal")
        .map_err(|e| format!("无效的 DERP SNI: {e}"))?;

    let tls_stream = tokio::time::timeout(Duration::from_secs(6), connector.connect(sni, tcp))
        .await
        .map_err(|_| "DERP TLS 握手超时".to_string())?
        .map_err(|e| format!("DERP TLS 握手失败: {e}"))?;

    let (read_half, mut write_half) = tokio::io::split(tls_stream);
    let mut reader = BufReader::with_capacity(64 * 1024, read_half);

    // 1. HTTP/1.1 Upgrade: DERP
    let upgrade_req = format!(
        "GET /derp HTTP/1.1\r\nHost: {host_header}\r\nUpgrade: DERP\r\nConnection: Upgrade\r\nUser-Agent: NexusWAN-DERP/2\r\n\r\n"
    );
    write_half
        .write_all(upgrade_req.as_bytes())
        .await
        .map_err(|e| format!("发送 DERP HTTP Upgrade 请求失败: {e}"))?;
    write_half
        .flush()
        .await
        .map_err(|e| format!("刷新 DERP HTTP Upgrade 请求失败: {e}"))?;

    let status_line = tokio::time::timeout(
        Duration::from_secs(6),
        read_bounded_http_line(&mut reader, MAX_HTTP_LINE_BYTES),
    )
    .await
    .map_err(|_| "读取 DERP HTTP Upgrade 响应超时".to_string())??;
    let status_parts: Vec<&str> = status_line.split_whitespace().collect();
    if status_parts.len() < 2
        || !status_parts[0].starts_with("HTTP/1.")
        || status_parts[1] != "101"
    {
        return Err(format!(
            "DERP 节点拒绝协议升级: {}",
            status_line.trim()
        ));
    }
    let mut header_count = 0usize;
    loop {
        let hdr_line = tokio::time::timeout(
            Duration::from_secs(5),
            read_bounded_http_line(&mut reader, MAX_HTTP_LINE_BYTES),
        )
        .await
        .map_err(|_| "读取 DERP HTTP 响应头超时".to_string())??;
        if hdr_line.is_empty() || hdr_line == "\r\n" || hdr_line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HTTP_HEADER_LINES {
            return Err("DERP HTTP 响应头行数超出安全上限".into());
        }
    }

    // 2. Read FrameServerKey (0x01)
    let (ft, server_key_payload) = tokio::time::timeout(
        Duration::from_secs(6),
        read_derp_frame(&mut reader),
    )
    .await
    .map_err(|_| "等待 DERP FrameServerKey 超时".to_string())??;
    if ft != FRAME_SERVER_KEY || server_key_payload.len() < 40 || server_key_payload[..8] != DERP_MAGIC
    {
        return Err(format!("非法 DERP FrameServerKey (type=0x{ft:02x})"));
    }
    let mut server_pub = [0u8; 32];
    server_pub.copy_from_slice(&server_key_payload[8..40]);
    if server_pub == [0u8; 32] {
        return Err("DERP 节点返回了非法的全零公钥".into());
    }
    if let Some(pinned_pub) = expected_server_pub {
        if !constant_time_eq(&server_pub, &pinned_pub) {
            return Err("DERP 节点 FrameServerKey 公钥与控制端下发公钥不匹配".into());
        }
    }

    // 3. Send FrameClientInfo (0x02): [32B self_node_pub][24B nonce][nacl_box("{\"version\":2}")]
    let server_pk = BoxPublicKey::from(server_pub);
    let sbox = SalsaBox::new(&server_pk, self_box_secret);
    let mut nonce_bytes = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let client_info_ct = sbox
        .encrypt(nonce, br#"{"version":2}"#.as_slice())
        .map_err(|_| "加密 DERP ClientInfo 失败".to_string())?;

    let mut client_info_frame = Vec::with_capacity(32 + 24 + client_info_ct.len());
    client_info_frame.extend_from_slice(self_node_pub);
    client_info_frame.extend_from_slice(&nonce_bytes);
    client_info_frame.extend_from_slice(&client_info_ct);
    write_derp_frame(&mut write_half, FRAME_CLIENT_INFO, &client_info_frame).await?;

    // 4. Read FrameServerInfo (0x03)
    let (ft_info, _) = tokio::time::timeout(Duration::from_secs(6), read_derp_frame(&mut reader))
        .await
        .map_err(|_| "等待 DERP FrameServerInfo 超时 (请确认设备已在控制端注册)".to_string())??;
    if ft_info != FRAME_SERVER_INFO {
        return Err(format!(
            "预期 DERP FrameServerInfo (0x03), 实际收到 0x{ft_info:02x}"
        ));
    }

    // 5. Mark this region as our preferred Home DERP (FrameNotePreferred 0x07)
    write_derp_frame(&mut write_half, FRAME_NOTE_PREFERRED, &[0x01]).await?;

    // Discard any stale frames queued before the DERP handshake completed
    while outbound_rx.try_recv().is_ok() {}

    connected_flag.store(true, Ordering::Relaxed);
    info!(
        region = %relay.region_code,
        endpoint = %relay.endpoint,
        "Connected to NexusWAN self-hosted TLS DERP relay"
    );

    // Drain any stale queued packets older than handshake if buffer is nearly full
    let mut ping_timer = tokio::time::interval(Duration::from_secs(25));
    ping_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let _ = ping_timer.tick().await;

    loop {
        tokio::select! {
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    return Ok(());
                }
            }

            changed = relay_rx.changed() => {
                if changed.is_err() {
                    return Ok(());
                }
                let updated = relay_rx.borrow().clone();
                if updated.as_ref() != Some(relay) {
                    info!("DERP relay configuration updated; cycling DERP session");
                    return Ok(());
                }
            }

            maybe_out = outbound_rx.recv() => {
                let Some((dst_pub, pkt)) = maybe_out else {
                    return Ok(());
                };
                if pkt.len() + 32 <= MAX_DERP_FRAME_LEN {
                    let mut payload = Vec::with_capacity(32 + pkt.len());
                    payload.extend_from_slice(&dst_pub);
                    payload.extend_from_slice(&pkt);
                    write_derp_frame(&mut write_half, FRAME_SEND_PACKET, &payload).await?;
                }
            }

            frame_res = tokio::time::timeout(Duration::from_secs(90), read_derp_frame(&mut reader)) => {
                let (frame_type, payload) = frame_res
                    .map_err(|_| "DERP 连接心跳超时 (90s 无响应)".to_string())??;

                match frame_type {
                    FRAME_RECV_PACKET => {
                        if payload.len() > 32 {
                            let mut src_pub = [0u8; 32];
                            src_pub.copy_from_slice(&payload[..32]);
                            let pkt = payload[32..].to_vec();
                            let _ = inbound_tx.try_send((src_pub, pkt));
                        }
                    }
                    FRAME_PING => {
                        if payload.len() == 8 {
                            write_derp_frame(&mut write_half, FRAME_PONG, &payload).await?;
                        }
                    }
                    FRAME_KEEP_ALIVE | FRAME_PONG | FRAME_PEER_GONE | FRAME_PEER_PRESENT => {}
                    FRAME_HEALTH => {
                        if !payload.is_empty() {
                            let msg = String::from_utf8_lossy(&payload);
                            warn!(health = %msg, "DERP server reported health notice");
                        }
                    }
                    FRAME_RESTARTING => {
                        return Err("DERP server announced graceful restart".into());
                    }
                    _ => {}
                }
            }

            _ = ping_timer.tick() => {
                let mut ping_data = [0u8; 8];
                rand::rngs::OsRng.fill_bytes(&mut ping_data);
                write_derp_frame(&mut write_half, FRAME_PING, &ping_data).await?;
            }
        }
    }
}

async fn read_derp_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(u8, Vec<u8>), String> {
    let mut hdr = [0u8; 5];
    reader
        .read_exact(&mut hdr)
        .await
        .map_err(|e| format!("读取 DERP 帧头失败: {e}"))?;
    let frame_type = hdr[0];
    let frame_len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if frame_len > MAX_DERP_FRAME_LEN {
        return Err(format!("DERP 帧大小超出上限 ({frame_len} bytes)"));
    }
    let mut buf = vec![0u8; frame_len];
    if frame_len > 0 {
        reader
            .read_exact(&mut buf)
            .await
            .map_err(|e| format!("读取 DERP 帧负载失败: {e}"))?;
    }
    Ok((frame_type, buf))
}

async fn write_derp_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame_type: u8,
    payload: &[u8],
) -> Result<(), String> {
    let mut hdr = [0u8; 5];
    hdr[0] = frame_type;
    hdr[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    writer
        .write_all(&hdr)
        .await
        .map_err(|e| format!("写入 DERP 帧头失败: {e}"))?;
    if !payload.is_empty() {
        writer
            .write_all(payload)
            .await
            .map_err(|e| format!("写入 DERP 帧负载失败: {e}"))?;
    }
    writer
        .flush()
        .await
        .map_err(|e| format!("刷新 DERP 输出流失败: {e}"))?;
    Ok(())
}
