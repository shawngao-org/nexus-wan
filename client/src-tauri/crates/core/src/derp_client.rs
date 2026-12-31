use std::net::{SocketAddr, ToSocketAddrs};
#[cfg(unix)]
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crypto_box::aead::Aead;
use crypto_box::{Nonce, PublicKey as BoxPublicKey, SalsaBox, SecretKey as BoxSecretKey};
use rand::RngCore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

use crate::mesh_types::DerpRelaySpec;

/// DERP v2 magic header: `"DERP🔑"` (`0x44 0x45 0x52 0x50 0xf0 0x9f 0x94 0x91`).
const DERP_MAGIC: [u8; 8] = [0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91];
const MAX_DERP_FRAME_LEN: usize = 256 * 1024;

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
        let mut actual = [0u8; 32];
        actual.copy_from_slice(&digest);

        let mut diff = 0u8;
        for i in 0..32 {
            diff |= actual[i] ^ self.expected_sha256[i];
        }
        if diff != 0 {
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
    Ok(arr)
}

fn resolve_derp_socket_addr(relay: &DerpRelaySpec) -> Result<(SocketAddr, String), String> {
    let raw = relay.endpoint.trim();
    let addr_str = if raw.contains(':') {
        raw.to_string()
    } else if relay.derp_port > 0 {
        format!("{raw}:{}", relay.derp_port)
    } else {
        format!("{raw}:443")
    };

    let host_only = addr_str
        .rsplit_once(':')
        .map(|(h, _)| h.trim_matches(&['[', ']'][..]).to_string())
        .unwrap_or_else(|| "derp.nexuswan.internal".to_string());

    let addrs: Vec<SocketAddr> = addr_str
        .to_socket_addrs()
        .map_err(|e| format!("解析 DERP 节点地址 ({addr_str}) 失败: {e}"))?
        .collect();
    if let Some(v4) = addrs.iter().find(|a| a.is_ipv4()) {
        return Ok((*v4, host_only));
    }
    addrs
        .into_iter()
        .next()
        .map(|a| (a, host_only))
        .ok_or_else(|| format!("DERP 节点地址 ({addr_str}) 未返回有效 IP"))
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

    #[cfg(unix)]
    if let Some(protect_fn) = protector {
        protect_fn(sock.as_raw_fd())?;
    }
    #[cfg(not(unix))]
    if let Some(protect_fn) = protector {
        protect_fn()?;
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
    let (target_addr, host_header) = resolve_derp_socket_addr(relay)?;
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

    let mut status_line = String::new();
    tokio::time::timeout(Duration::from_secs(6), reader.read_line(&mut status_line))
        .await
        .map_err(|_| "读取 DERP HTTP Upgrade 响应超时".to_string())?
        .map_err(|e| format!("读取 DERP HTTP Upgrade 状态行失败: {e}"))?;
    if !status_line.contains(" 101 ") {
        return Err(format!(
            "DERP 节点拒绝协议升级: {}",
            status_line.trim()
        ));
    }
    loop {
        let mut hdr_line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut hdr_line))
            .await
            .map_err(|_| "读取 DERP HTTP 响应头超时".to_string())?
            .map_err(|e| format!("读取 DERP HTTP 响应头失败: {e}"))?;
        if n == 0 || hdr_line == "\r\n" || hdr_line == "\n" {
            break;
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
