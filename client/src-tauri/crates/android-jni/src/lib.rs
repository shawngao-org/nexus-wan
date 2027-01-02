use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey as BtPublicKey, StaticSecret as BtStaticSecret};
use jni::objects::{JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jint, jlong, jstring, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use rand::RngCore;
use serde::Serialize;
#[cfg(unix)]
use tokio::io::unix::AsyncFd;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};

use nexuswan_core::crypto::{decode_key_32, generate_wireguard_keypair};
use nexuswan_core::derp_client::SocketProtector;
use nexuswan_core::mesh_dataplane::run_mesh_dataplane_loop;
use nexuswan_core::mesh_types::{MeshTelemetrySnapshot, PublicTunnelSpec};

const MAX_PACKET_BUF: usize = 65536;

#[derive(Debug, Clone, Default, Serialize)]
pub struct AndroidLiveMetrics {
    pub connected: bool,
    pub driver_type: String,
    pub uptime_sec: u64,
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

pub struct AndroidTunnelHandle {
    metrics: Arc<RwLock<AndroidLiveMetrics>>,
    #[cfg(unix)]
    swap_tun_tx: mpsc::UnboundedSender<OwnedFd>,
    topology_tx: Option<watch::Sender<Arc<PublicTunnelSpec>>>,
    stop_tx: watch::Sender<bool>,
    worker_thread: Mutex<Option<JoinHandle<()>>>,
}

static NEXT_TUNNEL_ID: AtomicI64 = AtomicI64::new(1);
static TUNNEL_REGISTRY: LazyLock<Mutex<HashMap<jlong, Arc<AndroidTunnelHandle>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn register_tunnel_handle(handle: AndroidTunnelHandle) -> jlong {
    let mut id = NEXT_TUNNEL_ID.fetch_add(1, Ordering::Relaxed);
    if id <= 0 {
        id = 1;
        NEXT_TUNNEL_ID.store(2, Ordering::Relaxed);
    }
    if let Ok(mut reg) = TUNNEL_REGISTRY.lock() {
        reg.insert(id, Arc::new(handle));
        id
    } else {
        0
    }
}

fn lookup_tunnel_handle(handle_id: jlong) -> Option<Arc<AndroidTunnelHandle>> {
    if handle_id <= 0 {
        return None;
    }
    TUNNEL_REGISTRY
        .lock()
        .ok()
        .and_then(|reg| reg.get(&handle_id).cloned())
}

fn take_tunnel_handle(handle_id: jlong) -> Option<Arc<AndroidTunnelHandle>> {
    if handle_id <= 0 {
        return None;
    }
    TUNNEL_REGISTRY
        .lock()
        .ok()
        .and_then(|mut reg| reg.remove(&handle_id))
}

struct DisconnectedMetricsGuard(Arc<RwLock<AndroidLiveMetrics>>);

impl Drop for DisconnectedMetricsGuard {
    fn drop(&mut self) {
        if let Ok(mut m) = self.0.write() {
            m.connected = false;
            m.rx_bps = 0;
            m.tx_bps = 0;
        }
    }
}

fn jstring_to_rust(env: &mut JNIEnv, input: &JString) -> Result<String, String> {
    if input.is_null() {
        return Ok(String::new());
    }
    env.get_string(input)
        .map(|s| s.into())
        .map_err(|e| format!("JNI 字符串读取失败: {e}"))
}

fn throw_illegal_state(env: &mut JNIEnv, message: &str) {
    let _ = env.throw_new("java/lang/IllegalStateException", message);
}

fn resolve_endpoint_sync(endpoint: &str) -> Result<SocketAddr, String> {
    let trimmed = endpoint.trim();
    let addrs: Vec<SocketAddr> = trimmed
        .to_socket_addrs()
        .map_err(|e| format!("无法解析网关/DERP 地址 ({trimmed}): {e}"))?
        .collect();
    if let Some(v4) = addrs.iter().find(|a| a.is_ipv4()) {
        return Ok(*v4);
    }
    addrs
        .into_iter()
        .next()
        .ok_or_else(|| format!("网关/DERP 地址 ({trimmed}) 未返回任何有效 IP"))
}

fn parse_primary_ipv4(addresses: &[String]) -> Option<Ipv4Addr> {
    let first = addresses.first()?.trim();
    let ip_part = first.split('/').next()?.trim();
    ip_part.parse::<Ipv4Addr>().ok()
}

#[cfg(unix)]
fn set_fd_nonblocking(fd: RawFd) -> Result<(), String> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(format!(
            "读取虚拟网卡 fd 状态失败: {}",
            io::Error::last_os_error()
        ));
    }
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    if rc < 0 {
        return Err(format!(
            "设置虚拟网卡非阻塞模式失败: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn read_raw_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    let rc = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc as usize)
    }
}

#[cfg(unix)]
fn write_raw_fd(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    let rc = unsafe { libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc as usize)
    }
}

/// Generates an RFC 7748 clamped X25519 WireGuard keypair, returning `"<private_b64>\n<public_b64>"`.
#[no_mangle]
pub extern "system" fn Java_io_nexuswan_mobile_vpn_NativeWireGuard_nativeGenerateKeypair<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    let (priv_b64, pub_b64) = generate_wireguard_keypair();
    let combined = format!("{priv_b64}\n{pub_b64}");
    match env.new_string(combined) {
        Ok(s) => s.into_raw(),
        Err(e) => {
            throw_illegal_state(&mut env, &format!("创建密钥字符串失败: {e}"));
            std::ptr::null_mut()
        }
    }
}

/// Starts either the single-gateway WireGuard dataplane OR the multi-peer Tailscale (`headscale`)
/// P2P + TLS DERP + STUN + Disco dataplane from a serialized `PublicTunnelSpec` JSON string.
#[no_mangle]
pub extern "system" fn Java_io_nexuswan_mobile_vpn_NativeWireGuard_nativeStartTunnelSpec<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    vpn_service: JObject<'local>,
    tun_fd: jint,
    private_key_j: JString<'local>,
    spec_json_j: JString<'local>,
) -> jlong {
    #[cfg(not(unix))]
    {
        let _ = (vpn_service, tun_fd, private_key_j, spec_json_j);
        throw_illegal_state(&mut env, "Android JNI 仅支持 Unix 平台");
        return 0;
    }

    #[cfg(unix)]
    {
        if tun_fd < 0 {
            throw_illegal_state(&mut env, "无效的 Android VPN TUN 文件描述符");
            return 0;
        }
        let owned_tun = unsafe { OwnedFd::from_raw_fd(tun_fd) };

        let result = (|| -> Result<jlong, String> {
            set_fd_nonblocking(owned_tun.as_raw_fd())?;

            let priv_str = jstring_to_rust(&mut env, &private_key_j)?;
            let spec_str = jstring_to_rust(&mut env, &spec_json_j)?;
            let priv_bytes = decode_key_32(&priv_str).map_err(|e| e.to_string())?;
            let spec: PublicTunnelSpec = serde_json::from_str(&spec_str)
                .map_err(|e| format!("解析隧道配置 JSON 失败: {e}"))?;

            let is_mesh = spec.is_tailscale_mesh();
            let target_endpoint_str = spec.primary_underlay_endpoint();
            let endpoint_addr = resolve_endpoint_sync(target_endpoint_str)?;
            let bind_addr = if endpoint_addr.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let std_udp = std::net::UdpSocket::bind(bind_addr)
                .map_err(|e| format!("绑定外层 UDP 套接字失败: {e}"))?;
            std_udp
                .set_nonblocking(true)
                .map_err(|e| format!("设置 UDP 非阻塞模式失败: {e}"))?;

            // Protect outer UDP socket from Android VPN routing table
            let protected = env
                .call_method(
                    &vpn_service,
                    "protect",
                    "(I)Z",
                    &[JValue::Int(std_udp.as_raw_fd())],
                )
                .and_then(|v| v.z())
                .map_err(|e| format!("调用 VpnService.protect(UDP) 失败: {e}"))?;
            if !protected {
                return Err("系统拒绝保护 VPN 外层 UDP 套接字 (protect=false)".into());
            }

            let metrics = Arc::new(RwLock::new(AndroidLiveMetrics {
                connected: true,
                driver_type: spec.driver_type.clone(),
                ..Default::default()
            }));
            let metrics_clone = Arc::clone(&metrics);
            let (stop_tx, stop_rx) = watch::channel(false);
            let (swap_tun_tx, swap_tun_rx) = mpsc::unbounded_channel::<OwnedFd>();

            if is_mesh {
                let jvm = env
                    .get_java_vm()
                    .map_err(|e| format!("获取 Android JavaVM 失败: {e}"))?;
                let vpn_global = env
                    .new_global_ref(&vpn_service)
                    .map_err(|e| format!("持有 VpnService GlobalRef 失败: {e}"))?;

                let protector: SocketProtector = Arc::new(move |fd: RawFd| {
                    let mut guard_env = jvm
                        .attach_current_thread()
                        .map_err(|e| format!("Attach JNI thread failed: {e}"))?;
                    let ok = guard_env
                        .call_method(
                            vpn_global.as_obj(),
                            "protect",
                            "(I)Z",
                            &[JValue::Int(fd)],
                        )
                        .and_then(|v| v.z())
                        .map_err(|e| format!("调用 VpnService.protect(DERP TCP) 失败: {e}"))?;
                    if !ok {
                        return Err("系统拒绝保护 DERP 外层 TCP 套接字 (protect=false)".into());
                    }
                    Ok(())
                });

                let assigned_ipv4 = parse_primary_ipv4(&spec.addresses);
                let (topo_tx, topo_rx) = watch::channel(Arc::new(spec));
                let worker_thread = std::thread::Builder::new()
                    .name("nxw-mesh-android".into())
                    .spawn(move || {
                        let _disc_guard = DisconnectedMetricsGuard(Arc::clone(&metrics_clone));
                        let rt = match tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                        {
                            Ok(r) => r,
                            Err(_) => return,
                        };
                        rt.block_on(run_android_mesh_dataplane(
                            priv_bytes,
                            assigned_ipv4,
                            owned_tun,
                            std_udp,
                            topo_rx,
                            protector,
                            metrics_clone,
                            swap_tun_rx,
                            stop_rx,
                        ));
                    })
                    .map_err(|e| format!("启动 Tailscale Mesh 数据面线程失败: {e}"))?;

                let id = register_tunnel_handle(AndroidTunnelHandle {
                    metrics,
                    swap_tun_tx,
                    topology_tx: Some(topo_tx),
                    stop_tx,
                    worker_thread: Mutex::new(Some(worker_thread)),
                });
                if id == 0 {
                    return Err("注册 Android 隧道句柄失败".into());
                }
                Ok(id)
            } else {
                let peer_pub_bytes =
                    decode_key_32(&spec.server_public_key).map_err(|e| e.to_string())?;
                let psk_bytes = match spec.preshared_key.as_deref() {
                    Some(s) if !s.trim().is_empty() => {
                        Some(decode_key_32(s).map_err(|e| e.to_string())?)
                    }
                    _ => None,
                };
                let keepalive = if spec.persistent_keepalive > 0 && spec.persistent_keepalive <= 3600
                {
                    Some(spec.persistent_keepalive)
                } else {
                    Some(25)
                };
                let allow_ipv6 = spec.has_ipv6_allowed_ips();
                let tunn_idx = rand::rngs::OsRng.next_u32();
                let tunn = Tunn::new(
                    BtStaticSecret::from(priv_bytes),
                    BtPublicKey::from(peer_pub_bytes),
                    psk_bytes,
                    keepalive,
                    tunn_idx,
                    None,
                );

                let worker_thread = std::thread::Builder::new()
                    .name("nxw-wg-android".into())
                    .spawn(move || {
                        let _disc_guard = DisconnectedMetricsGuard(Arc::clone(&metrics_clone));
                        let rt = match tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                        {
                            Ok(r) => r,
                            Err(_) => return,
                        };
                        rt.block_on(run_android_wg_dataplane(
                            tunn,
                            owned_tun,
                            std_udp,
                            endpoint_addr,
                            allow_ipv6,
                            metrics_clone,
                            swap_tun_rx,
                            stop_rx,
                        ));
                    })
                    .map_err(|e| format!("启动 WireGuard 数据面线程失败: {e}"))?;

                let id = register_tunnel_handle(AndroidTunnelHandle {
                    metrics,
                    swap_tun_tx,
                    topology_tx: None,
                    stop_tx,
                    worker_thread: Mutex::new(Some(worker_thread)),
                });
                if id == 0 {
                    return Err("注册 Android 隧道句柄失败".into());
                }
                Ok(id)
            }
        })();

        match result {
            Ok(ptr) => ptr,
            Err(msg) => {
                throw_illegal_state(&mut env, &msg);
                0
            }
        }
    }
}

/// Hot-updates Tailscale (`headscale`) peer topology, STUN endpoints, DERP relay, and firewall rules in 0ms!
#[no_mangle]
pub extern "system" fn Java_io_nexuswan_mobile_vpn_NativeWireGuard_nativeUpdateTopology<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle_id: jlong,
    spec_json_j: JString<'local>,
) -> jboolean {
    let Some(handle) = lookup_tunnel_handle(handle_id) else {
        return JNI_FALSE;
    };
    let Ok(spec_str) = jstring_to_rust(&mut env, &spec_json_j) else {
        return JNI_FALSE;
    };
    let Ok(spec) = serde_json::from_str::<PublicTunnelSpec>(&spec_str) else {
        return JNI_FALSE;
    };
    if let Some(tx) = handle.topology_tx.as_ref() {
        if tx.send(Arc::new(spec)).is_ok() {
            return JNI_TRUE;
        }
    }
    JNI_FALSE
}

/// Atomically swaps the underlying Android TUN file descriptor during 0ms route/DNS hot-reload.
#[no_mangle]
pub extern "system" fn Java_io_nexuswan_mobile_vpn_NativeWireGuard_nativeSwapTunFd<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle_id: jlong,
    new_tun_fd: jint,
) -> jboolean {
    #[cfg(not(unix))]
    {
        let _ = (&mut env, handle_id, new_tun_fd);
        return JNI_FALSE;
    }

    #[cfg(unix)]
    {
        if new_tun_fd < 0 {
            throw_illegal_state(&mut env, "无效的新 TUN 描述符");
            return JNI_FALSE;
        }
        // Take ownership immediately so `new_tun_fd` (detached by Kotlin) is guaranteed to close on early error!
        let owned_new = unsafe { OwnedFd::from_raw_fd(new_tun_fd) };
        let Some(handle) = lookup_tunnel_handle(handle_id) else {
            throw_illegal_state(&mut env, "无效或已关闭的隧道句柄");
            return JNI_FALSE;
        };
        if let Err(msg) = set_fd_nonblocking(owned_new.as_raw_fd()) {
            throw_illegal_state(&mut env, &msg);
            return JNI_FALSE;
        }
        match handle.swap_tun_tx.send(owned_new) {
            Ok(()) => JNI_TRUE,
            Err(_) => {
                throw_illegal_state(&mut env, "隧道数据面线程已退出，无法热替换虚拟网卡");
                JNI_FALSE
            }
        }
    }
}

/// Returns live tunnel throughput, handshake age, RTT, packet loss, and Tailscale P2P/DERP telemetry as JSON.
#[no_mangle]
pub extern "system" fn Java_io_nexuswan_mobile_vpn_NativeWireGuard_nativeGetMetricsJson<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle_id: jlong,
) -> jstring {
    let snap = lookup_tunnel_handle(handle_id)
        .and_then(|handle| handle.metrics.read().ok().map(|g| g.clone()))
        .unwrap_or_default();

    let json = serde_json::to_string(&snap).unwrap_or_else(|_| "{}".into());
    match env.new_string(json) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Cleanly stops the dataplane loop, closes the Android TUN fd, and releases native memory idempotently.
#[no_mangle]
pub extern "system" fn Java_io_nexuswan_mobile_vpn_NativeWireGuard_nativeStopTunnel<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle_id: jlong,
) {
    let Some(handle) = take_tunnel_handle(handle_id) else {
        return;
    };
    let _ = handle.stop_tx.send(true);
    let worker = handle.worker_thread.lock().ok().and_then(|mut g| g.take());
    if let Some(th) = worker {
        let _ = th.join();
    }
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn run_android_mesh_dataplane(
    self_priv_32: [u8; 32],
    assigned_ipv4: Option<Ipv4Addr>,
    initial_tun: OwnedFd,
    std_udp: std::net::UdpSocket,
    topology_rx: watch::Receiver<Arc<PublicTunnelSpec>>,
    protector: SocketProtector,
    metrics: Arc<RwLock<AndroidLiveMetrics>>,
    mut swap_tun_rx: mpsc::UnboundedReceiver<OwnedFd>,
    mut stop_rx: watch::Receiver<bool>,
) {
    #[allow(deprecated)]
    let mut tun_async = match AsyncFd::new(initial_tun) {
        Ok(a) => a,
        Err(_) => return,
    };
    let udp = match UdpSocket::from_std(std_udp) {
        Ok(u) => Arc::new(u),
        Err(_) => return,
    };

    let started_at = Instant::now();
    let (tun_out_tx, tun_out_rx) = mpsc::channel::<Vec<u8>>(4096);
    let (tun_in_tx, mut tun_in_rx) = mpsc::channel::<Vec<u8>>(4096);
    let shared_telemetry = Arc::new(RwLock::new(MeshTelemetrySnapshot::default()));

    let mesh_task = tokio::spawn(run_mesh_dataplane_loop(
        self_priv_32,
        assigned_ipv4,
        udp,
        topology_rx,
        tun_out_rx,
        tun_in_tx,
        Arc::clone(&shared_telemetry),
        Some(protector),
        stop_rx.clone(),
    ));

    let mut tun_buf = vec![0u8; MAX_PACKET_BUF];
    let mut stats_timer = tokio::time::interval(Duration::from_secs(1));
    stats_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    break;
                }
            }

            maybe_new_fd = swap_tun_rx.recv() => {
                if let Some(new_fd) = maybe_new_fd {
                    #[allow(deprecated)]
                    if let Ok(new_async) = AsyncFd::new(new_fd) {
                        tun_async = new_async;
                    }
                }
            }

            readable = tun_async.readable() => {
                let Ok(mut guard) = readable else {
                    break;
                };
                match guard.try_io(|inner| read_raw_fd(inner.get_ref().as_raw_fd(), &mut tun_buf)) {
                    Ok(Ok(0)) => {
                        // TUN EOF (Android VPN revoked or replaced): exit cleanly instead of busy-spinning!
                        break;
                    }
                    Ok(Ok(n)) => {
                        let _ = tun_out_tx.try_send(tun_buf[..n].to_vec());
                    }
                    Ok(Err(err)) => {
                        if err.kind() != io::ErrorKind::Interrupted {
                            break;
                        }
                    }
                    Err(_would_block) => {}
                }
            }

            Some(plain_ip) = tun_in_rx.recv() => {
                let _ = write_raw_fd(tun_async.get_ref().as_raw_fd(), &plain_ip);
            }

            _ = stats_timer.tick() => {
                if let (Ok(snap), Ok(mut m)) = (shared_telemetry.read(), metrics.write()) {
                    m.connected = true;
                    m.uptime_sec = started_at.elapsed().as_secs();
                    m.rx_bytes = snap.rx_bytes;
                    m.tx_bytes = snap.tx_bytes;
                    m.rx_bps = snap.rx_bps;
                    m.tx_bps = snap.tx_bps;
                    m.last_handshake_ago_sec = snap.last_handshake_ago_sec;
                    m.handshake_rtt_ms = snap.handshake_rtt_ms;
                    m.packet_loss_pct = snap.packet_loss_pct;
                    m.disco_public_key = snap.disco_public_key.clone();
                    m.discovered_endpoints = snap.discovered_endpoints.clone();
                    m.derp_connected = snap.derp_connected;
                    m.p2p_direct_peers = snap.p2p_direct_peers;
                }
            }
        }
    }

    let _ = mesh_task.await;
    if let Ok(mut m) = metrics.write() {
        m.connected = false;
        m.rx_bps = 0;
        m.tx_bps = 0;
    }
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn run_android_wg_dataplane(
    mut tunn: Tunn,
    initial_tun: OwnedFd,
    std_udp: std::net::UdpSocket,
    mut gateway_addr: SocketAddr,
    allow_ipv6: bool,
    metrics: Arc<RwLock<AndroidLiveMetrics>>,
    mut swap_tun_rx: mpsc::UnboundedReceiver<OwnedFd>,
    mut stop_rx: watch::Receiver<bool>,
) {
    #[allow(deprecated)]
    let mut tun_async = match AsyncFd::new(initial_tun) {
        Ok(a) => a,
        Err(_) => return,
    };
    let udp = match UdpSocket::from_std(std_udp) {
        Ok(u) => u,
        Err(_) => return,
    };

    let started_at = Instant::now();
    let mut tun_buf = vec![0u8; MAX_PACKET_BUF];
    let mut udp_buf = vec![0u8; MAX_PACKET_BUF];
    let mut scratch_buf = vec![0u8; MAX_PACKET_BUF];

    if let TunnResult::WriteToNetwork(packet) =
        tunn.format_handshake_initiation(&mut scratch_buf, false)
    {
        let _ = udp.send_to(packet, gateway_addr).await;
    }

    let mut wg_timer = tokio::time::interval(Duration::from_millis(250));
    wg_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut stats_timer = tokio::time::interval(Duration::from_secs(1));
    stats_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut prev_rx_bytes: u64 = 0;
    let mut prev_tx_bytes: u64 = 0;
    let mut prev_tick = Instant::now();

    loop {
        tokio::select! {
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    break;
                }
            }

            maybe_new_fd = swap_tun_rx.recv() => {
                if let Some(new_fd) = maybe_new_fd {
                    #[allow(deprecated)]
                    if let Ok(new_async) = AsyncFd::new(new_fd) {
                        tun_async = new_async;
                    }
                }
            }

            readable = tun_async.readable() => {
                let Ok(mut guard) = readable else {
                    break;
                };
                match guard.try_io(|inner| read_raw_fd(inner.get_ref().as_raw_fd(), &mut tun_buf)) {
                    Ok(Ok(0)) => {
                        // TUN EOF (Android VPN revoked or replaced): exit cleanly instead of busy-spinning!
                        break;
                    }
                    Ok(Ok(n)) => {
                        if let TunnResult::WriteToNetwork(encrypted) =
                            tunn.encapsulate(&tun_buf[..n], &mut scratch_buf)
                        {
                            let _ = udp.send_to(encrypted, gateway_addr).await;
                        }
                    }
                    Ok(Err(err)) => {
                        if err.kind() != io::ErrorKind::Interrupted {
                            break;
                        }
                    }
                    Err(_would_block) => {}
                }
            }

            udp_read = udp.recv_from(&mut udp_buf) => {
                if let Ok((n, src_addr)) = udp_read {
                    if n > 0 {
                        match tunn.decapsulate(Some(src_addr.ip()), &udp_buf[..n], &mut scratch_buf) {
                            TunnResult::WriteToNetwork(reply) => {
                                gateway_addr = src_addr;
                                let _ = udp.send_to(reply, gateway_addr).await;
                                while let TunnResult::WriteToNetwork(queued_pkt) =
                                    tunn.decapsulate(None, &[], &mut scratch_buf)
                                {
                                    let _ = udp.send_to(queued_pkt, gateway_addr).await;
                                }
                            }
                            TunnResult::WriteToTunnelV4(plain_ip, _) => {
                                gateway_addr = src_addr;
                                let _ = write_raw_fd(tun_async.get_ref().as_raw_fd(), plain_ip);
                            }
                            TunnResult::WriteToTunnelV6(plain_ip, _) if allow_ipv6 => {
                                gateway_addr = src_addr;
                                let _ = write_raw_fd(tun_async.get_ref().as_raw_fd(), plain_ip);
                            }
                            _ => {}
                        }
                    }
                }
            }

            _ = wg_timer.tick() => {
                if let TunnResult::WriteToNetwork(packet) = tunn.update_timers(&mut scratch_buf) {
                    let _ = udp.send_to(packet, gateway_addr).await;
                }
            }

            _ = stats_timer.tick() => {
                let now = Instant::now();
                let elapsed = now.duration_since(prev_tick).as_secs_f64().max(0.2);
                prev_tick = now;

                let (last_hs, tx_usize, rx_usize, loss, rtt_ms) = tunn.stats();
                let rx_bytes = rx_usize as u64;
                let tx_bytes = tx_usize as u64;

                let rx_bps = ((rx_bytes.saturating_sub(prev_rx_bytes)) as f64 / elapsed) as u64;
                let tx_bps = ((tx_bytes.saturating_sub(prev_tx_bytes)) as f64 / elapsed) as u64;
                prev_rx_bytes = rx_bytes;
                prev_tx_bytes = tx_bytes;

                if let Ok(mut m) = metrics.write() {
                    m.connected = true;
                    m.uptime_sec = started_at.elapsed().as_secs();
                    m.rx_bytes = rx_bytes;
                    m.tx_bytes = tx_bytes;
                    m.rx_bps = rx_bps;
                    m.tx_bps = tx_bps;
                    m.last_handshake_ago_sec = last_hs.map(|d| d.as_secs());
                    m.handshake_rtt_ms = rtt_ms;
                    m.packet_loss_pct = (loss * 100.0).clamp(0.0, 100.0);
                }
            }
        }
    }

    if let Ok(mut m) = metrics.write() {
        m.connected = false;
        m.rx_bps = 0;
        m.tx_bps = 0;
    }
}
