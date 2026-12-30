use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{Arc, RwLock};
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

const MAX_PACKET_BUF: usize = 65536;

#[derive(Debug, Clone, Default, Serialize)]
pub struct AndroidLiveMetrics {
    pub connected: bool,
    pub uptime_sec: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub last_handshake_ago_sec: Option<u64>,
    pub handshake_rtt_ms: Option<u32>,
    pub packet_loss_pct: f32,
}

pub struct AndroidTunnelHandle {
    metrics: Arc<RwLock<AndroidLiveMetrics>>,
    #[cfg(unix)]
    swap_tun_tx: mpsc::UnboundedSender<OwnedFd>,
    stop_tx: watch::Sender<bool>,
    worker_thread: Option<JoinHandle<()>>,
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
        .map_err(|e| format!("无法解析网关地址 ({trimmed}): {e}"))?
        .collect();
    if let Some(v4) = addrs.iter().find(|a| a.is_ipv4()) {
        return Ok(*v4);
    }
    addrs
        .into_iter()
        .next()
        .ok_or_else(|| format!("网关地址 ({trimmed}) 未返回任何有效 IP"))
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

/// Starts the BoringTun WireGuard userspace dataplane over an established Android `VpnService` TUN fd
/// (ownership of `tun_fd` transfers to Rust via `ParcelFileDescriptor.detachFd()`).
#[no_mangle]
pub extern "system" fn Java_io_nexuswan_mobile_vpn_NativeWireGuard_nativeStartTunnel<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    vpn_service: JObject<'local>,
    tun_fd: jint,
    private_key_j: JString<'local>,
    server_pub_key_j: JString<'local>,
    preshared_key_j: JString<'local>,
    endpoint_j: JString<'local>,
    keepalive_sec: jint,
) -> jlong {
    #[cfg(not(unix))]
    {
        let _ = (
            vpn_service,
            tun_fd,
            private_key_j,
            server_pub_key_j,
            preshared_key_j,
            endpoint_j,
            keepalive_sec,
        );
        throw_illegal_state(&mut env, "Android WireGuard JNI 仅支持 Unix 平台");
        return 0;
    }

    #[cfg(unix)]
    {
        if tun_fd < 0 {
            throw_illegal_state(&mut env, "无效的 Android VPN TUN 文件描述符");
            return 0;
        }
        // Immediately wrap detached fd in OwnedFd so any early failure closes it cleanly without leaks.
        let owned_tun = unsafe { OwnedFd::from_raw_fd(tun_fd) };

        let result = (|| -> Result<jlong, String> {
            set_fd_nonblocking(owned_tun.as_raw_fd())?;

            let priv_str = jstring_to_rust(&mut env, &private_key_j)?;
            let pub_str = jstring_to_rust(&mut env, &server_pub_key_j)?;
            let psk_str = jstring_to_rust(&mut env, &preshared_key_j)?;
            let endpoint_str = jstring_to_rust(&mut env, &endpoint_j)?;

            let priv_bytes = decode_key_32(&priv_str).map_err(|e| e.to_string())?;
            let peer_pub_bytes = decode_key_32(&pub_str).map_err(|e| e.to_string())?;
            let psk_bytes = if psk_str.trim().is_empty() {
                None
            } else {
                Some(decode_key_32(&psk_str).map_err(|e| e.to_string())?)
            };

            let endpoint_addr = resolve_endpoint_sync(&endpoint_str)?;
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

            // Exempt outer WireGuard UDP socket from Android VPN routing table to prevent tunnel loops!
            let protected = env
                .call_method(
                    &vpn_service,
                    "protect",
                    "(I)Z",
                    &[JValue::Int(std_udp.as_raw_fd())],
                )
                .and_then(|v| v.z())
                .map_err(|e| format!("调用 VpnService.protect 失败: {e}"))?;
            if !protected {
                return Err("系统拒绝保护 VPN 外层 UDP 套接字 (protect=false)".into());
            }

            let keepalive = if keepalive_sec > 0 && keepalive_sec <= 3600 {
                Some(keepalive_sec as u16)
            } else {
                Some(25)
            };

            let tunn_idx = rand::rngs::OsRng.next_u32();
            let tunn = Tunn::new(
                BtStaticSecret::from(priv_bytes),
                BtPublicKey::from(peer_pub_bytes),
                psk_bytes,
                keepalive,
                tunn_idx,
                None,
            );

            let metrics = Arc::new(RwLock::new(AndroidLiveMetrics {
                connected: true,
                ..Default::default()
            }));
            let metrics_clone = Arc::clone(&metrics);
            let (stop_tx, stop_rx) = watch::channel(false);
            let (swap_tun_tx, swap_tun_rx) = mpsc::unbounded_channel::<OwnedFd>();

            let worker_thread = std::thread::Builder::new()
                .name("nxw-wg-android".into())
                .spawn(move || {
                    let rt = match tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        Ok(r) => r,
                        Err(_) => return,
                    };
                    rt.block_on(run_android_dataplane(
                        tunn,
                        owned_tun,
                        std_udp,
                        endpoint_addr,
                        metrics_clone,
                        swap_tun_rx,
                        stop_rx,
                    ));
                })
                .map_err(|e| format!("启动数据面线程失败: {e}"))?;

            let handle = Box::new(AndroidTunnelHandle {
                metrics,
                swap_tun_tx,
                stop_tx,
                worker_thread: Some(worker_thread),
            });
            Ok(Box::into_raw(handle) as jlong)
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

/// Atomically swaps the underlying Android TUN file descriptor during 0ms route/DNS hot-reload
/// while keeping the encrypted WireGuard Noise session & handshake uninterrupted.
#[no_mangle]
pub extern "system" fn Java_io_nexuswan_mobile_vpn_NativeWireGuard_nativeSwapTunFd<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle_ptr: jlong,
    new_tun_fd: jint,
) -> jboolean {
    #[cfg(not(unix))]
    {
        let _ = (&mut env, handle_ptr, new_tun_fd);
        return JNI_FALSE;
    }

    #[cfg(unix)]
    {
        if handle_ptr == 0 || new_tun_fd < 0 {
            throw_illegal_state(&mut env, "无效的隧道句柄或新 TUN 描述符");
            return JNI_FALSE;
        }
        let owned_new = unsafe { OwnedFd::from_raw_fd(new_tun_fd) };
        if let Err(msg) = set_fd_nonblocking(owned_new.as_raw_fd()) {
            throw_illegal_state(&mut env, &msg);
            return JNI_FALSE;
        }
        let handle = unsafe { &*(handle_ptr as *const AndroidTunnelHandle) };
        match handle.swap_tun_tx.send(owned_new) {
            Ok(()) => JNI_TRUE,
            Err(_) => {
                throw_illegal_state(&mut env, "隧道数据面线程已退出，无法热替换虚拟网卡");
                JNI_FALSE
            }
        }
    }
}

/// Returns live tunnel throughput, handshake age, RTT, and packet loss as a JSON string.
#[no_mangle]
pub extern "system" fn Java_io_nexuswan_mobile_vpn_NativeWireGuard_nativeGetMetricsJson<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle_ptr: jlong,
) -> jstring {
    let snap = if handle_ptr == 0 {
        AndroidLiveMetrics::default()
    } else {
        let handle = unsafe { &*(handle_ptr as *const AndroidTunnelHandle) };
        handle
            .metrics
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    };

    let json = serde_json::to_string(&snap).unwrap_or_else(|_| "{}".into());
    match env.new_string(json) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

///Cleanly stops the dataplane loop, closes the Android TUN fd, and releases native memory.
#[no_mangle]
pub extern "system" fn Java_io_nexuswan_mobile_vpn_NativeWireGuard_nativeStopTunnel<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle_ptr: jlong,
) {
    if handle_ptr == 0 {
        return;
    }
    let mut handle = unsafe { Box::from_raw(handle_ptr as *mut AndroidTunnelHandle) };
    let _ = handle.stop_tx.send(true);
    if let Some(worker) = handle.worker_thread.take() {
        let _ = worker.join();
    }
}

#[cfg(unix)]
async fn run_android_dataplane(
    mut tunn: Tunn,
    initial_tun: OwnedFd,
    std_udp: std::net::UdpSocket,
    mut gateway_addr: SocketAddr,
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

    // Emit initial WireGuard Noise IK handshake initiation immediately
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
                        // Dropping old `tun_async` automatically closes the previous Android TUN fd!
                        tun_async = new_async;
                    }
                }
            }

            readable = tun_async.readable() => {
                let Ok(mut guard) = readable else {
                    break;
                };
                match guard.try_io(|inner| read_raw_fd(inner.get_ref().as_raw_fd(), &mut tun_buf)) {
                    Ok(Ok(n)) if n > 0 => {
                        match tunn.encapsulate(&tun_buf[..n], &mut scratch_buf) {
                            TunnResult::WriteToNetwork(encrypted) => {
                                let _ = udp.send_to(encrypted, gateway_addr).await;
                            }
                            _ => {}
                        }
                    }
                    Ok(Ok(_)) => {}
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
                            TunnResult::WriteToTunnelV4(plain_ip, _)
                            | TunnResult::WriteToTunnelV6(plain_ip, _) => {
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
