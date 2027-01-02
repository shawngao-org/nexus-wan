use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::{Duration, Instant};

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey as BtPublicKey, StaticSecret as BtStaticSecret};
use rand::RngCore;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch, Mutex, RwLock};
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};
use tun::AbstractDevice;

use nexuswan_core::crypto::decode_key_32;
use nexuswan_core::derp_client::{create_physical_socket_protector, SocketProtector};
use nexuswan_core::error::{ClientError, ClientResult};
use nexuswan_core::ipc::{
    current_executable_sha256, daemon_capabilities, DaemonStatusReport, DaemonTunnelSpec,
    PublicTunnelSpec, TunnelLiveMetrics,
};
use nexuswan_core::mesh_dataplane::run_mesh_dataplane_loop;
use nexuswan_core::mesh_types::MeshTelemetrySnapshot;

use crate::net_routes::{
    apply_routes_and_dns, cleanup_routes_and_dns, hot_update_routes_and_dns, parse_ipv4_cidr,
    resolve_gateway_endpoint, AppliedNetworkState,
};
use crate::subnet_router::{
    parse_routed_subnets, should_intercept_for_subnet_router, Ipv4Subnet, UserspaceSubnetRouter,
};

const MAX_PACKET_BUF: usize = 65536;

struct ActiveTunnelHandle {
    spec: DaemonTunnelSpec,
    interface_name: String,
    assigned_ip: String,
    metrics: Arc<RwLock<TunnelLiveMetrics>>,
    route_state: Arc<Mutex<AppliedNetworkState>>,
    routed_subnets_tx: watch::Sender<Arc<Vec<Ipv4Subnet>>>,
    mesh_topology_tx: Option<watch::Sender<Arc<PublicTunnelSpec>>>,
    stop_tx: watch::Sender<bool>,
    worker: JoinHandle<()>,
}

/// Thread-safe dual-protocol (`wireguard` + `headscale`/Tailscale P2P Mesh) userspace tunnel orchestrator.
pub struct TunnelManager {
    active: Mutex<Option<ActiveTunnelHandle>>,
}

impl TunnelManager {
    pub fn new() -> Self {
        Self {
            active: Mutex::new(None),
        }
    }

    pub async fn status(&self) -> DaemonStatusReport {
        let guard = self.active.lock().await;
        let binary_sha256 = current_executable_sha256().to_string();
        let capabilities = daemon_capabilities();
        if let Some(active) = guard.as_ref() {
            DaemonStatusReport {
                running: true,
                version: env!("CARGO_PKG_VERSION").to_string(),
                connected: true,
                active_profile_id: Some(active.spec.profile_id.clone()),
                active_network_name: Some(active.spec.public.network_name.clone()),
                interface_name: Some(active.interface_name.clone()),
                assigned_ip: Some(active.assigned_ip.clone()),
                binary_sha256,
                capabilities,
                needs_upgrade: false,
            }
        } else {
            DaemonStatusReport {
                running: true,
                version: env!("CARGO_PKG_VERSION").to_string(),
                connected: false,
                active_profile_id: None,
                active_network_name: None,
                interface_name: None,
                assigned_ip: None,
                binary_sha256,
                capabilities,
                needs_upgrade: false,
            }
        }
    }

    pub async fn metrics(&self) -> TunnelLiveMetrics {
        let guard = self.active.lock().await;
        if let Some(active) = guard.as_ref() {
            active.metrics.read().await.clone()
        } else {
            TunnelLiveMetrics::default()
        }
    }

    /// Tears down any currently running tunnel cleanly, removing routes and closing the TUN interface.
    pub async fn disconnect(&self) -> ClientResult<()> {
        let prev = {
            let mut guard = self.active.lock().await;
            guard.take()
        };
        if let Some(active) = prev {
            Self::teardown_handle(active).await;
        }
        Ok(())
    }

    /// Establishes a fresh userspace tunnel (`wireguard` gateway mode or `headscale` Tailscale P2P + DERP mesh mode),
    /// configures OS TUN + routes + DNS, and starts the encrypted dataplane.
    pub async fn connect(&self, spec: DaemonTunnelSpec) -> ClientResult<DaemonStatusReport> {
        self.disconnect().await?;

        let primary_cidr = spec
            .public
            .addresses
            .first()
            .ok_or_else(|| ClientError::InvalidConfig("隧道未分配有效的虚拟网卡地址".into()))?;
        let (assigned_ipv4, netmask_v4, prefix_len) = parse_ipv4_cidr(primary_cidr)?;
        let priv_bytes = decode_key_32(&spec.private_key)?;

        let is_mesh = spec.public.is_tailscale_mesh();
        let pin_endpoint_str = spec.public.primary_underlay_endpoint();
        let endpoint_addr = resolve_gateway_endpoint(pin_endpoint_str).await?;

        let mtu = if spec.public.mtu >= 1280 && spec.public.mtu <= 1500 {
            spec.public.mtu
        } else {
            1420
        };

        // Configure OS TUN interface
        let mut tun_cfg = tun::Configuration::default();
        #[cfg(not(target_os = "macos"))]
        {
            tun_cfg.tun_name("nxw0");
        }
        tun_cfg
            .address(assigned_ipv4)
            .destination(assigned_ipv4)
            .netmask(netmask_v4)
            .mtu(mtu)
            .up();

        let tun_dev = tun::create_as_async(&tun_cfg).map_err(|e| {
            ClientError::TunnelError(format!(
                "创建虚拟网卡失败 (请确认守护进程拥有 root/管理员权限): {e}"
            ))
        })?;

        let interface_name = tun_dev
            .tun_name()
            .unwrap_or_else(|_| "utun-nxw".to_string());

        let bind_addr = if endpoint_addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let udp = UdpSocket::bind(bind_addr)
            .await
            .map_err(|e| ClientError::TunnelError(format!("绑定 UDP 套接字失败: {e}")))?;

        let socket_protector = create_physical_socket_protector();
        #[cfg(unix)]
        if is_mesh || !nexuswan_core::disco_stun::is_local_host_ip(endpoint_addr.ip()) {
            if let Some(ref protect_fn) = socket_protector {
                use std::os::fd::AsRawFd;
                let _ = protect_fn(udp.as_raw_fd());
            }
        }

        let applied_routes = match apply_routes_and_dns(
            &interface_name,
            assigned_ipv4,
            prefix_len,
            endpoint_addr.ip(),
            &spec.public.allowed_ips,
            &spec.public.dns,
        )
        .await
        {
            Ok(state) => state,
            Err(err) => {
                drop(tun_dev);
                return Err(err);
            }
        };

        let initial_routed = parse_routed_subnets(&spec.public.routed_subnets);
        if !initial_routed.is_empty() {
            info!(
                subnets = ?spec.public.routed_subnets,
                "Userspace Subnet Router active (zero ip_forward / zero iptables required)"
            );
        }
        let (routed_subnets_tx, routed_subnets_rx) = watch::channel(Arc::new(initial_routed));

        let assigned_ip_display = assigned_ipv4.to_string();
        let initial_metrics = TunnelLiveMetrics {
            connected: true,
            profile_id: Some(spec.profile_id.clone()),
            interface_name: Some(interface_name.clone()),
            assigned_ip: Some(assigned_ip_display.clone()),
            driver_type: spec.public.driver_type.clone(),
            ..Default::default()
        };
        let metrics = Arc::new(RwLock::new(initial_metrics));
        let route_state = Arc::new(Mutex::new(applied_routes));
        let (stop_tx, stop_rx) = watch::channel(false);

        let (mesh_topology_tx, worker) = if is_mesh {
            let (topo_tx, topo_rx) = watch::channel(Arc::new(spec.public.clone()));
            let worker = tokio::spawn(run_daemon_mesh_adapter_loop(
                priv_bytes,
                tun_dev,
                Arc::new(udp),
                assigned_ipv4,
                prefix_len,
                mtu,
                topo_rx,
                routed_subnets_rx,
                Arc::clone(&metrics),
                socket_protector,
                stop_rx,
            ));
            info!(
                profile_id = %spec.profile_id,
                network = %spec.public.network_name,
                iface = %interface_name,
                ip = %assigned_ip_display,
                derp = %pin_endpoint_str,
                peers = spec.public.mesh_peers.len(),
                "NexusWAN Tailscale P2P + DERP mesh tunnel connected"
            );
            (Some(topo_tx), worker)
        } else {
            let peer_pub_bytes = decode_key_32(&spec.public.server_public_key)?;
            let psk_bytes = match spec.public.preshared_key.as_deref() {
                Some(s) if !s.trim().is_empty() => Some(decode_key_32(s)?),
                _ => None,
            };
            let keepalive = if spec.public.persistent_keepalive > 0 {
                Some(spec.public.persistent_keepalive)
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
            let allow_ipv6 = spec.public.has_ipv6_allowed_ips();
            let worker = tokio::spawn(run_dataplane_loop(
                tunn,
                tun_dev,
                udp,
                endpoint_addr,
                assigned_ipv4,
                prefix_len,
                mtu,
                allow_ipv6,
                routed_subnets_rx,
                Arc::clone(&metrics),
                stop_rx,
            ));
            info!(
                profile_id = %spec.profile_id,
                network = %spec.public.network_name,
                iface = %interface_name,
                ip = %assigned_ip_display,
                endpoint = %endpoint_addr,
                "NexusWAN WireGuard tunnel connected"
            );
            (None, worker)
        };

        let handle = ActiveTunnelHandle {
            spec,
            interface_name,
            assigned_ip: assigned_ip_display,
            metrics,
            route_state,
            routed_subnets_tx,
            mesh_topology_tx,
            stop_tx,
            worker,
        };

        {
            let mut guard = self.active.lock().await;
            *guard = Some(handle);
        }

        Ok(self.status().await)
    }

    /// Applies 0ms hot configuration updates pushed from NexusWAN Control Plane:
    /// - For Tailscale (`headscale`) mesh tunnels: updates `mesh_peers`, `firewall_rules`, `derp_relay`, OS routes, and DNS in-place!
    /// - For WireGuard gateway tunnels: updates OS routes & DNS in-place if core gateway keys/endpoint are unchanged.
    pub async fn hot_reload(&self, new_spec: DaemonTunnelSpec) -> ClientResult<DaemonStatusReport> {
        let mut guard = self.active.lock().await;
        let can_patch_in_place = if let Some(active) = guard.as_ref() {
            let same_core = active.spec.profile_id == new_spec.profile_id
                && active.spec.private_key == new_spec.private_key
                && active.spec.public.is_tailscale_mesh() == new_spec.public.is_tailscale_mesh()
                && active.spec.public.addresses == new_spec.public.addresses
                && active.spec.public.mtu == new_spec.public.mtu;

            if !same_core {
                false
            } else if new_spec.public.is_tailscale_mesh() {
                true
            } else {
                active.spec.public.server_public_key == new_spec.public.server_public_key
                    && active.spec.public.preshared_key == new_spec.public.preshared_key
                    && active.spec.public.endpoint == new_spec.public.endpoint
                    && active.spec.public.has_ipv6_allowed_ips()
                        == new_spec.public.has_ipv6_allowed_ips()
            }
        } else {
            false
        };

        if can_patch_in_place {
            if let Some(active) = guard.as_mut() {
                if active.spec.public.allowed_ips != new_spec.public.allowed_ips
                    || active.spec.public.dns != new_spec.public.dns
                {
                    let mut rs = active.route_state.lock().await;
                    hot_update_routes_and_dns(
                        &mut rs,
                        &new_spec.public.allowed_ips,
                        &new_spec.public.dns,
                    )
                    .await?;
                }
                let _ = active
                    .routed_subnets_tx
                    .send(Arc::new(parse_routed_subnets(&new_spec.public.routed_subnets)));
                if let Some(topo_tx) = active.mesh_topology_tx.as_ref() {
                    let _ = topo_tx.send(Arc::new(new_spec.public.clone()));
                }
                active.spec = new_spec;
                info!(
                    iface = %active.interface_name,
                    version = active.spec.public.config_version,
                    "Hot-reloaded tunnel topology, routes, and DNS with zero interruption"
                );
            }
            drop(guard);
            return Ok(self.status().await);
        }
        drop(guard);

        info!("Core tunnel parameters changed; reconnecting tunnel");
        self.connect(new_spec).await
    }

    async fn teardown_handle(handle: ActiveTunnelHandle) {
        let _ = handle.stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), handle.worker).await;
        let rs = handle.route_state.lock().await;
        cleanup_routes_and_dns(&rs).await;
        info!(
            profile_id = %handle.spec.profile_id,
            iface = %handle.interface_name,
            "NexusWAN tunnel disconnected cleanly"
        );
    }
}

/// Bridges OS `tun::AsyncDevice` + `UserspaceSubnetRouter` with the shared `MeshEngine` dataplane.
#[allow(clippy::too_many_arguments)]
async fn run_daemon_mesh_adapter_loop(
    self_priv_32: [u8; 32],
    tun_dev: tun::AsyncDevice,
    udp: Arc<UdpSocket>,
    assigned_ipv4: Ipv4Addr,
    assigned_prefix: u8,
    mtu: u16,
    topology_rx: watch::Receiver<Arc<PublicTunnelSpec>>,
    routed_subnets_rx: watch::Receiver<Arc<Vec<Ipv4Subnet>>>,
    metrics: Arc<RwLock<TunnelLiveMetrics>>,
    protector: Option<SocketProtector>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let started_at = Instant::now();
    let (tun_out_tx, tun_out_rx) = mpsc::channel::<Vec<u8>>(4096);
    let (tun_in_tx, mut tun_in_rx) = mpsc::channel::<Vec<u8>>(4096);

    let (router_out_tx, mut router_out_rx) = mpsc::channel::<Vec<u8>>(4096);
    let subnet_router = UserspaceSubnetRouter::spawn(mtu, router_out_tx, stop_rx.clone());

    let shared_telemetry = Arc::new(StdRwLock::new(MeshTelemetrySnapshot::default()));
    let mesh_handle = tokio::spawn(run_mesh_dataplane_loop(
        self_priv_32,
        Some(assigned_ipv4),
        udp,
        topology_rx,
        tun_out_rx,
        tun_in_tx,
        Arc::clone(&shared_telemetry),
        protector,
        stop_rx.clone(),
    ));

    let mut tun_buf = vec![0u8; MAX_PACKET_BUF];
    let mut stats_sync = tokio::time::interval(Duration::from_secs(1));
    stats_sync.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    break;
                }
            }

            tun_read = tun_dev.recv(&mut tun_buf) => {
                match tun_read {
                    Ok(n) if n > 0 => {
                        let _ = tun_out_tx.try_send(tun_buf[..n].to_vec());
                    }
                    Ok(_) => {}
                    Err(err) => {
                        error!(error = %err, "TUN device read failed; stopping mesh adapter loop");
                        break;
                    }
                }
            }

            Some(router_reply_ip) = router_out_rx.recv() => {
                let _ = tun_out_tx.try_send(router_reply_ip);
            }

            Some(plain_ip) = tun_in_rx.recv() => {
                let intercept = {
                    let subnets = routed_subnets_rx.borrow();
                    should_intercept_for_subnet_router(
                        &plain_ip,
                        assigned_ipv4,
                        assigned_prefix,
                        &subnets,
                    )
                };
                if intercept {
                    subnet_router.dispatch_inbound(&plain_ip);
                } else if let Err(e) = tun_dev.send(&plain_ip).await {
                    debug!(error = %e, "TUN device write failed");
                }
            }

            _ = stats_sync.tick() => {
                let maybe_snap = shared_telemetry.read().ok().map(|g| g.clone());
                if let Some(s) = maybe_snap {
                    let mut m = metrics.write().await;
                    m.uptime_sec = started_at.elapsed().as_secs();
                    m.rx_bytes = s.rx_bytes;
                    m.tx_bytes = s.tx_bytes;
                    m.rx_bps = s.rx_bps;
                    m.tx_bps = s.tx_bps;
                    m.last_handshake_ago_sec = s.last_handshake_ago_sec;
                    m.handshake_rtt_ms = s.handshake_rtt_ms;
                    m.packet_loss_pct = s.packet_loss_pct;
                    m.disco_public_key = s.disco_public_key;
                    m.discovered_endpoints = s.discovered_endpoints;
                    m.derp_connected = s.derp_connected;
                    m.p2p_direct_peers = s.p2p_direct_peers;
                }
            }
        }
    }

    let _ = mesh_handle.await;
    let mut m = metrics.write().await;
    m.connected = false;
    m.rx_bps = 0;
    m.tx_bps = 0;
}

/// High-throughput async select loop for single-gateway WireGuard tunnels.
#[allow(clippy::too_many_arguments)]
async fn run_dataplane_loop(
    mut tunn: Tunn,
    tun_dev: tun::AsyncDevice,
    udp: UdpSocket,
    mut gateway_addr: SocketAddr,
    assigned_ipv4: Ipv4Addr,
    assigned_prefix: u8,
    mtu: u16,
    allow_ipv6: bool,
    routed_subnets_rx: watch::Receiver<Arc<Vec<Ipv4Subnet>>>,
    metrics: Arc<RwLock<TunnelLiveMetrics>>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let started_at = Instant::now();
    let mut tun_buf = vec![0u8; MAX_PACKET_BUF];
    let mut udp_buf = vec![0u8; MAX_PACKET_BUF];
    let mut scratch_buf = vec![0u8; MAX_PACKET_BUF];

    let (router_out_tx, mut router_out_rx) = mpsc::channel::<Vec<u8>>(4096);
    let subnet_router = UserspaceSubnetRouter::spawn(mtu, router_out_tx, stop_rx.clone());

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

            tun_read = tun_dev.recv(&mut tun_buf) => {
                match tun_read {
                    Ok(n) if n > 0 => {
                        match tunn.encapsulate(&tun_buf[..n], &mut scratch_buf) {
                            TunnResult::WriteToNetwork(encrypted) => {
                                if let Err(e) = udp.send_to(encrypted, gateway_addr).await {
                                    debug!(error = %e, "UDP send_to failed");
                                }
                            }
                            TunnResult::Err(err) => {
                                debug!(?err, "BoringTun encapsulate error");
                            }
                            _ => {}
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        error!(error = %err, "TUN device read failed; stopping dataplane loop");
                        break;
                    }
                }
            }

            Some(router_reply_ip) = router_out_rx.recv() => {
                match tunn.encapsulate(&router_reply_ip, &mut scratch_buf) {
                    TunnResult::WriteToNetwork(encrypted) => {
                        if let Err(e) = udp.send_to(encrypted, gateway_addr).await {
                            debug!(error = %e, "UDP send_to (userspace router) failed");
                        }
                    }
                    TunnResult::Err(err) => {
                        debug!(?err, "BoringTun encapsulate (userspace router) error");
                    }
                    _ => {}
                }
            }

            udp_read = udp.recv_from(&mut udp_buf) => {
                match udp_read {
                    Ok((n, src_addr)) if n > 0 => {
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
                                let intercept = {
                                    let subnets = routed_subnets_rx.borrow();
                                    should_intercept_for_subnet_router(
                                        plain_ip,
                                        assigned_ipv4,
                                        assigned_prefix,
                                        &subnets,
                                    )
                                };
                                if intercept {
                                    subnet_router.dispatch_inbound(plain_ip);
                                } else if let Err(e) = tun_dev.send(plain_ip).await {
                                    debug!(error = %e, "TUN device write failed");
                                }
                            }
                            TunnResult::WriteToTunnelV6(plain_ip, _) => {
                                if allow_ipv6 {
                                    gateway_addr = src_addr;
                                    if let Err(e) = tun_dev.send(plain_ip).await {
                                        debug!(error = %e, "TUN device write failed");
                                    }
                                } else {
                                    debug!("Dropped unconfigured IPv6 packet on IPv4 WireGuard tunnel");
                                }
                            }
                            TunnResult::Err(err) => {
                                debug!(?err, "BoringTun decapsulate error");
                            }
                            TunnResult::Done => {}
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        warn!(error = %err, "UDP recv_from transient error");
                    }
                }
            }

            _ = wg_timer.tick() => {
                match tunn.update_timers(&mut scratch_buf) {
                    TunnResult::WriteToNetwork(packet) => {
                        let _ = udp.send_to(packet, gateway_addr).await;
                    }
                    TunnResult::Err(err) => {
                        debug!(?err, "WireGuard timer error");
                    }
                    _ => {}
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

                let mut m = metrics.write().await;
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

    let mut m = metrics.write().await;
    m.connected = false;
    m.rx_bps = 0;
    m.tx_bps = 0;
}
