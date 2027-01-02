use std::collections::{HashMap, VecDeque};
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use smoltcp::iface::{Config as SmolConfig, Interface as SmolInterface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{
    Socket as SmolTcpSocket, SocketBuffer as SmolSocketBuffer, State as SmolTcpState,
};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch, Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tracing::{debug, info};

use nexuswan_core::disco_stun::{is_disco_packet, is_stun_packet};
use nexuswan_core::mesh_types::is_forbidden_subnet_router_dst_v4;
use nexuswan_core::net_probe::ping_ip_once;

use crate::net_routes::parse_ipv4_cidr;

const MAX_ACTIVE_TCP_FLOWS: usize = 2048;
const MAX_ACTIVE_UDP_SESSIONS: usize = 2048;
const MAX_ICMP_NAT_ENTRIES: usize = 4096;
const MAX_FALLBACK_ICMP_PROBES: usize = 32;
const TCP_SOCKET_BUF_BYTES: usize = 65536;
const TCP_CHUNK_BYTES: usize = 16384;
const UDP_IDLE_TIMEOUT_SEC: u64 = 120;

/// Pre-parsed IPv4 CIDR subnet used for O(1) per-packet userspace routing lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Subnet {
    network: u32,
    mask: u32,
}

impl Ipv4Subnet {
    pub fn from_ip_prefix(ip: Ipv4Addr, prefix: u8) -> Self {
        let mask = if prefix == 0 {
            0
        } else {
            (!0u32) << (32 - prefix.min(32))
        };
        Self {
            network: u32::from(ip) & mask,
            mask,
        }
    }

    #[inline]
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.mask) == self.network
    }
}

pub fn parse_routed_subnets(raw_cidrs: &[String]) -> Vec<Ipv4Subnet> {
    let mut out = Vec::new();
    for raw in raw_cidrs {
        if let Ok((ip, _, prefix)) = parse_ipv4_cidr(raw) {
            if prefix == 0 || is_forbidden_subnet_router_dst_v4(ip) {
                continue;
            }
            let sub = Ipv4Subnet::from_ip_prefix(ip, prefix);
            if !out.contains(&sub) {
                out.push(sub);
            }
        }
    }
    out
}

/// Fast-path packet classifier called on every decrypted IPv4 frame from BoringTun.
/// Returns `true` when the packet targets one of this peer's advertised `routed_subnets`
/// (excluding this peer's virtual overlay subnet and loopback/link-local/IMDS/multicast/broadcast),
/// steering it into userspace L3->L4 forwarding without touching OS `ip_forward` or kernel `iptables`/`nftables`!
#[inline]
pub fn should_intercept_for_subnet_router(
    pkt: &[u8],
    assigned_ipv4: Ipv4Addr,
    assigned_prefix: u8,
    routed_subnets: &[Ipv4Subnet],
) -> bool {
    if routed_subnets.is_empty() || pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return false;
    }
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    if dst_ip == assigned_ipv4 || is_forbidden_subnet_router_dst_v4(dst_ip) {
        return false;
    }
    if assigned_prefix < 32 {
        let overlay = Ipv4Subnet::from_ip_prefix(assigned_ipv4, assigned_prefix);
        if overlay.contains(dst_ip) {
            return false;
        }
    }
    routed_subnets.iter().any(|sub| sub.contains(dst_ip))
}

/// Self-contained Userspace Netstack Subnet Router (TCP via `smoltcp` AnyIP + UDP NAT + ICMP Proxy).
pub struct UserspaceSubnetRouter {
    inbound_tx: mpsc::Sender<Vec<u8>>,
}

impl UserspaceSubnetRouter {
    pub fn spawn(
        mtu: u16,
        to_wg_tx: mpsc::Sender<Vec<u8>>,
        stop_rx: watch::Receiver<bool>,
    ) -> Self {
        let (inbound_tx, mut inbound_rx) = mpsc::channel::<Vec<u8>>(4096);
        let (tcp_tx, tcp_rx) = mpsc::channel::<Vec<u8>>(2048);
        let (udp_tx, udp_rx) = mpsc::channel::<Vec<u8>>(2048);
        let (icmp_tx, icmp_rx) = mpsc::channel::<Vec<u8>>(512);

        tokio::spawn(run_tcp_stack_task(
            mtu.max(1280) as usize,
            tcp_rx,
            to_wg_tx.clone(),
            stop_rx.clone(),
        ));
        tokio::spawn(run_udp_nat_task(
            mtu.max(1280) as usize,
            udp_rx,
            to_wg_tx.clone(),
            stop_rx.clone(),
        ));
        tokio::spawn(run_icmp_proxy_task(icmp_rx, to_wg_tx, stop_rx.clone()));

        let mut disp_stop = stop_rx;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = disp_stop.changed() => {
                        if changed.is_err() || *disp_stop.borrow() {
                            break;
                        }
                    }
                    maybe_pkt = inbound_rx.recv() => {
                        let Some(pkt) = maybe_pkt else { break };
                        if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
                            continue;
                        }
                        match pkt[9] {
                            6 => { let _ = tcp_tx.try_send(pkt); }
                            17 => { let _ = udp_tx.try_send(pkt); }
                            1 => { let _ = icmp_tx.try_send(pkt); }
                            _ => {}
                        }
                    }
                }
            }
        });

        Self { inbound_tx }
    }

    #[inline]
    pub fn dispatch_inbound(&self, ipv4_packet: &[u8]) {
        let _ = self.inbound_tx.try_send(ipv4_packet.to_vec());
    }
}

// ============================================================================
// 1. Userspace TCP Stack (`smoltcp` AnyIP Transparent L3 -> L4 Stream Relay)
// ============================================================================

type TcpFlowKey = (Ipv4Addr, u16, Ipv4Addr, u16);

struct VirtualIpDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl VirtualIpDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(256),
            tx_queue: VecDeque::with_capacity(256),
        }
    }
}

struct VecRxToken(Vec<u8>);

impl RxToken for VecRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VecTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for VecTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for VirtualIpDevice {
    type RxToken<'a> = VecRxToken;
    type TxToken<'a> = VecTxToken<'a>;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VecRxToken(pkt), VecTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VecTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct PendingSyn {
    latest_syn_pkt: Vec<u8>,
    syn_seq: u32,
}

enum UpstreamEvent {
    Data {
        data: Vec<u8>,
        permit: OwnedSemaphorePermit,
    },
    Eof,
    Reset,
}

struct QueuedChunk {
    data: Vec<u8>,
    offset: usize,
    _permit: OwnedSemaphorePermit,
}

struct ActiveTcpFlow {
    handle: SocketHandle,
    to_upstream_tx: Option<mpsc::Sender<Vec<u8>>>,
    to_client_queue: VecDeque<QueuedChunk>,
    upstream_eof: bool,
    upstream_reset: bool,
    server_fin_queued: bool,
    last_activity: Instant,
}

async fn run_tcp_stack_task(
    mtu: usize,
    mut tcp_rx: mpsc::Receiver<Vec<u8>>,
    to_wg_tx: mpsc::Sender<Vec<u8>>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let epoch = Instant::now();
    let smol_now = || SmolInstant::from_micros(epoch.elapsed().as_micros() as i64);

    let mut device = VirtualIpDevice::new(mtu);
    let mut cfg = SmolConfig::new(HardwareAddress::Ip);
    cfg.random_seed = rand::random();

    let mut iface = SmolInterface::new(cfg, &mut device, smol_now());
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::v4(198, 18, 0, 1), 32));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(198, 18, 0, 1));

    let mut sockets = SocketSet::new(vec![]);
    let mut active_flows: HashMap<TcpFlowKey, ActiveTcpFlow> = HashMap::new();
    let mut pending_syns: HashMap<TcpFlowKey, PendingSyn> = HashMap::new();

    let (connect_tx, mut connect_rx) =
        mpsc::channel::<(TcpFlowKey, Result<std::io::Result<TcpStream>, ()>)>(512);
    let (up_event_tx, mut up_event_rx) = mpsc::channel::<(TcpFlowKey, UpstreamEvent)>(2048);
    let wake_notify = Arc::new(Notify::new());

    let mut reap_ticker = tokio::time::interval(Duration::from_secs(30));
    reap_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        // Compute smoltcp's next timer deadline (retransmissions, delayed ACKs, TIME_WAIT)
        let poll_wait = match iface.poll_delay(smol_now(), &sockets) {
            Some(d) if d.total_micros() == 0 => Duration::ZERO,
            Some(d) => Duration::from_micros(d.total_micros()),
            None => Duration::from_secs(3600),
        };

        tokio::select! {
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    break;
                }
            }

            maybe_pkt = tcp_rx.recv() => {
                let Some(pkt) = maybe_pkt else { break };
                handle_inbound_tcp_packet(
                    pkt,
                    &mut device,
                    &mut iface,
                    &mut sockets,
                    &mut active_flows,
                    &mut pending_syns,
                    &connect_tx,
                    &to_wg_tx,
                    &smol_now,
                );
            }

            Some((key, res)) = connect_rx.recv() => {
                if let Some(pending) = pending_syns.remove(&key) {
                    match res {
                        Ok(Ok(stream)) => {
                            let _ = stream.set_nodelay(true);
                            let (mut rd, mut wr) = stream.into_split();

                            let rx_buf = SmolSocketBuffer::new(vec![0u8; TCP_SOCKET_BUF_BYTES]);
                            let tx_buf = SmolSocketBuffer::new(vec![0u8; TCP_SOCKET_BUF_BYTES]);
                            let mut sock = SmolTcpSocket::new(rx_buf, tx_buf);
                            sock.set_nagle_enabled(false);
                            sock.set_keep_alive(Some(SmolDuration::from_secs(30)));
                            sock.set_timeout(Some(SmolDuration::from_secs(120)));

                            let (_, _, dst_ip, dst_port) = key;
                            if sock.listen((IpAddress::Ipv4(dst_ip), dst_port)).is_ok() {
                                let handle = sockets.add(sock);
                                let (to_up_tx, mut to_up_rx) = mpsc::channel::<Vec<u8>>(32);
                                let sem = Arc::new(Semaphore::new(4));

                                let wake_wr = Arc::clone(&wake_notify);
                                tokio::spawn(async move {
                                    while let Some(chunk) = to_up_rx.recv().await {
                                        if wr.write_all(&chunk).await.is_err() {
                                            break;
                                        }
                                        wake_wr.notify_one();
                                    }
                                    let _ = wr.shutdown().await;
                                });

                                let up_tx = up_event_tx.clone();
                                tokio::spawn(async move {
                                    let mut buf = vec![0u8; TCP_CHUNK_BYTES];
                                    loop {
                                        let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                                            break;
                                        };
                                        match rd.read(&mut buf).await {
                                            Ok(0) => {
                                                let _ = up_tx.send((key, UpstreamEvent::Eof)).await;
                                                break;
                                            }
                                            Ok(n) => {
                                                if up_tx
                                                    .send((
                                                        key,
                                                        UpstreamEvent::Data {
                                                            data: buf[..n].to_vec(),
                                                            permit,
                                                        },
                                                    ))
                                                    .await
                                                    .is_err()
                                                {
                                                    break;
                                                }
                                            }
                                            Err(_) => {
                                                let _ = up_tx.send((key, UpstreamEvent::Reset)).await;
                                                break;
                                            }
                                        }
                                    }
                                });

                                active_flows.insert(
                                    key,
                                    ActiveTcpFlow {
                                        handle,
                                        to_upstream_tx: Some(to_up_tx),
                                        to_client_queue: VecDeque::new(),
                                        upstream_eof: false,
                                        upstream_reset: false,
                                        server_fin_queued: false,
                                        last_activity: Instant::now(),
                                    },
                                );

                                // Immediately deliver the held SYN into smoltcp so this socket claims the 4-tuple
                                device.rx_queue.push_back(pending.latest_syn_pkt);
                                drive_smoltcp_io(
                                    &mut device,
                                    &mut iface,
                                    &mut sockets,
                                    &mut active_flows,
                                    &to_wg_tx,
                                    &smol_now,
                                );
                                // If the held SYN had an invalid checksum and failed to transition out of Listen,
                                // remove the orphaned wildcard listener immediately so it cannot claim unrelated SYNs.
                                if active_flows.contains_key(&key)
                                    && sockets.get::<SmolTcpSocket>(handle).state()
                                        == SmolTcpState::Listen
                                {
                                    active_flows.remove(&key);
                                    sockets.remove(handle);
                                }
                            }
                        }
                        Ok(Err(io_err)) if io_err.kind() == ErrorKind::ConnectionRefused => {
                            let (src_ip, src_port, dst_ip, dst_port) = key;
                            let rst = build_tcp_rst_packet(
                                dst_ip,
                                dst_port,
                                src_ip,
                                src_port,
                                0,
                                pending.syn_seq.wrapping_add(1),
                                true,
                            );
                            let _ = to_wg_tx.try_send(rst);
                        }
                        _ => {
                            // Unreachable or timed out: drop silently for authentic SYN timeout behavior
                        }
                    }
                }
            }

            Some((key, ev)) = up_event_rx.recv() => {
                if let Some(flow) = active_flows.get_mut(&key) {
                    flow.last_activity = Instant::now();
                    match ev {
                        UpstreamEvent::Data { data, permit } => {
                            flow.to_client_queue.push_back(QueuedChunk {
                                data,
                                offset: 0,
                                _permit: permit,
                            });
                        }
                        UpstreamEvent::Eof => {
                            flow.upstream_eof = true;
                        }
                        UpstreamEvent::Reset => {
                            flow.upstream_reset = true;
                        }
                    }
                    drive_smoltcp_io(
                        &mut device,
                        &mut iface,
                        &mut sockets,
                        &mut active_flows,
                        &to_wg_tx,
                        &smol_now,
                    );
                }
            }

            _ = wake_notify.notified() => {
                drive_smoltcp_io(
                    &mut device,
                    &mut iface,
                    &mut sockets,
                    &mut active_flows,
                    &to_wg_tx,
                    &smol_now,
                );
            }

            _ = tokio::time::sleep(poll_wait) => {
                drive_smoltcp_io(
                    &mut device,
                    &mut iface,
                    &mut sockets,
                    &mut active_flows,
                    &to_wg_tx,
                    &smol_now,
                );
            }

            _ = reap_ticker.tick() => {
                let now = Instant::now();
                active_flows.retain(|_, flow| {
                    let sock = sockets.get::<SmolTcpSocket>(flow.handle);
                    let stale = now.duration_since(flow.last_activity) > Duration::from_secs(600);
                    let closed = matches!(sock.state(), SmolTcpState::Closed | SmolTcpState::TimeWait)
                        && (flow.server_fin_queued || flow.upstream_reset || now.duration_since(flow.last_activity) > Duration::from_secs(10));
                    if stale || closed {
                        sockets.remove(flow.handle);
                        false
                    } else {
                        true
                    }
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_inbound_tcp_packet<F>(
    pkt: Vec<u8>,
    device: &mut VirtualIpDevice,
    iface: &mut SmolInterface,
    sockets: &mut SocketSet<'static>,
    active_flows: &mut HashMap<TcpFlowKey, ActiveTcpFlow>,
    pending_syns: &mut HashMap<TcpFlowKey, PendingSyn>,
    connect_tx: &mpsc::Sender<(TcpFlowKey, Result<std::io::Result<TcpStream>, ()>)>,
    to_wg_tx: &mpsc::Sender<Vec<u8>>,
    smol_now: &F,
) where
    F: Fn() -> SmolInstant,
{
    let Some((ihl, total_len)) = parse_ipv4_bounds(&pkt) else {
        return;
    };
    if total_len < ihl + 20 {
        return;
    }
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    if is_forbidden_subnet_router_dst_v4(dst_ip) {
        return;
    }
    let tcp = &pkt[ihl..total_len];
    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    if dst_port == 0 {
        return;
    }
    let seq_num = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let ack_num = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
    let flags = tcp[13];

    let key: TcpFlowKey = (src_ip, src_port, dst_ip, dst_port);

    if let Some(flow) = active_flows.get_mut(&key) {
        flow.last_activity = Instant::now();
        device.rx_queue.push_back(pkt);
        drive_smoltcp_io(device, iface, sockets, active_flows, to_wg_tx, smol_now);
        return;
    }

    let is_pure_syn = (flags & 0x02) != 0 && (flags & 0x10) == 0 && (flags & 0x04) == 0;
    if is_pure_syn {
        if let Some(existing) = pending_syns.get_mut(&key) {
            existing.latest_syn_pkt = pkt;
            return;
        }
        if active_flows.len() + pending_syns.len() >= MAX_ACTIVE_TCP_FLOWS {
            return;
        }
        pending_syns.insert(
            key,
            PendingSyn {
                latest_syn_pkt: pkt,
                syn_seq: seq_num,
            },
        );
        let tx = connect_tx.clone();
        tokio::spawn(async move {
            let target = SocketAddr::V4(SocketAddrV4::new(dst_ip, dst_port));
            let res = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(target))
                .await
                .map_err(|_| ());
            let _ = tx.send((key, res)).await;
        });
    } else if (flags & 0x04) == 0 {
        // Unknown non-SYN flow (e.g. half-open connection before daemon restart): reply with clean RST
        let rst = if (flags & 0x10) != 0 {
            build_tcp_rst_packet(dst_ip, dst_port, src_ip, src_port, ack_num, 0, false)
        } else {
            build_tcp_rst_packet(
                dst_ip,
                dst_port,
                src_ip,
                src_port,
                0,
                seq_num.wrapping_add(1),
                true,
            )
        };
        let _ = to_wg_tx.try_send(rst);
    }
}

fn drive_smoltcp_io<F>(
    device: &mut VirtualIpDevice,
    iface: &mut SmolInterface,
    sockets: &mut SocketSet<'static>,
    active_flows: &mut HashMap<TcpFlowKey, ActiveTcpFlow>,
    to_wg_tx: &mpsc::Sender<Vec<u8>>,
    smol_now: &F,
) where
    F: Fn() -> SmolInstant,
{
    loop {
        let _ = iface.poll(smol_now(), device, sockets);

        while let Some(out_pkt) = device.tx_queue.pop_front() {
            let _ = to_wg_tx.try_send(out_pkt);
        }

        let mut made_progress = false;
        let mut finished_keys = Vec::new();

        for (&key, flow) in active_flows.iter_mut() {
            let sock = sockets.get_mut::<SmolTcpSocket>(flow.handle);

            if flow.upstream_reset {
                sock.abort();
                finished_keys.push(key);
                made_progress = true;
                continue;
            }

            // 1. Pump client -> smoltcp -> upstream TcpStream writer (respecting bounded channel capacity)
            if let Some(tx) = flow.to_upstream_tx.as_ref() {
                while sock.can_recv() {
                    let Ok(permit) = tx.try_reserve() else {
                        break;
                    };
                    let mut extracted = Vec::new();
                    let _ = sock.recv(|buf| {
                        let take = buf.len().min(TCP_CHUNK_BYTES);
                        extracted.extend_from_slice(&buf[..take]);
                        (take, ())
                    });
                    if extracted.is_empty() {
                        break;
                    }
                    permit.send(extracted);
                    flow.last_activity = Instant::now();
                    made_progress = true;
                }

                // Propagate client FIN -> upstream TCP half-close
                if !sock.may_recv()
                    && !matches!(
                        sock.state(),
                        SmolTcpState::Listen | SmolTcpState::SynReceived
                    )
                {
                    flow.to_upstream_tx = None;
                }
            }

            // 2. Pump upstream TcpStream reader -> smoltcp -> client
            while sock.can_send() {
                let Some(front) = flow.to_client_queue.front_mut() else {
                    break;
                };
                match sock.send_slice(&front.data[front.offset..]) {
                    Ok(sent) if sent > 0 => {
                        front.offset += sent;
                        if front.offset >= front.data.len() {
                            // Dropping QueuedChunk releases OwnedSemaphorePermit, unblocking upstream reader!
                            flow.to_client_queue.pop_front();
                        }
                        flow.last_activity = Instant::now();
                        made_progress = true;
                    }
                    _ => break,
                }
            }

            if flow.upstream_eof && flow.to_client_queue.is_empty() && !flow.server_fin_queued {
                sock.close();
                flow.server_fin_queued = true;
                made_progress = true;
            }

            if sock.state() == SmolTcpState::Closed {
                finished_keys.push(key);
            }
        }

        for k in finished_keys {
            if let Some(removed) = active_flows.remove(&k) {
                sockets.remove(removed.handle);
            }
        }

        if !made_progress && device.rx_queue.is_empty() {
            // Run one final poll if state transitions queued outbound TCP segments (FIN/RST/ACK)
            let _ = iface.poll(smol_now(), device, sockets);
            while let Some(out_pkt) = device.tx_queue.pop_front() {
                let _ = to_wg_tx.try_send(out_pkt);
            }
            break;
        }
    }
}

// ============================================================================
// 2. Userspace UDP NAT Session Pool
// ============================================================================

struct UdpSessionHandle {
    session_id: u64,
    socket: Arc<UdpSocket>,
    last_active_sec: Arc<AtomicU64>,
    reader_task: JoinHandle<()>,
}

impl Drop for UdpSessionHandle {
    fn drop(&mut self) {
        self.reader_task.abort();
    }
}

async fn run_udp_nat_task(
    mtu: usize,
    mut udp_rx: mpsc::Receiver<Vec<u8>>,
    to_wg_tx: mpsc::Sender<Vec<u8>>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let start = Instant::now();
    let mut sessions: HashMap<(Ipv4Addr, u16), UdpSessionHandle> = HashMap::new();
    let (evict_tx, mut evict_rx) = mpsc::channel::<((Ipv4Addr, u16), u64)>(512);
    let max_udp_payload = mtu.saturating_sub(28).max(512);
    let recv_buf_size = (max_udp_payload + 64).min(2048);
    let mut next_session_id: u64 = 1;

    loop {
        tokio::select! {
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    break;
                }
            }

            Some((expired_key, expired_id)) = evict_rx.recv() => {
                let matches = sessions
                    .get(&expired_key)
                    .map(|h| h.session_id == expired_id)
                    .unwrap_or(false);
                if matches {
                    sessions.remove(&expired_key);
                }
            }

            maybe_pkt = udp_rx.recv() => {
                let Some(pkt) = maybe_pkt else { break };
                let Some((ihl, total_len)) = parse_ipv4_bounds(&pkt) else { continue };
                if total_len < ihl + 8 {
                    continue;
                }
                let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
                let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
                if is_forbidden_subnet_router_dst_v4(dst_ip) {
                    continue;
                }
                let udp = &pkt[ihl..total_len];
                let src_port = u16::from_be_bytes([udp[0], udp[1]]);
                let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
                if dst_port == 0 {
                    continue;
                }
                let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
                if udp_len < 8 || ihl + udp_len > total_len {
                    continue;
                }
                let payload = &udp[8..udp_len];
                // Never forward underlay Tailscale Disco or STUN probes through the inner subnet router NAT!
                if is_disco_packet(payload) || is_stun_packet(payload) {
                    continue;
                }
                let key = (src_ip, src_port);
                let cur_sec = start.elapsed().as_secs();

                let sock = if let Some(existing) = sessions.get(&key) {
                    existing.last_active_sec.store(cur_sec, Ordering::Relaxed);
                    Arc::clone(&existing.socket)
                } else {
                    if sessions.len() >= MAX_ACTIVE_UDP_SESSIONS {
                        if let Some((&oldest_k, _)) = sessions
                            .iter()
                            .min_by_key(|(_, v)| v.last_active_sec.load(Ordering::Relaxed))
                        {
                            // Dropping `UdpSessionHandle` immediately aborts its background reader task!
                            sessions.remove(&oldest_k);
                        }
                    }
                    let Ok(bound) = UdpSocket::bind("0.0.0.0:0").await else {
                        continue;
                    };
                    let sock = Arc::new(bound);
                    let last_active = Arc::new(AtomicU64::new(cur_sec));
                    let session_id = next_session_id;
                    next_session_id = next_session_id.wrapping_add(1).max(1);

                    let reader_sock = Arc::clone(&sock);
                    let reader_active = Arc::clone(&last_active);
                    let wg_tx = to_wg_tx.clone();
                    let ev_tx = evict_tx.clone();
                    let mut task_stop = stop_rx.clone();
                    let reader_task = tokio::spawn(async move {
                        let mut buf = vec![0u8; recv_buf_size];
                        loop {
                            tokio::select! {
                                changed = task_stop.changed() => {
                                    if changed.is_err() || *task_stop.borrow() {
                                        break;
                                    }
                                }
                                recv_res = tokio::time::timeout(
                                    Duration::from_secs(UDP_IDLE_TIMEOUT_SEC),
                                    reader_sock.recv_from(&mut buf),
                                ) => {
                                    match recv_res {
                                        Ok(Ok((n, SocketAddr::V4(remote_v4)))) if n <= max_udp_payload => {
                                            reader_active.store(start.elapsed().as_secs(), Ordering::Relaxed);
                                            let pkt = build_udp_ipv4_packet(
                                                *remote_v4.ip(),
                                                remote_v4.port(),
                                                src_ip,
                                                src_port,
                                                &buf[..n],
                                            );
                                            let _ = wg_tx.try_send(pkt);
                                        }
                                        Ok(Ok(_)) => {}
                                        _ => break,
                                    }
                                }
                            }
                        }
                        let _ = ev_tx.try_send((key, session_id));
                    });

                    sessions.insert(
                        key,
                        UdpSessionHandle {
                            session_id,
                            socket: Arc::clone(&sock),
                            last_active_sec: last_active,
                            reader_task,
                        },
                    );

                    sock
                };

                let _ = sock.send_to(payload, SocketAddrV4::new(dst_ip, dst_port)).await;
            }
        }
    }
}

// ============================================================================
// 3. Userspace ICMP Echo Proxy (Raw ICMPv4 NAT + Unprivileged Fallback)
// ============================================================================

#[cfg(unix)]
struct PendingIcmpEntry {
    client_ip: Ipv4Addr,
    target_ip: Ipv4Addr,
    orig_id: u16,
    created_at: Instant,
}

async fn run_icmp_proxy_task(
    mut icmp_rx: mpsc::Receiver<Vec<u8>>,
    to_wg_tx: mpsc::Sender<Vec<u8>>,
    mut stop_rx: watch::Receiver<bool>,
) {
    #[cfg(unix)]
    {
        if let Ok(raw_fd) = open_async_raw_icmp_socket() {
            info!("Userspace Subnet Router initialized sub-millisecond raw ICMPv4 NAT engine");
            run_unix_raw_icmp_loop(raw_fd, icmp_rx, to_wg_tx, stop_rx).await;
            return;
        }
    }

    debug!("Raw ICMP socket unavailable; falling back to userspace ICMP probe synthesizer");
    let probe_sem = Arc::new(Semaphore::new(MAX_FALLBACK_ICMP_PROBES));
    loop {
        tokio::select! {
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
            maybe_pkt = icmp_rx.recv() => {
                let Some(pkt) = maybe_pkt else { break };
                let Some((src_ip, dst_ip, orig_id, seq, payload)) = parse_icmp_echo_request(&pkt) else {
                    continue;
                };
                let Ok(permit) = Arc::clone(&probe_sem).try_acquire_owned() else {
                    continue;
                };
                let wg_tx = to_wg_tx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Ok(res) = ping_ip_once(&dst_ip.to_string()).await {
                        if res.reachable {
                            let reply = build_icmp_echo_reply_ipv4(dst_ip, src_ip, orig_id, seq, 63, &payload);
                            let _ = wg_tx.try_send(reply);
                        }
                    }
                });
            }
        }
    }
}

#[cfg(unix)]
#[allow(deprecated)]
fn open_async_raw_icmp_socket() -> std::io::Result<tokio::io::unix::AsyncFd<socket2::Socket>> {
    use socket2::{Domain, Protocol, Socket, Type};
    let sock = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))?;
    sock.set_nonblocking(true)?;
    tokio::io::unix::AsyncFd::new(sock)
}

#[cfg(unix)]
async fn run_unix_raw_icmp_loop(
    async_sock: tokio::io::unix::AsyncFd<socket2::Socket>,
    mut icmp_rx: mpsc::Receiver<Vec<u8>>,
    to_wg_tx: mpsc::Sender<Vec<u8>>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut nat_table: HashMap<(u16, u16), PendingIcmpEntry> = HashMap::new();
    let mut next_nat_id: u16 = 0x9000;
    let mut recv_buf = [0u8; 2048];

    loop {
        tokio::select! {
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    break;
                }
            }

            maybe_pkt = icmp_rx.recv() => {
                let Some(pkt) = maybe_pkt else { break };
                let Some((src_ip, dst_ip, orig_id, seq, payload)) = parse_icmp_echo_request(&pkt) else {
                    continue;
                };

                let now = Instant::now();
                if nat_table.len() > 1024 {
                    nat_table.retain(|_, v| now.duration_since(v.created_at) < Duration::from_secs(10));
                    if nat_table.len() >= MAX_ICMP_NAT_ENTRIES {
                        continue;
                    }
                }

                let nat_id = next_nat_id;
                next_nat_id = 0x9000 | ((next_nat_id.wrapping_add(1)) & 0x6fff);

                nat_table.insert(
                    (nat_id, seq),
                    PendingIcmpEntry {
                        client_ip: src_ip,
                        target_ip: dst_ip,
                        orig_id,
                        created_at: now,
                    },
                );

                let mut out_icmp = Vec::with_capacity(8 + payload.len());
                out_icmp.extend_from_slice(&[8, 0, 0, 0]);
                out_icmp.extend_from_slice(&nat_id.to_be_bytes());
                out_icmp.extend_from_slice(&seq.to_be_bytes());
                out_icmp.extend_from_slice(&payload);
                let csum = internet_checksum(&out_icmp);
                out_icmp[2..4].copy_from_slice(&csum.to_be_bytes());

                let target_sa = socket2::SockAddr::from(SocketAddrV4::new(dst_ip, 0));
                let _ = async_sock.get_ref().send_to(&out_icmp, &target_sa);
            }

            guard_res = async_sock.readable() => {
                let Ok(mut guard) = guard_res else { continue };
                let _ = guard.try_io(|inner| -> std::io::Result<()> {
                    loop {
                        // Safety: socket2 recv_from_into_uninit or standard raw slice read via std::mem::MaybeUninit
                        let uninit_buf = unsafe {
                            std::slice::from_raw_parts_mut(
                                recv_buf.as_mut_ptr() as *mut std::mem::MaybeUninit<u8>,
                                recv_buf.len(),
                            )
                        };
                        match inner.get_ref().recv_from(uninit_buf) {
                            Ok((n, addr)) => {
                                if n >= 28 {
                                    let raw = &recv_buf[..n];
                                    let ihl = ((raw[0] & 0x0f) as usize) * 4;
                                    if (raw[0] >> 4) == 4 && ihl >= 20 && n >= ihl + 8 {
                                        let reply_ttl = raw[8];
                                        let from_ip = addr
                                            .as_socket_ipv4()
                                            .map(|s| *s.ip())
                                            .unwrap_or_else(|| {
                                                Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15])
                                            });
                                        let icmp = &raw[ihl..n];
                                        if icmp[0] == 0 && icmp[1] == 0 {
                                            let nat_id = u16::from_be_bytes([icmp[4], icmp[5]]);
                                            let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
                                            if let Some(entry) = nat_table.get(&(nat_id, seq)) {
                                                if entry.target_ip == from_ip {
                                                    let reply_pkt = build_icmp_echo_reply_ipv4(
                                                        from_ip,
                                                        entry.client_ip,
                                                        entry.orig_id,
                                                        seq,
                                                        reply_ttl.saturating_sub(1).max(1),
                                                        &icmp[8..],
                                                    );
                                                    let _ = to_wg_tx.try_send(reply_pkt);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => return Err(e),
                            Err(e) => return Err(e),
                        }
                    }
                });
            }
        }
    }
}

// ============================================================================
// Packet Framing & RFC 1071 Checksum Utilities (Zero Duplication)
// ============================================================================

#[inline]
fn parse_ipv4_bounds(pkt: &[u8]) -> Option<(usize, usize)> {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if ihl < 20 || total_len < ihl || total_len > pkt.len() {
        return None;
    }
    Some((ihl, total_len))
}

fn parse_icmp_echo_request(pkt: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr, u16, u16, Vec<u8>)> {
    let (ihl, total_len) = parse_ipv4_bounds(pkt)?;
    if total_len < ihl + 8 {
        return None;
    }
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    if is_forbidden_subnet_router_dst_v4(dst_ip) {
        return None;
    }
    let icmp = &pkt[ihl..total_len];
    if icmp[0] != 8 || icmp[1] != 0 {
        return None;
    }
    let id = u16::from_be_bytes([icmp[4], icmp[5]]);
    let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
    Some((src_ip, dst_ip, id, seq, icmp[8..].to_vec()))
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = checksum_accumulate(0, data);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn checksum_accumulate(mut sum: u32, data: &[u8]) -> u32 {
    let (chunks, remainder) = data.as_chunks::<2>();
    for &ch in chunks {
        sum += u16::from_be_bytes(ch) as u32;
    }
    if let Some(&rem) = remainder.first() {
        sum += ((rem as u16) << 8) as u32;
    }
    sum
}

fn transport_ipv4_checksum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, segment: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum = checksum_accumulate(sum, &src.octets());
    sum = checksum_accumulate(sum, &dst.octets());
    sum += proto as u32;
    sum += segment.len() as u32;
    sum = checksum_accumulate(sum, segment);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let res = !(sum as u16);
    if proto == 17 && res == 0 {
        0xffff
    } else {
        res
    }
}

fn wrap_ipv4_header(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, ttl: u8, payload: &[u8]) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.push(0x45); // Version 4, IHL 5
    pkt.push(0x00); // DSCP / ECN
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&rand::random::<u16>().to_be_bytes());
    pkt.extend_from_slice(&[0x40, 0x00]); // Don't Fragment
    pkt.push(ttl);
    pkt.push(proto);
    pkt.extend_from_slice(&[0x00, 0x00]); // Checksum placeholder
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    let hdr_csum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&hdr_csum.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

fn build_icmp_echo_reply_ipv4(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    id: u16,
    seq: u16,
    ttl: u8,
    echo_payload: &[u8],
) -> Vec<u8> {
    let mut icmp = Vec::with_capacity(8 + echo_payload.len());
    icmp.extend_from_slice(&[0, 0, 0, 0]);
    icmp.extend_from_slice(&id.to_be_bytes());
    icmp.extend_from_slice(&seq.to_be_bytes());
    icmp.extend_from_slice(echo_payload);
    let csum = internet_checksum(&icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    wrap_ipv4_header(src, dst, 1, ttl, &icmp)
}

fn build_udp_ipv4_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let mut udp = Vec::with_capacity(udp_len as usize);
    udp.extend_from_slice(&src_port.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    udp.extend_from_slice(&udp_len.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);
    let csum = transport_ipv4_checksum(src_ip, dst_ip, 17, &udp);
    udp[6..8].copy_from_slice(&csum.to_be_bytes());
    wrap_ipv4_header(src_ip, dst_ip, 17, 64, &udp)
}

fn build_tcp_rst_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    with_ack: bool,
) -> Vec<u8> {
    let mut tcp = [0u8; 20];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = 0x50; // Data offset = 5 (20 bytes)
    tcp[13] = if with_ack { 0x14 } else { 0x04 }; // RST | ACK or RST
    let csum = transport_ipv4_checksum(src_ip, dst_ip, 6, &tcp);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    wrap_ipv4_header(src_ip, dst_ip, 6, 64, &tcp)
}
