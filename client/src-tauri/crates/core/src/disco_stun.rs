use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket};

use crypto_box::aead::Aead;
use crypto_box::{Nonce, PublicKey as BoxPublicKey, SalsaBox, SecretKey as BoxSecretKey};
use rand::RngCore;
use sha2::{Digest, Sha256};

/// Tailscale Disco 6-byte magic header: `"TS💬"` (`0x54 0x53 0xf0 0x9f 0x92 0xac`).
pub const DISCO_MAGIC: [u8; 6] = [0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac];
const DISCO_HEADER_LEN: usize = 6 + 32 + 24; // magic(6) + senderDiscoPub(32) + nonce(24)

const DISCO_TYPE_PING: u8 = 0x01;
const DISCO_TYPE_PONG: u8 = 0x02;
const DISCO_TYPE_CALL_ME_MAYBE: u8 = 0x03;
const DISCO_VERSION_V0: u8 = 0x00;

/// RFC 5389 STUN Magic Cookie (`0x2112A442`).
const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
const STUN_HEADER_LEN: usize = 20;
const STUN_ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const STUN_ATTR_XOR_MAPPED_ADDRESS_ALT: u16 = 0x8020;
const STUN_ATTR_SOFTWARE: u16 = 0x8022;
const STUN_ATTR_FINGERPRINT: u16 = 0x8028;
const STUN_SOFTWARE_TAILNODE: &[u8; 8] = b"tailnode";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoMessage {
    Ping {
        tx_id: [u8; 12],
        node_key: Option<[u8; 32]>,
    },
    Pong {
        tx_id: [u8; 12],
        src: SocketAddr,
    },
    CallMeMaybe {
        my_number: Vec<SocketAddr>,
    },
}

/// Deterministically derives a dedicated Curve25519 NaCl `crypto_box` Disco keypair from the
/// device's 32-byte WireGuard private key (zero extra Vault/Keystore fields required).
pub fn derive_disco_keypair(wg_priv_32: &[u8; 32]) -> (BoxSecretKey, [u8; 32], String) {
    let mut hasher = Sha256::new();
    hasher.update(b"nexuswan:tailscale:disco-key:v1:");
    hasher.update(wg_priv_32);
    let digest = hasher.finalize();

    let mut raw = [0u8; 32];
    raw.copy_from_slice(&digest);
    // RFC 7748 Curve25519 scalar clamping
    raw[0] &= 248;
    raw[31] &= 127;
    raw[31] |= 64;

    let secret = BoxSecretKey::from(raw);
    let pub_bytes = *secret.public_key().as_bytes();
    let formatted = format!("discokey:{}", hex::encode(pub_bytes));
    (secret, pub_bytes, formatted)
}

/// Parses `"discokey:<64-hex>"` or bare `<64-hex>` into a 32-byte Curve25519 Disco public key.
pub fn parse_disco_public_key(raw: &str) -> Option<[u8; 32]> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let hex_part = trimmed.strip_prefix("discokey:").unwrap_or(trimmed).trim();
    let decoded = hex::decode(hex_part).ok()?;
    if decoded.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    if out == [0u8; 32] {
        return None;
    }
    Some(out)
}

#[inline]
pub fn is_disco_packet(pkt: &[u8]) -> bool {
    pkt.len() > DISCO_HEADER_LEN + 16 && pkt[..6] == DISCO_MAGIC
}

/// Encrypts and wraps a Tailscale Disco message (`"TS💬" || self_disco_pub || nonce || nacl_box(payload)`).
pub fn seal_disco_message(
    self_disco_sec: &BoxSecretKey,
    self_disco_pub: &[u8; 32],
    peer_disco_pub: &[u8; 32],
    msg: &DiscoMessage,
) -> Option<Vec<u8>> {
    let inner = marshal_disco_inner(msg);
    let peer_pk = BoxPublicKey::from(*peer_disco_pub);
    let sbox = SalsaBox::new(&peer_pk, self_disco_sec);

    let mut nonce_bytes = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = sbox.encrypt(nonce, inner.as_slice()).ok()?;
    let mut out = Vec::with_capacity(DISCO_HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&DISCO_MAGIC);
    out.extend_from_slice(self_disco_pub);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Some(out)
}

/// Opens and parses an inbound Tailscale Disco packet, returning `(sender_disco_pub_32, DiscoMessage)`.
pub fn open_disco_message(
    self_disco_sec: &BoxSecretKey,
    pkt: &[u8],
) -> Option<([u8; 32], DiscoMessage)> {
    if !is_disco_packet(pkt) {
        return None;
    }
    let mut sender_pub = [0u8; 32];
    sender_pub.copy_from_slice(&pkt[6..38]);
    let nonce = Nonce::from_slice(&pkt[38..62]);
    let ciphertext = &pkt[62..];

    let sender_pk = BoxPublicKey::from(sender_pub);
    let sbox = SalsaBox::new(&sender_pk, self_disco_sec);
    let plain = sbox.decrypt(nonce, ciphertext).ok()?;
    let parsed = parse_disco_inner(&plain)?;
    Some((sender_pub, parsed))
}

fn marshal_disco_inner(msg: &DiscoMessage) -> Vec<u8> {
    match msg {
        DiscoMessage::Ping { tx_id, node_key } => {
            let mut out = Vec::with_capacity(2 + 12 + 32);
            out.push(DISCO_TYPE_PING);
            out.push(DISCO_VERSION_V0);
            out.extend_from_slice(tx_id);
            if let Some(nk) = node_key {
                if *nk != [0u8; 32] {
                    out.extend_from_slice(nk);
                }
            }
            out
        }
        DiscoMessage::Pong { tx_id, src } => {
            let mut out = Vec::with_capacity(2 + 12 + 18);
            out.push(DISCO_TYPE_PONG);
            out.push(DISCO_VERSION_V0);
            out.extend_from_slice(tx_id);
            let (ip16, port) = socket_addr_to_wire18(src);
            out.extend_from_slice(&ip16);
            out.extend_from_slice(&port.to_be_bytes());
            out
        }
        DiscoMessage::CallMeMaybe { my_number } => {
            let mut out = Vec::with_capacity(2 + 18 * my_number.len());
            out.push(DISCO_TYPE_CALL_ME_MAYBE);
            out.push(DISCO_VERSION_V0);
            for addr in my_number {
                let (ip16, port) = socket_addr_to_wire18(addr);
                out.extend_from_slice(&ip16);
                out.extend_from_slice(&port.to_be_bytes());
            }
            out
        }
    }
}

fn parse_disco_inner(plain: &[u8]) -> Option<DiscoMessage> {
    if plain.len() < 2 {
        return None;
    }
    let msg_type = plain[0];
    let ver = plain[1];
    let body = &plain[2..];

    match msg_type {
        DISCO_TYPE_PING => {
            if body.len() < 12 {
                return None;
            }
            let mut tx_id = [0u8; 12];
            tx_id.copy_from_slice(&body[..12]);
            let node_key = if body.len() >= 12 + 32 {
                let mut nk = [0u8; 32];
                nk.copy_from_slice(&body[12..44]);
                if nk == [0u8; 32] {
                    None
                } else {
                    Some(nk)
                }
            } else {
                None
            };
            Some(DiscoMessage::Ping { tx_id, node_key })
        }
        DISCO_TYPE_PONG => {
            if body.len() < 12 + 18 {
                return None;
            }
            let mut tx_id = [0u8; 12];
            tx_id.copy_from_slice(&body[..12]);
            let src = wire18_to_socket_addr(&body[12..30]);
            Some(DiscoMessage::Pong { tx_id, src })
        }
        DISCO_TYPE_CALL_ME_MAYBE => {
            if ver != 0 || body.is_empty() || !body.len().is_multiple_of(18) {
                return Some(DiscoMessage::CallMeMaybe {
                    my_number: Vec::new(),
                });
            }
            let mut my_number = Vec::with_capacity(body.len() / 18);
            for chunk in body.as_chunks::<18>().0 {
                let addr = wire18_to_socket_addr(chunk);
                if addr.port() > 0 && !addr.ip().is_unspecified() {
                    my_number.push(addr);
                }
            }
            Some(DiscoMessage::CallMeMaybe { my_number })
        }
        _ => None,
    }
}

fn socket_addr_to_wire18(addr: &SocketAddr) -> ([u8; 16], u16) {
    let ip16 = match addr.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    };
    (ip16, addr.port())
}

fn wire18_to_socket_addr(raw: &[u8]) -> SocketAddr {
    let mut ip16 = [0u8; 16];
    ip16.copy_from_slice(&raw[..16]);
    let port = u16::from_be_bytes([raw[16], raw[17]]);
    let v6 = Ipv6Addr::from(ip16);
    if let Some(v4) = v6.to_ipv4_mapped() {
        SocketAddr::new(IpAddr::V4(v4), port)
    } else {
        SocketAddr::new(IpAddr::V6(v6), port)
    }
}

// --- Tailscale-Compatible STUN Client (RFC 5389 + SOFTWARE "tailnode" + FINGERPRINT) ---

#[inline]
pub fn is_stun_packet(pkt: &[u8]) -> bool {
    pkt.len() >= STUN_HEADER_LEN
        && (pkt[0] & 0b1100_0000) == 0
        && pkt[4..8] == STUN_MAGIC_COOKIE
}

/// Builds a 40-byte STUN Binding Request matching `tailscale.com/net/stun.Request` byte-for-byte.
pub fn build_stun_binding_request() -> ([u8; 12], Vec<u8>) {
    let mut tx_id = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut tx_id);

    // 20B header + 12B SOFTWARE("tailnode") + 8B FINGERPRINT = 40B
    let mut pkt = Vec::with_capacity(40);
    pkt.extend_from_slice(&[0x00, 0x01]); // Binding Request
    pkt.extend_from_slice(&20u16.to_be_bytes()); // Attribute length
    pkt.extend_from_slice(&STUN_MAGIC_COOKIE);
    pkt.extend_from_slice(&tx_id);

    // Attribute SOFTWARE (0x8022): "tailnode"
    pkt.extend_from_slice(&STUN_ATTR_SOFTWARE.to_be_bytes());
    pkt.extend_from_slice(&(STUN_SOFTWARE_TAILNODE.len() as u16).to_be_bytes());
    pkt.extend_from_slice(STUN_SOFTWARE_TAILNODE);

    // Attribute FINGERPRINT (0x8028): CRC32(pkt_so_far) ^ 0x5354554e
    let fp = crc32fast::hash(&pkt) ^ 0x5354_554e;
    pkt.extend_from_slice(&STUN_ATTR_FINGERPRINT.to_be_bytes());
    pkt.extend_from_slice(&4u16.to_be_bytes());
    pkt.extend_from_slice(&fp.to_be_bytes());

    (tx_id, pkt)
}

/// Parses a STUN Binding Success Response (`0x0101`), extracting `XOR-MAPPED-ADDRESS` or `MAPPED-ADDRESS`.
pub fn parse_stun_binding_response(pkt: &[u8]) -> Option<([u8; 12], SocketAddr)> {
    if !is_stun_packet(pkt) || pkt[0] != 0x01 || pkt[1] != 0x01 {
        return None;
    }
    let attrs_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let body = &pkt[STUN_HEADER_LEN..];
    if attrs_len > body.len() {
        return None;
    }

    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&pkt[8..20]);

    let mut rem = &body[..attrs_len];
    let mut xor_mapped: Option<SocketAddr> = None;
    let mut plain_mapped: Option<SocketAddr> = None;

    while !rem.is_empty() {
        if rem.len() < 4 {
            return None;
        }
        let attr_type = u16::from_be_bytes([rem[0], rem[1]]);
        let attr_len = u16::from_be_bytes([rem[2], rem[3]]) as usize;
        let padded_len = (attr_len + 3) & !3;
        rem = &rem[4..];
        if padded_len > rem.len() {
            return None;
        }
        let val = &rem[..attr_len];
        rem = &rem[padded_len..];

        match attr_type {
            STUN_ATTR_XOR_MAPPED_ADDRESS | STUN_ATTR_XOR_MAPPED_ADDRESS_ALT => {
                if let Some(addr) = decode_stun_mapped_addr(val, Some(&tx_id)) {
                    xor_mapped = Some(addr);
                }
            }
            STUN_ATTR_MAPPED_ADDRESS => {
                if let Some(addr) = decode_stun_mapped_addr(val, None) {
                    plain_mapped = Some(addr);
                }
            }
            _ => {}
        }
    }

    xor_mapped.or(plain_mapped).map(|addr| (tx_id, addr))
}

fn decode_stun_mapped_addr(val: &[u8], xor_tx_id: Option<&[u8; 12]>) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }
    let family = val[1];
    let raw_port = u16::from_be_bytes([val[2], val[3]]);
    let port = if xor_tx_id.is_some() {
        raw_port ^ 0x2112
    } else {
        raw_port
    };
    let addr_slice = &val[4..];

    match family {
        0x01 if addr_slice.len() >= 4 => {
            let mut octets = [0u8; 4];
            octets.copy_from_slice(&addr_slice[..4]);
            if xor_tx_id.is_some() {
                for i in 0..4 {
                    octets[i] ^= STUN_MAGIC_COOKIE[i];
                }
            }
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        0x02 if addr_slice.len() >= 16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&addr_slice[..16]);
            if let Some(tx_id) = xor_tx_id {
                for i in 0..4 {
                    octets[i] ^= STUN_MAGIC_COOKIE[i];
                }
                for i in 4..16 {
                    octets[i] ^= tx_id[i - 4];
                }
            }
            let v6 = Ipv6Addr::from(octets);
            if let Some(v4) = v6.to_ipv4_mapped() {
                Some(SocketAddr::new(IpAddr::V4(v4), port))
            } else {
                Some(SocketAddr::new(IpAddr::V6(v6), port))
            }
        }
        _ => None,
    }
}

/// Discovers local physical non-loopback IPv4 candidate endpoints for direct LAN / Docker P2P UDP hole-punching.
pub fn discover_local_lan_endpoints(
    udp_port: u16,
    probe_target: Option<SocketAddr>,
    exclude_tun_ip: Option<Ipv4Addr>,
) -> Vec<SocketAddr> {
    if udp_port == 0 {
        return Vec::new();
    }
    let mut ips: Vec<Ipv4Addr> = Vec::new();

    // 1. Cross-platform kernel route probe (works reliably on Android, Linux, macOS, and Windows)
    let targets = [
        probe_target,
        Some(SocketAddr::from(([223, 5, 5, 5], 53))),
        Some(SocketAddr::from(([1, 1, 1, 1], 53))),
    ];
    for maybe_dst in targets.into_iter().flatten() {
        if !maybe_dst.is_ipv4() {
            continue;
        }
        if let Ok(sock) = StdUdpSocket::bind("0.0.0.0:0") {
            if sock.connect(maybe_dst).is_ok() {
                if let Ok(SocketAddr::V4(local_v4)) = sock.local_addr() {
                    let ip = *local_v4.ip();
                    if is_usable_lan_ipv4(ip, exclude_tun_ip) && !ips.contains(&ip) {
                        ips.push(ip);
                    }
                }
            }
        }
    }

    // 2. Enumerate multi-NIC physical interfaces on Linux/macOS servers & desktops
    #[cfg(all(unix, not(target_os = "android")))]
    {
        for ip in enumerate_unix_ifaddrs_ipv4(exclude_tun_ip) {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }

    ips.into_iter()
        .take(8)
        .map(|ip| SocketAddr::new(IpAddr::V4(ip), udp_port))
        .collect()
}

fn is_usable_lan_ipv4(ip: Ipv4Addr, exclude_tun_ip: Option<Ipv4Addr>) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast() {
        return false;
    }
    let octets = ip.octets();
    // Exclude RFC 3927 link-local 169.254.0.0/16, CGNAT 100.64.0.0/10 virtual overlay IPs,
    // and RFC 2544 198.18.0.0/15 (used by Clash / Surge / Mihomo / Sing-box Fake-IP TUN interfaces)
    if octets[0] == 169 && octets[1] == 254 {
        return false;
    }
    if octets[0] == 100 && (octets[1] & 0b1100_0000) == 64 {
        return false;
    }
    if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
        return false;
    }
    if Some(ip) == exclude_tun_ip {
        return false;
    }
    true
}

pub fn is_virtual_or_bridge_ifname(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    for prefix in [
        "nxw",
        "utun",
        "tun",
        "tap",
        "wg",
        "tailscale",
        "docker",
        "br-",
        "veth",
        "virbr",
        "cni",
        "flannel",
        "cali",
        "podman",
        "lxcbr",
        "feth",
        "zt",
        "vmnet",
        "vboxnet",
    ] {
        if lower.starts_with(prefix) {
            return true;
        }
    }
    false
}

/// Returns `true` if `ip` is loopback or assigned to one of this host's own active network
/// interfaces. On Linux and macOS, traffic to a local host IP is routed via the kernel's `local`
/// loopback table (`lo` / `lo0`), which must NOT be forced onto an external NIC via
/// `SO_BINDTODEVICE` / `IP_BOUND_IF` (e.g. when a host runs both `nexuswan-agent` DERP/WG and
/// `nexuswan-daemon` client on the same machine).
pub fn is_local_host_ip(ip: IpAddr) -> bool {
    if ip.is_loopback() {
        return true;
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 || ifap.is_null() {
            return false;
        }
        let mut found = false;
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            if (ifa.ifa_flags as i32 & libc::IFF_UP) != 0 && !ifa.ifa_addr.is_null() {
                let fam = std::ptr::addr_of!((*ifa.ifa_addr).sa_family).read_unaligned() as i32;
                match ip {
                    IpAddr::V4(v4) if fam == libc::AF_INET => {
                        let sin =
                            std::ptr::read_unaligned(ifa.ifa_addr as *const libc::sockaddr_in);
                        let addr_v4 = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                        if addr_v4 == v4 {
                            found = true;
                            break;
                        }
                    }
                    IpAddr::V6(v6) if fam == libc::AF_INET6 => {
                        let sin6 =
                            std::ptr::read_unaligned(ifa.ifa_addr as *const libc::sockaddr_in6);
                        let addr_v6 = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                        if addr_v6 == v6 {
                            found = true;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
        found
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        false
    }
}

#[cfg(all(unix, not(target_os = "android")))]
fn enumerate_unix_ifaddrs_ipv4(exclude_tun_ip: Option<Ipv4Addr>) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 || ifap.is_null() {
            return out;
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            let flags = ifa.ifa_flags as i32;
            let is_up = (flags & libc::IFF_UP) != 0;
            let is_loop = (flags & libc::IFF_LOOPBACK) != 0;
            let is_ptp = (flags & libc::IFF_POINTOPOINT) != 0;

            if is_up && !is_loop && !is_ptp && !ifa.ifa_addr.is_null() {
                let name_ok = if !ifa.ifa_name.is_null() {
                    let cname = std::ffi::CStr::from_ptr(ifa.ifa_name).to_string_lossy();
                    !is_virtual_or_bridge_ifname(&cname)
                } else {
                    true
                };

                let fam = std::ptr::addr_of!((*ifa.ifa_addr).sa_family).read_unaligned() as i32;
                if name_ok && fam == libc::AF_INET {
                    let sin = std::ptr::read_unaligned(ifa.ifa_addr as *const libc::sockaddr_in);
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    if is_usable_lan_ipv4(ip, exclude_tun_ip) && !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out
}
