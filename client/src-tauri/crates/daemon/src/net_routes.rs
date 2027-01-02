use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(target_os = "macos")]
use std::process::Stdio;
#[cfg(target_os = "macos")]
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tracing::{info, warn};

use nexuswan_core::error::{ClientError, ClientResult};
use nexuswan_core::mesh_types::Ipv4Cidr;

/// Tracks routes and DNS settings applied by `nexuswan-daemon` so they can be
/// diff-updated during hot reload and deterministically cleaned up on disconnect.
#[derive(Debug, Clone)]
pub struct AppliedNetworkState {
    pub interface_name: String,
    pub assigned_ipv4: Ipv4Addr,
    pub assigned_prefix: u8,
    pub endpoint_ip: IpAddr,
    pub physical_gateway: Option<String>,
    pub endpoint_bypass_installed: bool,
    pub installed_routes: BTreeSet<String>,
    pub installed_dns: Vec<String>,
}

/// Parses an IPv4 CIDR address like `"10.100.0.5/24"` into `(ip, netmask, prefix_len)`.
pub fn parse_ipv4_cidr(cidr: &str) -> ClientResult<(Ipv4Addr, Ipv4Addr, u8)> {
    let parsed = Ipv4Cidr::parse_strict(cidr)?;
    Ok((parsed.ip, parsed.netmask_v4(), parsed.prefix_len))
}

fn validate_interface_name(iface: &str) -> ClientResult<()> {
    let trimmed = iface.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' '))
    {
        return Err(ClientError::InvalidConfig(format!(
            "非法的虚拟网卡名称: {iface}"
        )));
    }
    Ok(())
}

fn sanitize_dns_servers(raw_servers: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in raw_servers {
        if let Ok(ip) = raw.trim().parse::<IpAddr>() {
            let canonical = ip.to_string();
            if !out.contains(&canonical) {
                out.push(canonical);
            }
        } else if !raw.trim().is_empty() {
            warn!(dns = %raw.trim(), "Ignored non-IP DNS server entry");
        }
    }
    out
}

/// Clears any stale `scutil` dynamic-store DNS state left behind if `nexuswan-daemon` was previously `SIGKILL`ed.
pub async fn cleanup_stale_platform_dns_on_boot() {
    #[cfg(target_os = "macos")]
    {
        let script = "remove State:/Network/Service/io.nexuswan.daemon/DNS\nquit\n";
        let _ = run_scutil(script).await;
    }
}

/// Resolves a `"host:port"` WireGuard gateway endpoint into a concrete `SocketAddr`.
pub async fn resolve_gateway_endpoint(endpoint: &str) -> ClientResult<SocketAddr> {
    let mut addrs = tokio::net::lookup_host(endpoint.trim())
        .await
        .map_err(|e| ClientError::InvalidConfig(format!("无法解析网关 Endpoint ({endpoint}): {e}")))?;
    // Prefer IPv4 socket address when available for maximum NAT traversal compatibility.
    let all: Vec<SocketAddr> = addrs.by_ref().collect();
    if let Some(v4) = all.iter().find(|a| a.is_ipv4()) {
        return Ok(*v4);
    }
    all.into_iter().next().ok_or_else(|| {
        ClientError::InvalidConfig(format!("网关 Endpoint ({endpoint}) 未返回任何有效地址"))
    })
}

/// Computes the network subnet CIDR (e.g. `10.100.0.5/24` -> `10.100.0.0/24`).
fn canonical_ipv4_subnet(ip: Ipv4Addr, prefix: u8) -> String {
    let mask = if prefix == 0 {
        0
    } else {
        (!0u32) << (32 - prefix)
    };
    let net = Ipv4Addr::from(u32::from(ip) & mask);
    format!("{net}/{prefix}")
}

/// Expands `allowed_ips` into concrete route entries:
/// - `0.0.0.0/0` expands into split default routes `0.0.0.0/1` and `128.0.0.0/1` so the OS DHCP default route is preserved untouched.
/// - Excludes the direct interface subnet if `prefix < 32` since the TUN driver configures the direct connected route.
fn expand_target_routes(
    allowed_ips: &[String],
    assigned_ip: Ipv4Addr,
    assigned_prefix: u8,
) -> (BTreeSet<String>, bool) {
    let direct_subnet = canonical_ipv4_subnet(assigned_ip, assigned_prefix);
    let local_phys = detect_local_physical_ipv4_subnets();
    let mut routes = BTreeSet::new();
    let mut needs_exit_bypass = false;

    for raw in allowed_ips {
        let item = raw.trim();
        if item.is_empty() || item.contains(':') {
            continue;
        }
        if item == "0.0.0.0/0" {
            needs_exit_bypass = true;
            routes.insert("0.0.0.0/1".to_string());
            routes.insert("128.0.0.0/1".to_string());
            continue;
        }
        if let Ok((ip, _, pfx)) = parse_ipv4_cidr(item) {
            let normalized = canonical_ipv4_subnet(ip, pfx);
            if assigned_prefix < 32 && normalized == direct_subnet {
                continue;
            }
            // Prevent self-blackholing if the client is physically connected to the exact LAN subnet being pushed
            if pfx >= 8 && overlaps_local_physical_lan(ip, pfx, &local_phys) {
                info!(
                    cidr = %normalized,
                    "Skipping pushed subnet route that overlaps local physical NIC subnet"
                );
                continue;
            }
            routes.insert(normalized);
        }
    }

    (routes, needs_exit_bypass)
}

fn overlaps_local_physical_lan(route_ip: Ipv4Addr, route_pfx: u8, local_nics: &[(Ipv4Addr, u8)]) -> bool {
    let route_mask = if route_pfx == 0 {
        0
    } else {
        (!0u32) << (32 - route_pfx.min(32))
    };
    let route_net = u32::from(route_ip) & route_mask;
    local_nics.iter().any(|&(nic_ip, nic_pfx)| {
        route_pfx >= nic_pfx && (u32::from(nic_ip) & route_mask) == route_net
    })
}

fn detect_local_physical_ipv4_subnets() -> Vec<(Ipv4Addr, u8)> {
    #[cfg(unix)]
    {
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
                if is_up && !is_loop && !is_ptp && !ifa.ifa_addr.is_null() && !ifa.ifa_netmask.is_null() {
                    let name_ok = if !ifa.ifa_name.is_null() {
                        let cname = std::ffi::CStr::from_ptr(ifa.ifa_name).to_string_lossy();
                        !nexuswan_core::disco_stun::is_virtual_or_bridge_ifname(&cname)
                    } else {
                        true
                    };
                    let fam =
                        std::ptr::addr_of!((*ifa.ifa_addr).sa_family).read_unaligned() as i32;
                    if name_ok && fam == libc::AF_INET {
                        let sin =
                            std::ptr::read_unaligned(ifa.ifa_addr as *const libc::sockaddr_in);
                        let mask_sin =
                            std::ptr::read_unaligned(ifa.ifa_netmask as *const libc::sockaddr_in);
                        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                        let mask_u32 = u32::from_be(mask_sin.sin_addr.s_addr);
                        let pfx = mask_u32.leading_ones() as u8;
                        if pfx >= 8 && !ip.is_unspecified() && !ip.is_loopback() {
                            out.push((ip, pfx));
                        }
                    }
                }
                cur = ifa.ifa_next;
            }
            libc::freeifaddrs(ifap);
        }
        out
    }
    #[cfg(not(unix))]
    {
        Vec::new()
    }
}

/// Applies initial AllowedIPs routes, Exit-Node endpoint loop-prevention bypass, and DNS servers.
/// (Note: Subnet-Router forwarding runs purely in userspace via `UserspaceSubnetRouter`, requiring zero OS `ip_forward` or NAT rules.)
pub async fn apply_routes_and_dns(
    interface_name: &str,
    assigned_ipv4: Ipv4Addr,
    assigned_prefix: u8,
    endpoint_ip: IpAddr,
    allowed_ips: &[String],
    dns_servers: &[String],
) -> ClientResult<AppliedNetworkState> {
    validate_interface_name(interface_name)?;
    // Ensure direct connected subnet route is reachable via utun on macOS point-to-point interfaces
    #[cfg(target_os = "macos")]
    if assigned_prefix < 32 {
        let direct_subnet = canonical_ipv4_subnet(assigned_ipv4, assigned_prefix);
        let _ = add_interface_route(&direct_subnet, interface_name).await;
    }

    let (desired_routes, needs_exit_bypass) =
        expand_target_routes(allowed_ips, assigned_ipv4, assigned_prefix);

    let mut physical_gateway = None;
    let mut endpoint_bypass_installed = false;

    if needs_exit_bypass {
        physical_gateway = detect_default_gateway().await;
        if let (IpAddr::V4(ep_v4), Some(gw)) = (endpoint_ip, physical_gateway.as_deref()) {
            if add_gateway_bypass_route(ep_v4, gw).await.is_ok() {
                endpoint_bypass_installed = true;
                info!(endpoint = %ep_v4, gateway = %gw, "Installed /32 physical gateway bypass for Exit Node");
            }
        }
    }

    let mut installed_routes = BTreeSet::new();
    for cidr in &desired_routes {
        match add_interface_route(cidr, interface_name).await {
            Ok(()) => {
                installed_routes.insert(cidr.clone());
            }
            Err(err) => {
                warn!(cidr = %cidr, iface = %interface_name, error = %err, "Failed to install route");
            }
        }
    }

    let clean_dns = sanitize_dns_servers(dns_servers);
    if !clean_dns.is_empty() {
        if let Err(err) = apply_platform_dns(interface_name, &clean_dns).await {
            warn!(iface = %interface_name, error = %err, "Non-fatal DNS registration warning");
        }
    }

    Ok(AppliedNetworkState {
        interface_name: interface_name.to_string(),
        assigned_ipv4,
        assigned_prefix,
        endpoint_ip,
        physical_gateway,
        endpoint_bypass_installed,
        installed_routes,
        installed_dns: clean_dns,
    })
}

/// Diff-updates system routes and DNS servers in-place with 0ms tunnel interruption.
pub async fn hot_update_routes_and_dns(
    state: &mut AppliedNetworkState,
    new_allowed_ips: &[String],
    new_dns_servers: &[String],
) -> ClientResult<()> {
    let (desired_routes, needs_exit_bypass) = expand_target_routes(
        new_allowed_ips,
        state.assigned_ipv4,
        state.assigned_prefix,
    );

    // Handle Exit-Node bypass transition
    if needs_exit_bypass && !state.endpoint_bypass_installed {
        if state.physical_gateway.is_none() {
            state.physical_gateway = detect_default_gateway().await;
        }
        if let (IpAddr::V4(ep_v4), Some(gw)) =
            (state.endpoint_ip, state.physical_gateway.as_deref())
        {
            if add_gateway_bypass_route(ep_v4, gw).await.is_ok() {
                state.endpoint_bypass_installed = true;
            }
        }
    }

    // Remove obsolete routes first
    let to_remove: Vec<String> = state
        .installed_routes
        .difference(&desired_routes)
        .cloned()
        .collect();
    for cidr in to_remove {
        let _ = delete_interface_route(&cidr, &state.interface_name).await;
        state.installed_routes.remove(&cidr);
    }

    if !needs_exit_bypass && state.endpoint_bypass_installed {
        if let (IpAddr::V4(ep_v4), Some(gw)) =
            (state.endpoint_ip, state.physical_gateway.as_deref())
        {
            let _ = delete_gateway_bypass_route(ep_v4, gw).await;
        }
        state.endpoint_bypass_installed = false;
    }

    // Add newly pushed routes
    let to_add: Vec<String> = desired_routes
        .difference(&state.installed_routes)
        .cloned()
        .collect();
    for cidr in to_add {
        if add_interface_route(&cidr, &state.interface_name).await.is_ok() {
            state.installed_routes.insert(cidr);
        }
    }

    // Re-apply DNS if changed
    let clean_dns = sanitize_dns_servers(new_dns_servers);
    if clean_dns != state.installed_dns {
        if clean_dns.is_empty() {
            let _ = clear_platform_dns(&state.interface_name).await;
        } else {
            let _ = apply_platform_dns(&state.interface_name, &clean_dns).await;
        }
        state.installed_dns = clean_dns;
    }

    Ok(())
}

/// Deterministically cleans up all installed routes, Exit-Node bypass route, and custom DNS entries.
pub async fn cleanup_routes_and_dns(state: &AppliedNetworkState) {
    if !state.installed_dns.is_empty() {
        let _ = clear_platform_dns(&state.interface_name).await;
    }

    for cidr in &state.installed_routes {
        let _ = delete_interface_route(cidr, &state.interface_name).await;
    }

    #[cfg(target_os = "macos")]
    if state.assigned_prefix < 32 {
        let direct_subnet = canonical_ipv4_subnet(state.assigned_ipv4, state.assigned_prefix);
        let _ = delete_interface_route(&direct_subnet, &state.interface_name).await;
    }

    if state.endpoint_bypass_installed {
        if let (IpAddr::V4(ep_v4), Some(gw)) =
            (state.endpoint_ip, state.physical_gateway.as_deref())
        {
            let _ = delete_gateway_bypass_route(ep_v4, gw).await;
        }
    }
}

async fn run_cmd(program: &str, args: &[&str]) -> ClientResult<String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .await
        .map_err(|e| ClientError::TunnelError(format!("{program} 执行失败: {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(ClientError::TunnelError(format!(
            "{program} {:?} 退出码异常: {stderr}",
            args
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

async fn detect_default_gateway() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        // Prefer parsing `netstat -rn -f inet` for the physical non-utun default route so
        // third-party Fake-IP TUN proxies (Clash / Surge `utun*`) never mask the real gateway!
        if let Ok(table) = run_cmd("/usr/sbin/netstat", &["-rn", "-f", "inet"]).await {
            for line in table.lines() {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 4
                    && (cols[0] == "default" || cols[0] == "0.0.0.0")
                    && !nexuswan_core::disco_stun::is_virtual_or_bridge_ifname(cols[3])
                    && cols[1].parse::<Ipv4Addr>().is_ok()
                {
                    return Some(cols[1].to_string());
                }
            }
        }
        let out = run_cmd("/sbin/route", &["-n", "get", "default"]).await.ok()?;
        for line in out.lines() {
            let trimmed = line.trim();
            if let Some(gw) = trimmed.strip_prefix("gateway:") {
                if let Ok(ip) = gw.trim().parse::<Ipv4Addr>() {
                    return Some(ip.to_string());
                }
            }
        }
        None
    }

    #[cfg(target_os = "linux")]
    {
        let out = run_cmd("ip", &["-4", "route", "show", "default"]).await.ok()?;
        let tokens: Vec<&str> = out.split_whitespace().collect();
        for win in tokens.windows(2) {
            if win[0] == "via" {
                if let Ok(ip) = win[1].parse::<Ipv4Addr>() {
                    return Some(ip.to_string());
                }
            }
        }
        None
    }

    #[cfg(target_os = "windows")]
    {
        let out = run_cmd(
            "powershell",
            &[
                "-NoProfile",
                "-Command",
                "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).NextHop",
            ],
        )
        .await
        .ok()?;
        out.trim().parse::<Ipv4Addr>().ok().map(|ip| ip.to_string())
    }
}

async fn add_gateway_bypass_route(endpoint_ip: Ipv4Addr, gateway: &str) -> ClientResult<()> {
    let host_str = endpoint_ip.to_string();
    #[cfg(target_os = "macos")]
    {
        let _ = run_cmd("/sbin/route", &["-n", "delete", "-host", &host_str]).await;
        run_cmd("/sbin/route", &["-n", "add", "-host", &host_str, gateway]).await?;
    }
    #[cfg(target_os = "linux")]
    {
        let cidr = format!("{host_str}/32");
        run_cmd("ip", &["route", "replace", &cidr, "via", gateway]).await?;
    }
    #[cfg(target_os = "windows")]
    {
        let _ = run_cmd("route", &["delete", &host_str]).await;
        run_cmd(
            "route",
            &["add", &host_str, "mask", "255.255.255.255", gateway, "metric", "1"],
        )
        .await?;
    }
    Ok(())
}

async fn delete_gateway_bypass_route(endpoint_ip: Ipv4Addr, _gateway: &str) -> ClientResult<()> {
    let host_str = endpoint_ip.to_string();
    #[cfg(target_os = "macos")]
    {
        run_cmd("/sbin/route", &["-n", "delete", "-host", &host_str]).await?;
    }
    #[cfg(target_os = "linux")]
    {
        let cidr = format!("{host_str}/32");
        run_cmd("ip", &["route", "del", &cidr]).await?;
    }
    #[cfg(target_os = "windows")]
    {
        run_cmd("route", &["delete", &host_str]).await?;
    }
    Ok(())
}

async fn add_interface_route(cidr: &str, iface: &str) -> ClientResult<()> {
    #[cfg(target_os = "macos")]
    {
        let _ = run_cmd("/sbin/route", &["-n", "delete", "-net", cidr, "-interface", iface]).await;
        run_cmd("/sbin/route", &["-n", "add", "-net", cidr, "-interface", iface]).await?;
    }
    #[cfg(target_os = "linux")]
    {
        run_cmd("ip", &["route", "replace", cidr, "dev", iface]).await?;
    }
    #[cfg(target_os = "windows")]
    {
        let iface_arg = format!("name={iface}");
        let _ = run_cmd(
            "netsh",
            &["interface", "ipv4", "delete", "route", cidr, &iface_arg],
        )
        .await;
        run_cmd(
            "netsh",
            &["interface", "ipv4", "add", "route", cidr, iface, "metric=5"],
        )
        .await?;
    }
    Ok(())
}

async fn delete_interface_route(cidr: &str, iface: &str) -> ClientResult<()> {
    #[cfg(target_os = "macos")]
    {
        run_cmd("/sbin/route", &["-n", "delete", "-net", cidr, "-interface", iface]).await?;
    }
    #[cfg(target_os = "linux")]
    {
        run_cmd("ip", &["route", "del", cidr, "dev", iface]).await?;
    }
    #[cfg(target_os = "windows")]
    {
        run_cmd("netsh", &["interface", "ipv4", "delete", "route", cidr, iface]).await?;
    }
    Ok(())
}

async fn apply_platform_dns(_iface: &str, servers: &[String]) -> ClientResult<()> {
    #[cfg(target_os = "macos")]
    {
        // Use macOS SystemConfiguration dynamic store (`scutil`) just like wg-quick,
        // avoiding persistent mutation of Wi-Fi / Ethernet plists across hard reboots.
        let joined = servers.join(" ");
        let script = format!(
            "d.init\nd.add ServerAddresses * {joined}\nd.add SupplementalMatchDomains * \"\"\nset State:/Network/Service/io.nexuswan.daemon/DNS\nquit\n"
        );
        run_scutil(&script).await?;
    }
    #[cfg(target_os = "linux")]
    {
        let mut args = vec!["dns", _iface];
        for s in servers {
            args.push(s.as_str());
        }
        let _ = run_cmd("resolvectl", &args).await;
    }
    #[cfg(target_os = "windows")]
    {
        validate_interface_name(_iface)?;
        let v4_servers: Vec<&String> = servers
            .iter()
            .filter(|s| s.parse::<Ipv4Addr>().is_ok())
            .collect();
        if let Some(primary) = v4_servers.first() {
            let name_arg = format!("name={_iface}");
            let addr_arg = format!("addr={primary}");
            let _ = run_cmd(
                "netsh",
                &[
                    "interface",
                    "ipv4",
                    "set",
                    "dnsservers",
                    &name_arg,
                    "static",
                    &addr_arg,
                    "primary",
                    "validate=no",
                ],
            )
            .await;
            for (idx, secondary) in v4_servers.iter().skip(1).enumerate() {
                let sec_addr = format!("addr={secondary}");
                let idx_arg = format!("index={}", idx + 2);
                let _ = run_cmd(
                    "netsh",
                    &[
                        "interface",
                        "ipv4",
                        "add",
                        "dnsservers",
                        &name_arg,
                        &sec_addr,
                        &idx_arg,
                        "validate=no",
                    ],
                )
                .await;
            }
        }
    }
    Ok(())
}

async fn clear_platform_dns(_iface: &str) -> ClientResult<()> {
    #[cfg(target_os = "macos")]
    {
        let script = "remove State:/Network/Service/io.nexuswan.daemon/DNS\nquit\n";
        let _ = run_scutil(script).await;
    }
    #[cfg(target_os = "linux")]
    {
        let _ = run_cmd("resolvectl", &["revert", _iface]).await;
    }
    #[cfg(target_os = "windows")]
    {
        let name_arg = format!("name={_iface}");
        let _ = run_cmd(
            "netsh",
            &["interface", "ipv4", "set", "dnsservers", &name_arg, "dhcp"],
        )
        .await;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
async fn run_scutil(script: &str) -> ClientResult<()> {
    let mut child = Command::new("/usr/sbin/scutil")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| ClientError::TunnelError(format!("无法启动 scutil: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .await
            .map_err(|e| ClientError::TunnelError(format!("写入 scutil 失败: {e}")))?;
    }
    let out = child
        .wait_with_output()
        .await
        .map_err(|e| ClientError::TunnelError(format!("等待 scutil 退出失败: {e}")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(ClientError::TunnelError(format!("scutil 执行异常: {err}")));
    }
    Ok(())
}
