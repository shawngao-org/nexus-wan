use std::io::{self, Write};
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand};
use tokio::process::Command;

use nexuswan_core::control_api::{ControlPlaneClient, LoginOutcome, NetworkSummary};
use nexuswan_core::error::{ClientError, ClientResult};
use nexuswan_core::ipc::{
    query_daemon_status_graceful, send_daemon_request, CliJoinLoginInput, CliJoinTokenInput,
    CliStateSnapshot, DaemonRequest, DaemonResponse, HeadlessProfileView,
};
use nexuswan_core::net_probe::ping_ip_once;

#[derive(Parser)]
#[command(
    name = "nexuswan",
    version,
    about = "NexusWAN 跨平台命令行组网客户端 (支持无桌面 Linux / macOS / Windows 服务器)"
)]
struct Cli {
    /// 以 JSON 格式输出状态，便于脚本调用
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// 查看当前守护服务、虚拟网卡、路由、实时吞吐与配额状态
    Status,

    /// 使用一次性接入链接 (nexuswan://...) 或接入码加入虚拟专网
    Join {
        /// nexuswan://enroll?... 链接或 nxwe_... 一次性接入码
        token_or_uri: String,
        /// 控制端地址 (粘贴纯 nxwe_ 接入码时必填，如 http://192.168.100.104:8090)
        #[arg(short, long)]
        server: Option<String>,
        /// 自定义本机设备名称 (默认取系统主机名)
        #[arg(short, long)]
        name: Option<String>,
        /// 仅注册保存配置，不立即连接隧道
        #[arg(long)]
        no_connect: bool,
    },

    /// 使用面板账号密码登录并选择专网注册接入
    Login {
        /// 控制端地址 (例如 http://192.168.100.104:8090)
        #[arg(short, long)]
        server: String,
        /// 面板登录用户名
        #[arg(short, long)]
        user: String,
        /// 登录密码 (不传则在终端安全隐藏输入)
        #[arg(short, long)]
        password: Option<String>,
        /// 两步验证码或恢复码 (开启两步验证时使用，不传则在终端交互式提示)
        #[arg(long)]
        mfa: Option<String>,
        /// 指定要加入的专网名称或 UUID (不传则自动选择或交互式列出)
        #[arg(long)]
        network: Option<String>,
        /// 自定义本机设备名称 (默认取系统主机名)
        #[arg(short, long)]
        name: Option<String>,
        /// 仅注册保存配置，不立即连接隧道
        #[arg(long)]
        no_connect: bool,
    },

    /// 启动专网隧道并开启开机自动连接
    Up {
        /// 指定专网名称、专网 ID 或 Profile ID (默认使用当前活跃专网)
        target: Option<String>,
    },

    /// 断开当前专网隧道并恢复系统路由表
    Down,

    /// 查看同专网节点目录 (可附加 --ping 并发测速)
    Peers {
        /// 并发对所有同网节点执行 ICMP 延迟探测
        #[arg(long)]
        ping: bool,
    },

    /// 对同网指定虚拟 IP 或设备名称执行连续 ICMP 连通性测试
    Ping {
        /// 目标虚拟 IP 或同网设备名称
        target: String,
        /// 发送探测包数量
        #[arg(short, long, default_value_t = 4)]
        count: u32,
    },

    /// 立即向控制端同步最新路由、DNS、配额与同网节点目录 (0ms 热更新)
    Sync,

    /// 在终端直接核销兑换码扩容/续期并立即恢复隧道
    Redeem {
        /// 兑换码 (如 NXW-XXXX-XXXX-XXXX)
        code: String,
        /// 面板用户名
        #[arg(short, long)]
        user: String,
        /// 登录密码 (不传则在终端安全隐藏输入)
        #[arg(short, long)]
        password: Option<String>,
        /// 两步验证码或恢复码 (开启两步验证时使用，不传则在终端交互式提示)
        #[arg(long)]
        mfa: Option<String>,
        /// 控制端地址 (默认复用当前已接入专网的服务器地址)
        #[arg(short, long)]
        server: Option<String>,
    },

    /// 断开并移除本地保存的专网配置与设备私钥
    Leave {
        /// 指定专网名称、专网 ID 或 Profile ID (默认移除当前活跃专网)
        target: Option<String>,
    },

    /// 安装或卸载 nexuswan-daemon 系统后台服务
    Service {
        /// install 或 uninstall
        #[arg(value_parser = ["install", "uninstall"])]
        action: String,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(err) = run_cli(cli).await {
        eprintln!("错误: {err}");
        std::process::exit(1);
    }
}

async fn run_cli(cli: Cli) -> ClientResult<()> {
    let cmd = cli.command.unwrap_or(Commands::Status);

    match cmd {
        Commands::Service { action } => {
            run_service_action(&action).await?;
        }

        Commands::Status => {
            let snap = fetch_cli_state(false).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                print_status_dashboard(&snap);
            }
        }

        Commands::Join {
            token_or_uri,
            server,
            name,
            no_connect,
        } => {
            ensure_daemon_ready().await?;
            let resp = send_daemon_request(DaemonRequest::CliJoinToken(CliJoinTokenInput {
                enroll_input: token_or_uri,
                server_url: server,
                device_name: name,
                auto_connect: !no_connect,
            }))
            .await?;
            let snap = unwrap_cli_state(resp)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                println!("✓ 专网注册成功！");
                print_status_dashboard(&snap);
            }
        }

        Commands::Login {
            server,
            user,
            password,
            mfa,
            network,
            name,
            no_connect,
        } => {
            ensure_daemon_ready().await?;
            let pwd = match password {
                Some(p) if !p.is_empty() => p,
                _ => prompt_password(&format!("请输入账号 {user} 的登录密码: "))?,
            };

            let api = ControlPlaneClient::new(&server)?;
            let access_token = authenticate_with_mfa(&api, &user, &pwd, mfa.as_deref()).await?;
            let networks = api.list_active_networks(&access_token).await?;
            if networks.is_empty() {
                return Err(ClientError::ApiError(
                    "当前账号下没有可接入的活跃 WireGuard 虚拟专网".into(),
                ));
            }

            let chosen = choose_network(&networks, network.as_deref())?;
            let resp = send_daemon_request(DaemonRequest::CliJoinLogin(CliJoinLoginInput {
                server_url: api.base_url().to_string(),
                access_token,
                network_id: chosen.id.clone(),
                device_name: name,
                auto_connect: !no_connect,
            }))
            .await?;
            let snap = unwrap_cli_state(resp)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                println!("✓ 已加入专网「{}」！", chosen.name);
                print_status_dashboard(&snap);
            }
        }

        Commands::Up { target } => {
            ensure_daemon_ready().await?;
            let resp = send_daemon_request(DaemonRequest::CliUp { selector: target }).await?;
            let snap = unwrap_cli_state(resp)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                println!("✓ 虚拟专网隧道已启动");
                print_status_dashboard(&snap);
            }
        }

        Commands::Down => {
            let resp = send_daemon_request(DaemonRequest::CliDown).await?;
            let snap = unwrap_cli_state(resp)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                println!(
                    "✓ 隧道已安全断开 (守护服务运行中，当前剩余 {} 个已保存配置)",
                    snap.profiles.len()
                );
            }
        }

        Commands::Peers { ping } => {
            let snap = fetch_cli_state(true).await?;
            let active = active_profile_from(&snap).ok_or_else(|| {
                ClientError::InvalidConfig("尚未接入任何专网，请先执行 `sudo nexuswan join`".into())
            })?;

            let mut ping_results = std::collections::HashMap::new();
            if ping {
                let mut tasks = Vec::new();
                for peer in &active.lan_peers {
                    let ip = peer.assigned_ip_v4.clone();
                    tasks.push(tokio::spawn(async move {
                        let res = ping_ip_once(&ip).await.ok();
                        (ip, res)
                    }));
                }
                for t in tasks {
                    if let Ok((ip, Some(m))) = t.await {
                        ping_results.insert(ip, m);
                    }
                }
            }

            if cli.json {
                println!("{}", serde_json::to_string_pretty(&active.lan_peers)?);
                return Ok(());
            }

            println!(
                "专网「{}」节点目录 (共 {} 台):",
                active.config.network_name,
                active.lan_peers.len()
            );
            println!(
                "{:<10} {:<22} {:<18} {:<10} {}",
                "STATE",
                "NAME",
                "VIRTUAL IP",
                "OS",
                if ping { "RTT" } else { "" }
            );
            println!("{}", "-".repeat(if ping { 72 } else { 62 }));
            for p in &active.lan_peers {
                let is_self = p.peer_id == active.peer_id;
                let state = if is_self {
                    "SELF"
                } else if p.online {
                    "ONLINE"
                } else {
                    "OFFLINE"
                };
                let rtt_col = if ping {
                    if is_self {
                        "0.0 ms (local)".to_string()
                    } else if let Some(m) = ping_results.get(&p.assigned_ip_v4) {
                        if m.reachable {
                            format!("{:.1} ms", m.latency_ms.unwrap_or(0.0))
                        } else {
                            "timeout".to_string()
                        }
                    } else {
                        "-".to_string()
                    }
                } else {
                    String::new()
                };
                println!(
                    "{:<10} {:<22} {:<18} {:<10} {}",
                    state,
                    truncate_str(&p.name, 20),
                    p.assigned_ip_v4,
                    p.device_os,
                    rtt_col
                );
            }
        }

        Commands::Ping { target, count } => {
            let snap = fetch_cli_state(false).await.ok();
            let resolved_ip = resolve_ping_target(&target, snap.as_ref());
            let total = count.clamp(1, 30);
            println!("PING {target} ({resolved_ip}): {total} packets");

            let mut received = 0u32;
            let mut sum_ms = 0.0f64;
            for seq in 1..=total {
                let res = ping_ip_once(&resolved_ip).await?;
                if res.reachable {
                    let ms = res.latency_ms.unwrap_or(0.0);
                    received += 1;
                    sum_ms += ms;
                    println!("  seq={seq} from {}: time={ms:.1} ms", res.address);
                } else {
                    println!("  seq={seq} from {}: request timeout", res.address);
                }
                if seq < total {
                    tokio::time::sleep(Duration::from_millis(600)).await;
                }
            }

            let loss_pct = ((total - received) as f64 / total as f64) * 100.0;
            if received > 0 {
                println!(
                    "--- {} ping statistics: {total} transmitted, {received} received, {loss_pct:.0}% loss, avg {:.1} ms ---",
                    resolved_ip,
                    sum_ms / received as f64
                );
            } else {
                println!(
                    "--- {} ping statistics: {total} transmitted, 0 received, 100% loss ---",
                    resolved_ip
                );
            }
        }

        Commands::Sync => {
            let resp = send_daemon_request(DaemonRequest::CliSync).await?;
            let snap = unwrap_cli_state(resp)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                println!("✓ 已同步最新控制端策略与节点目录");
                print_status_dashboard(&snap);
            }
        }

        Commands::Redeem {
            code,
            user,
            password,
            mfa,
            server,
        } => {
            let snap = fetch_cli_state(false).await.ok();
            let resolved_server = server
                .or_else(|| {
                    snap.as_ref()
                        .and_then(active_profile_from)
                        .map(|p| p.server_url.clone())
                })
                .ok_or_else(|| {
                    ClientError::InvalidConfig("尚未接入专网，请通过 --server 指定控制端地址".into())
                })?;

            let pwd = match password {
                Some(p) if !p.is_empty() => p,
                _ => prompt_password(&format!("请输入账号 {user} 的登录密码: "))?,
            };

            let api = ControlPlaneClient::new(&resolved_server)?;
            let token = authenticate_with_mfa(&api, &user, &pwd, mfa.as_deref()).await?;
            api.redeem_code(&token, &code).await?;
            println!("✓ 兑换码核销成功！");

            if let Ok(DaemonResponse::OkCliState(updated)) =
                send_daemon_request(DaemonRequest::CliSync).await
            {
                print_status_dashboard(&updated);
            }
        }

        Commands::Leave { target } => {
            let resp = send_daemon_request(DaemonRequest::CliLeave { selector: target }).await?;
            let snap = unwrap_cli_state(resp)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                println!(
                    "✓ 已断开并移除专网配置与本地私钥 (当前剩余 {} 个配置)",
                    snap.profiles.len()
                );
            }
        }
    }

    Ok(())
}

async fn fetch_cli_state(require_daemon: bool) -> ClientResult<CliStateSnapshot> {
    match send_daemon_request(DaemonRequest::CliState).await {
        Ok(resp) => unwrap_cli_state(resp),
        Err(ClientError::DaemonUnavailable) if !require_daemon => Ok(CliStateSnapshot {
            daemon: query_daemon_status_graceful().await,
            metrics: Default::default(),
            active_profile_id: None,
            profiles: Vec::new(),
        }),
        Err(err) => Err(err),
    }
}

fn unwrap_cli_state(resp: DaemonResponse) -> ClientResult<CliStateSnapshot> {
    match resp {
        DaemonResponse::OkCliState(snap) => Ok(snap),
        DaemonResponse::Error { message } => Err(ClientError::TunnelError(message)),
        _ => Err(ClientError::TunnelError("守护进程返回了未知的响应类型".into())),
    }
}

/// Automatically installs/starts `nexuswan-daemon` if offline and the user ran `sudo nexuswan ...`.
async fn ensure_daemon_ready() -> ClientResult<()> {
    if query_daemon_status_graceful().await.running {
        return Ok(());
    }

    #[cfg(unix)]
    if unsafe { libc::geteuid() } != 0 {
        return Err(ClientError::ServiceInstallFailed(
            "后台服务 nexuswan-daemon 未运行，请使用 `sudo nexuswan service install` 或 `sudo systemctl start nexuswan-daemon` 启动".into(),
        ));
    }

    println!("检测到 nexuswan-daemon 未运行，正在自动注册并启动后台服务...");
    run_service_action("install").await?;
    Ok(())
}

async fn run_service_action(action: &str) -> ClientResult<()> {
    #[cfg(unix)]
    if unsafe { libc::geteuid() } != 0 {
        return Err(ClientError::ServiceInstallFailed(
            "管理后台系统服务需要 root 权限，请使用 `sudo nexuswan service ...`".into(),
        ));
    }

    let daemon_bin = locate_daemon_exe()?;
    let flag = if action == "uninstall" {
        "--uninstall-service"
    } else {
        "--install-service"
    };

    let status = Command::new(&daemon_bin)
        .arg(flag)
        .status()
        .await
        .map_err(|e| ClientError::ServiceInstallFailed(format!("执行 {daemon_bin:?} 失败: {e}")))?;

    if !status.success() {
        return Err(ClientError::ServiceInstallFailed(format!(
            "服务操作 ({action}) 返回非零退出码"
        )));
    }

    if action == "install" {
        for _ in 0..15 {
            tokio::time::sleep(Duration::from_millis(300)).await;
            if query_daemon_status_graceful().await.running {
                println!("✓ nexuswan-daemon 系统服务已启动并就绪");
                return Ok(());
            }
        }
    } else {
        println!("✓ nexuswan-daemon 系统服务已卸载");
    }

    Ok(())
}

fn locate_daemon_exe() -> ClientResult<PathBuf> {
    let name = if cfg!(windows) {
        "nexuswan-daemon.exe"
    } else {
        "nexuswan-daemon"
    };

    if let Ok(cur) = std::env::current_exe() {
        if let Some(dir) = cur.parent() {
            let sibling = dir.join(name);
            if sibling.exists() {
                return Ok(sibling);
            }
        }
    }

    for candidate in [
        "/usr/local/sbin/nexuswan-daemon",
        "/usr/local/libexec/nexuswan-daemon",
        "/usr/sbin/nexuswan-daemon",
        "/usr/bin/nexuswan-daemon",
    ] {
        let p = PathBuf::from(candidate);
        if p.exists() {
            return Ok(p);
        }
    }

    Err(ClientError::ServiceInstallFailed(
        "未找到 nexuswan-daemon 可执行文件".into(),
    ))
}

fn choose_network<'a>(
    networks: &'a [NetworkSummary],
    requested: Option<&str>,
) -> ClientResult<&'a NetworkSummary> {
    if let Some(req) = requested.map(str::trim).filter(|s| !s.is_empty()) {
        return networks
            .iter()
            .find(|n| n.id == req || n.name.eq_ignore_ascii_case(req))
            .ok_or_else(|| ClientError::InvalidConfig(format!("未找到名为 `{req}` 的虚拟专网")));
    }

    if networks.len() == 1 {
        return Ok(&networks[0]);
    }

    println!("可用虚拟专网列表:");
    for (idx, net) in networks.iter().enumerate() {
        println!(
            "  [{}] {} ({} · 网关 {} · 在线 {}/{})",
            idx + 1,
            net.name,
            net.cidr_v4,
            net.public_endpoint,
            net.online_peer_count,
            net.peer_count
        );
    }
    print!("请输入要加入的专网序号 [1-{}]: ", networks.len());
    io::stdout().flush()?;

    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let choice: usize = line
        .trim()
        .parse()
        .map_err(|_| ClientError::InvalidConfig("输入的序号无效".into()))?;
    if choice == 0 || choice > networks.len() {
        return Err(ClientError::InvalidConfig("序号超出范围".into()));
    }
    Ok(&networks[choice - 1])
}

fn active_profile_from(snap: &CliStateSnapshot) -> Option<&HeadlessProfileView> {
    if let Some(id) = snap
        .daemon
        .active_profile_id
        .as_deref()
        .or(snap.active_profile_id.as_deref())
    {
        if let Some(found) = snap.profiles.iter().find(|p| p.profile_id == id) {
            return Some(found);
        }
    }
    snap.profiles.first()
}

fn resolve_ping_target(target: &str, snap: Option<&CliStateSnapshot>) -> String {
    if let Some(s) = snap {
        if let Some(active) = active_profile_from(s) {
            if let Some(peer) = active
                .lan_peers
                .iter()
                .find(|p| p.name.eq_ignore_ascii_case(target))
            {
                return peer.assigned_ip_v4.clone();
            }
        }
    }
    target.to_string()
}

fn print_status_dashboard(snap: &CliStateSnapshot) {
    println!("NexusWAN CLI v{}", env!("CARGO_PKG_VERSION"));
    println!("{}", "─".repeat(56));

    if !snap.daemon.running {
        println!("守护服务 : 未运行 (执行 `sudo nexuswan service install` 启动)");
        return;
    }

    let conn_state = if snap.daemon.connected {
        "已连接 (CONNECTED)"
    } else {
        "未连接 (IDLE)"
    };
    println!("守护服务 : 运行中 (v{})", snap.daemon.version);
    println!("隧道状态 : {conn_state}");

    if let Some(p) = active_profile_from(snap) {
        let ip = snap
            .daemon
            .assigned_ip
            .as_deref()
            .or_else(|| p.config.interface.addresses.first().map(String::as_str))
            .unwrap_or("-");
        let iface = snap.daemon.interface_name.as_deref().unwrap_or("-");

        println!(
            "当前专网 : {} (配置 v{})",
            p.config.network_name, p.config.config_version
        );
        println!("控制端   : {}", p.server_url);
        println!("本机设备 : {} (开机自连: {})", p.device_name, if p.auto_connect { "开启" } else { "关闭" });
        println!("虚拟网卡 : {iface} · 专网 IP: {ip}");
        println!("网关入口 : {}", p.config.gateway.endpoint);
        println!(
            "生效路由 : {}",
            if p.config.gateway.allowed_ips.is_empty() {
                "-".to_string()
            } else {
                p.config.gateway.allowed_ips.join(", ")
            }
        );
        if !p.config.routed_subnets.is_empty() {
            println!(
                "子网网关 : 用户态转发已启用 ({})",
                p.config.routed_subnets.join(", ")
            );
        }

        if snap.daemon.connected {
            let hs = match snap.metrics.last_handshake_ago_sec {
                Some(sec) => format!("{sec}s 前"),
                None => "握手中...".to_string(),
            };
            let rtt = snap
                .metrics
                .handshake_rtt_ms
                .map(|ms| format!(" · RTT {ms} ms"))
                .unwrap_or_default();
            println!(
                "在线时长 : {} · 最近握手: {hs}{rtt}",
                format_clock(snap.metrics.uptime_sec)
            );
            println!(
                "实时速率 : ↓ {}/s  ↑ {}/s  (累计 ↓ {} / ↑ {})",
                format_bytes(snap.metrics.rx_bps),
                format_bytes(snap.metrics.tx_bps),
                format_bytes(snap.metrics.rx_bytes),
                format_bytes(snap.metrics.tx_bytes)
            );
        }

        let q = &p.quota_snapshot;
        let limit_str = if q.traffic_limit_bytes > 0 {
            format_bytes(q.traffic_limit_bytes as u64)
        } else {
            "不限".into()
        };
        println!(
            "账号配额 : 状态={} · 已用 {} / {} · 限速 ↑ {} / ↓ {}",
            if q.status.is_empty() { "active" } else { &q.status },
            format_bytes(q.traffic_used_bytes.max(0) as u64),
            limit_str,
            format_kbps(q.rate_up_kbps),
            format_kbps(q.rate_down_kbps),
        );
        println!(
            "同网节点 : 在线 {} / 总计 {} 台 (执行 `nexuswan peers --ping` 查看详情)",
            p.lan_peers.iter().filter(|x| x.online).count(),
            p.lan_peers.len()
        );
    } else if snap.daemon.connected {
        println!(
            "活跃专网 : {} (由桌面 GUI 托管 · 网卡 {} · IP {})",
            snap.daemon.active_network_name.as_deref().unwrap_or("-"),
            snap.daemon.interface_name.as_deref().unwrap_or("-"),
            snap.daemon.assigned_ip.as_deref().unwrap_or("-"),
        );
    } else {
        println!("已存专网 : 0 个 (执行 `sudo nexuswan join <接入链接>` 快速入网)");
    }
}

async fn authenticate_with_mfa(
    api: &ControlPlaneClient,
    user: &str,
    pwd: &str,
    mfa_code: Option<&str>,
) -> ClientResult<String> {
    match api.login(user, pwd, mfa_code).await? {
        LoginOutcome::Authenticated(token) => Ok(token),
        LoginOutcome::MfaRequired { mfa_ticket } => {
            print!("请输入账号 {user} 的两步验证码或恢复码: ");
            io::stdout().flush()?;
            let mut line = String::new();
            io::stdin().read_line(&mut line)?;
            let code = line.trim();
            if code.is_empty() {
                return Err(ClientError::InvalidConfig(
                    "两步验证码不能为空".into(),
                ));
            }
            api.verify_login_mfa(&mfa_ticket, code).await
        }
    }
}

fn prompt_password(prompt: &str) -> ClientResult<String> {
    print!("{prompt}");
    io::stdout().flush()?;

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = io::stdin().as_raw_fd();
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        let has_tty = unsafe { libc::tcgetattr(fd, &mut orig) == 0 };
        if has_tty {
            let mut no_echo = orig;
            no_echo.c_lflag &= !libc::ECHO;
            unsafe {
                libc::tcsetattr(fd, libc::TCSANOW, &no_echo);
            }
        }
        let mut buf = String::new();
        let res = io::stdin().read_line(&mut buf);
        if has_tty {
            unsafe {
                libc::tcsetattr(fd, libc::TCSANOW, &orig);
            }
            println!();
        }
        res?;
        return Ok(buf.trim_end_matches(&['\r', '\n'][..]).to_string());
    }

    #[cfg(not(unix))]
    {
        let mut buf = String::new();
        io::stdin().read_line(&mut buf)?;
        Ok(buf.trim_end_matches(&['\r', '\n'][..]).to_string())
    }
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    if bytes == 0 {
        return "0 B".into();
    }
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx < UNITS.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{val:.2} {}", UNITS[idx])
    }
}

fn format_kbps(kbps: i64) -> String {
    if kbps <= 0 {
        "不限速".into()
    } else if kbps >= 1024 {
        format!("{:.1} Mbps", kbps as f64 / 1024.0)
    } else {
        format!("{kbps} Kbps")
    }
}

fn format_clock(sec: u64) -> String {
    let h = sec / 3600;
    let m = (sec % 3600) / 60;
    let s = sec % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}
