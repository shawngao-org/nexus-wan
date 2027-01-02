use std::io::{self, Write};
use std::path::PathBuf;
use std::time::Duration;

use clap::{CommandFactory, Parser, Subcommand};
use tokio::process::Command;

use nexuswan_core::control_api::{ControlPlaneClient, LoginOutcome, NetworkSummary};
use nexuswan_core::error::{ClientError, ClientResult};
use nexuswan_core::ipc::{
    query_daemon_status_graceful, send_daemon_request, CliJoinLoginInput, CliJoinTokenInput,
    CliStateSnapshot, DaemonRequest, DaemonResponse, HeadlessProfileView,
};
use nexuswan_core::mesh_types::is_tailscale_mesh_driver;
use nexuswan_core::net_probe::ping_ip_once;

const ROOT_HELP_TEMPLATE: &str = "\
{before-help}{name} v{version}
{about-with-newline}
用法:
  {usage}

{all-args}{after-help}";

const SUBCOMMAND_HELP_TEMPLATE: &str = "\
{before-help}{about-with-newline}
用法:
  {usage}

{all-args}{after-help}";

const ROOT_AFTER_HELP: &str = "\
常用示例:
  1. 部署后台服务并使用接入链接一键入网 (注意: 含 & 的链接请用单引号包裹):
     sudo nexuswan service install
     nexuswan join 'nexuswan://enroll?server=http%3A%2F%2F192.168.100.104%3A8090&token=nxwts_xxxx'

  2. 使用纯接入码 (WireGuard nxwe_...) 或预授权密钥 (Tailscale nxwts_...) 入网:
     nexuswan join nxwe_xxxx --server http://192.168.100.104:8090
     nexuswan join nxwts_xxxx --server http://192.168.100.104:8090 --name prod-node-01

  3. 使用面板账号密码交互式登录选网 (不传 -p 将在终端隐藏回显安全输入密码):
     nexuswan login --server http://192.168.100.104:8090 --user admin

  4. 查看本机已保存的多个专网并在 WireGuard / Tailscale 专网间秒级切换:
     nexuswan list
     nexuswan up \"P2P\"
     nexuswan up \"测试内网\"
     nexuswan down

  5. 查看组网状态、探测同网节点延迟及输出 JSON 供脚本处理:
     nexuswan status
     nexuswan peers --ping
     nexuswan ping 100.64.1.2 -c 4
     nexuswan status --json

权限与运行说明:
  • 虚拟网卡 (nxw0 / utun) 与系统路由由后台服务 nexuswan-daemon 统一托管。
  • 后台服务启动后，日常执行 status / list / up / down / peers / sync 无需加 sudo；
    若后台服务尚未安装，使用 `sudo nexuswan join|login|up ...` 会自动注册并启动服务。
  • 查看任意子命令的完整参数与示例: `nexuswan <子命令> --help` (如 `nexuswan up --help`)。";

#[derive(Parser)]
#[command(
    name = "nexuswan",
    version,
    about = "NexusWAN 跨平台命令行组网客户端 (支持 Linux / macOS / Windows 无桌面服务器)",
    long_about = "NexusWAN 跨平台命令行组网客户端 (支持 Linux / macOS / Windows 无桌面服务器)\n\n\
原生支持 WireGuard (网关星型转发 + 带宽限速) 与 Tailscale (P2P 异地直连 + 自建 TLS DERP 中继) 双协议，\
内置免配置用户态子网路由转发与 0ms 策略热更新。直接运行 `nexuswan` 不带子命令时默认显示 `status` 状态面板。",
    after_help = ROOT_AFTER_HELP,
    after_long_help = ROOT_AFTER_HELP,
    help_template = ROOT_HELP_TEMPLATE,
    subcommand_help_heading = "可用子命令",
    subcommand_value_name = "子命令",
    next_line_help = false,
    disable_help_flag = true,
    disable_version_flag = true,
    disable_help_subcommand = true
)]
struct Cli {
    /// 以格式化 JSON 输出结果，便于 Shell / Python / 监控脚本解析
    #[arg(long, global = true, help_heading = "全局选项")]
    json: bool,

    /// 显示帮助说明与常用示例
    #[arg(
        short = 'h',
        long = "help",
        global = true,
        action = clap::ArgAction::HelpLong,
        help_heading = "全局选项"
    )]
    help: Option<bool>,

    /// 显示客户端版本号
    #[arg(
        short = 'V',
        long = "version",
        action = clap::ArgAction::Version,
        help_heading = "全局选项"
    )]
    version: Option<bool>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// 查看守护服务、当前专网、虚拟 IP、P2P/DERP 状态、实时速率与配额面板
    #[command(
        help_template = SUBCOMMAND_HELP_TEMPLATE,
        long_about = "查看当前后台守护服务运行状态、活跃虚拟专网协议 (WireGuard / Tailscale)、虚拟网卡与内网 IP、\
网关或 DERP 中继连接状态、P2P UDP 直连节点数、生效路由网段、实时上下行速率以及账号流量配额。\n\n\
不带任何子命令直接运行 `nexuswan` 时默认执行本命令。",
        after_help = "示例:\n  nexuswan status\n  nexuswan status --json"
    )]
    Status,

    /// 列出本机已注册保存的所有虚拟专网配置
    #[command(
        visible_alias = "profiles",
        help_template = SUBCOMMAND_HELP_TEMPLATE,
        long_about = "列出本机加密存储中的所有虚拟专网配置，包含连接状态 (CONNECTED / SAVED)、协议类型 \
(WIREGUARD / TAILSCALE)、专网名称、分配虚拟 IP 与专网 UUID，方便使用 `nexuswan up` 切换。",
        after_help = "示例:\n  nexuswan list\n  nexuswan profiles\n  nexuswan list --json"
    )]
    List,

    /// 使用接入链接 (nexuswan://...)、接入码 (nxwe_...) 或预授权密钥 (nxwts_...) 入网
    #[command(
        help_template = SUBCOMMAND_HELP_TEMPLATE,
        long_about = "通过控制端签发的接入凭证一键生成本机密钥对、注册设备并建立加密隧道。\n\n\
支持以下三种凭证格式:\n  \
1. 完整接入链接: `nexuswan://enroll?server=...&token=...` (已内含控制端地址，无需传 --server；Shell 中请用单引号包裹)\n  \
2. WireGuard 一次性接入码: `nxwe_...` (需配合 `--server` 指定控制端地址)\n  \
3. Tailscale 预授权密钥: `nxwts_...` (支持单次或可复用密钥，需配合 `--server` 指定控制端地址)",
        after_help = "示例:\n  \
# 使用面板复制的一键接入链接 (推荐，用单引号防止 & 被 Shell 截断)\n  \
nexuswan join 'nexuswan://enroll?server=http%3A%2F%2F192.168.100.104%3A8090&token=nxwts_xxxx'\n\n  \
# 使用纯接入码或 Tailscale 预授权密钥并自定义设备名\n  \
nexuswan join nxwe_xxxx --server http://192.168.100.104:8090 --name db-node-01\n  \
nexuswan join nxwts_xxxx --server http://192.168.100.104:8090 --no-connect"
    )]
    Join {
        /// 接入链接 (nexuswan://enroll?...)、WireGuard 接入码 (nxwe_...) 或 Tailscale 预授权密钥 (nxwts_...)
        #[arg(value_name = "接入链接或密钥", help_heading = "参数")]
        token_or_uri: String,
        /// 控制端服务器地址 (传入纯 nxwe_ / nxwts_ 密钥时必填，例如 http://192.168.100.104:8090)
        #[arg(short, long, value_name = "控制端URL", help_heading = "连接选项")]
        server: Option<String>,
        /// 自定义本机在面板中展示的设备名称 (默认自动读取系统主机名)
        #[arg(short, long, value_name = "设备名称", help_heading = "连接选项")]
        name: Option<String>,
        /// 仅注册并保存专网配置到本地，暂不建立隧道连接 (后续可通过 `nexuswan up` 启动)
        #[arg(long, help_heading = "连接选项")]
        no_connect: bool,
    },

    /// 使用面板账号密码登录并选择 WireGuard 或 Tailscale 专网接入
    #[command(
        help_template = SUBCOMMAND_HELP_TEMPLATE,
        long_about = "通过管理面板账号与密码进行身份认证（支持开启 TOTP 两步验证的账号），拉取当前账号有权接入的活跃专网列表 \
(同时支持 WireGuard 与 Tailscale 专网)，自动完成本机密钥生成、设备注册与隧道连接。\n\n\
安全提示: 建议省略 `-p/--password` 参数，按终端提示隐藏输入密码，避免明文密码残留在 Shell 历史记录中。",
        after_help = "示例:\n  \
# 交互式输入密码并从列表中选择专网接入\n  \
nexuswan login --server http://192.168.100.104:8090 --user admin\n\n  \
# 直接指定目标专网名称或 UUID 非交互式接入\n  \
nexuswan login -s http://192.168.100.104:8090 -u admin --network \"P2P\" --name edge-srv-01\n\n  \
# 复用本机已关联的控制端地址快速登录注册新专网\n  \
nexuswan login --network \"研发内网\""
    )]
    Login {
        /// 控制端服务器地址 (如 http://192.168.100.104:8090；若本机已有配置可省略并自动复用)
        #[arg(short, long, value_name = "控制端URL", help_heading = "认证与选网选项")]
        server: Option<String>,
        /// 面板登录用户名 (交互式终端下省略时将提示输入，默认 admin)
        #[arg(short, long, value_name = "用户名", help_heading = "认证与选网选项")]
        user: Option<String>,
        /// 登录密码 (推荐省略，由终端关闭回显安全读取)
        #[arg(short, long, value_name = "密码", help_heading = "认证与选网选项")]
        password: Option<String>,
        /// 两步验证码或恢复码 (仅开启 2FA 的账号需要；省略时若触发 2FA 会交互式提示输入)
        #[arg(long, value_name = "验证码", help_heading = "认证与选网选项")]
        mfa: Option<String>,
        /// 直接指定要加入的专网名称或专网 UUID (省略时若存在多个专网将交互式编号列出)
        #[arg(long, value_name = "专网名或ID", help_heading = "认证与选网选项")]
        network: Option<String>,
        /// 自定义本机在面板中展示的设备名称 (默认自动读取系统主机名)
        #[arg(short, long, value_name = "设备名称", help_heading = "认证与选网选项")]
        name: Option<String>,
        /// 仅注册并保存专网配置到本地，暂不建立隧道连接
        #[arg(long, help_heading = "认证与选网选项")]
        no_connect: bool,
    },

    /// 启动或切换专网隧道并开启开机自连 (未注册专网可自动引导登录接入)
    #[command(
        help_template = SUBCOMMAND_HELP_TEMPLATE,
        long_about = "启动虚拟专网加密隧道并将该专网设为开机自动连接。\n\n\
运行模式:\n  \
• 不传目标参数 (`nexuswan up`): 立即连接当前默认/上次活跃的已保存专网。\n  \
• 传入已保存的专网名称或专网 UUID (`nexuswan up \"P2P\"`): 自动断开旧隧道并无缝切换至目标专网 (支持 WireGuard ⇄ Tailscale 跨协议切换)。\n  \
• 传入尚未在本机注册的专网名称或 UUID: 在交互式终端下会自动复用已保存的控制端地址，引导验证面板账号后一键完成注册与切换。",
        after_help = "示例:\n  \
nexuswan up\n  \
nexuswan up \"P2P\"\n  \
nexuswan up \"测试内网\"\n  \
nexuswan up 01751b41-003e-4f5e-baf3-fe7b2bc79884"
    )]
    Up {
        /// 要启动或切换的目标专网名称、专网 UUID 或本地 Profile ID (省略则启动当前默认专网)
        #[arg(value_name = "专网名称|专网ID", help_heading = "参数")]
        target: Option<String>,
    },

    /// 断开当前活跃的专网隧道并恢复系统路由与 DNS (保留本地配置)
    #[command(
        help_template = SUBCOMMAND_HELP_TEMPLATE,
        long_about = "安全断开当前正在运行的专网隧道、清理虚拟网卡与附加子网路由、关闭开机自动连接，并向控制端上报离线状态。\n\n\
注意: `down` 不会删除本地保存的专网配置与设备私钥，随时可执行 `nexuswan up` 秒级恢复连接；如需彻底删除配置请使用 `nexuswan leave`。",
        after_help = "示例:\n  nexuswan down"
    )]
    Down,

    /// 查看当前专网的同网设备目录与在线状态 (可附加 --ping 并发测速)
    #[command(
        help_template = SUBCOMMAND_HELP_TEMPLATE,
        long_about = "向控制端同步并列出当前活跃专网内的所有设备节点（状态 SELF / ONLINE / OFFLINE、设备名、虚拟内网 IP、操作系统类型）。\
附加 `--ping` 时将并发对所有节点发起 ICMP 延迟探测并展示毫秒级 RTT。",
        after_help = "示例:\n  nexuswan peers\n  nexuswan peers --ping\n  nexuswan peers --ping --json"
    )]
    Peers {
        /// 并发对专网内所有其他节点执行 ICMP 连通性与延迟探测
        #[arg(long, help_heading = "探测选项")]
        ping: bool,
    },

    /// 对同网设备的虚拟 IP 或设备名称执行连续 ICMP 连通性测试
    #[command(
        help_template = SUBCOMMAND_HELP_TEMPLATE,
        long_about = "对专网内指定的虚拟内网 IP（如 `100.64.1.2`）或同网设备名称（如 `space-cloud`，不区分大小写自动解析为对应虚拟 IP）\
发送连续 ICMP Echo 探测包，输出逐包延迟、丢包率与平均 RTT。",
        after_help = "示例:\n  nexuswan ping 100.64.1.2\n  nexuswan ping space-cloud -c 6"
    )]
    Ping {
        /// 目标节点的虚拟 IPv4 地址或同网设备名称 (自动从节点目录匹配解析)
        #[arg(value_name = "虚拟IP或设备名", help_heading = "参数")]
        target: String,
        /// 发送 ICMP 探测包数量 (取值范围 1..30)
        #[arg(short, long, default_value_t = 4, value_name = "次数", help_heading = "探测选项")]
        count: u32,
    },

    /// 立即向控制端同步最新路由、防火墙、配额与 P2P 节点拓扑 (0ms 热更新)
    #[command(
        help_template = SUBCOMMAND_HELP_TEMPLATE,
        long_about = "后台守护进程默认每 5~10 秒自动与控制端增量同步一次；执行 `nexuswan sync` 可立即强制拉取最新的子网路由、DNS、\
流量防火墙/隔离策略、账号配额以及 Tailscale 同网节点 STUN 直连端点，并在不断开虚拟网卡的前提下完成 0ms 热重载。",
        after_help = "示例:\n  nexuswan sync\n  nexuswan sync --json"
    )]
    Sync,

    /// 在终端核销赞助兑换码扩容流量/续期并自动恢复停机隧道
    #[command(
        help_template = SUBCOMMAND_HELP_TEMPLATE,
        long_about = "在无桌面服务器终端直接登录核销兑换码（扩容周期流量、增加最大设备数或延长有效期），核销成功后自动触发同步；\
若本机隧道此前因流量耗尽或到期处于保护性停机状态，将自动恢复连接。",
        after_help = "示例:\n  \
nexuswan redeem NXW-ABCD-1234-EFGH --user admin\n  \
nexuswan redeem NXW-ABCD-1234-EFGH -u admin -s http://192.168.100.104:8090"
    )]
    Redeem {
        /// 要核销的兑换码字符串 (例如 NXW-XXXX-XXXX-XXXX)
        #[arg(value_name = "兑换码", help_heading = "参数")]
        code: String,
        /// 面板登录用户名 (交互式终端下省略时将提示输入，默认 admin)
        #[arg(short, long, value_name = "用户名", help_heading = "认证选项")]
        user: Option<String>,
        /// 登录密码 (推荐省略，由终端关闭回显安全读取)
        #[arg(short, long, value_name = "密码", help_heading = "认证选项")]
        password: Option<String>,
        /// 两步验证码或恢复码 (开启 2FA 时使用)
        #[arg(long, value_name = "验证码", help_heading = "认证选项")]
        mfa: Option<String>,
        /// 控制端服务器地址 (默认自动复用当前已接入专网的服务器地址)
        #[arg(short, long, value_name = "控制端URL", help_heading = "认证选项")]
        server: Option<String>,
    },

    /// 断开并彻底移除本地保存的专网配置与加密设备私钥
    #[command(
        help_template = SUBCOMMAND_HELP_TEMPLATE,
        long_about = "从本机加密存储中移除指定的虚拟专网配置并销毁对应设备私钥（若该专网当前正处于连接状态，会先安全断开并清理路由）。\
当本机保存了多个专网时，移除其中一个不会影响其余已保存的专网。",
        after_help = "示例:\n  \
# 移除当前默认专网\n  \
nexuswan leave\n\n  \
# 按专网名称或专网 UUID 移除指定配置\n  \
nexuswan leave \"P2P\"\n  \
nexuswan leave 01751b41-003e-4f5e-baf3-fe7b2bc79884"
    )]
    Leave {
        /// 指定要移除的专网名称、专网 UUID 或本地 Profile ID (省略则移除当前活跃专网)
        #[arg(value_name = "专网名称|专网ID", help_heading = "参数")]
        target: Option<String>,
    },

    /// 安装或卸载 nexuswan-daemon 系统级后台守护服务 (需 root/管理员权限)
    #[command(
        help_template = SUBCOMMAND_HELP_TEMPLATE,
        long_about = "管理 `nexuswan-daemon` 系统后台服务（Linux 下为 systemd `nexuswan-daemon.service`，\
macOS 下为 launchd `/Library/LaunchDaemons/io.nexuswan.daemon.plist`，Windows 下为系统服务），支持开机自启与断线自愈。\n\n\
可用操作:\n  \
• `install`   : 注册并立即启动后台守护服务\n  \
• `uninstall` : 停止隧道、卸载系统服务并清理本地通信套接字",
        after_help = "示例:\n  \
sudo nexuswan service install\n  \
sudo nexuswan service uninstall\n\n  \
# Linux 查看守护服务运行日志:\n  \
sudo journalctl -u nexuswan-daemon -f"
    )]
    Service {
        /// 服务操作类型: install (安装并启动) 或 uninstall (停止并卸载)
        #[arg(
            value_name = "install|uninstall",
            value_parser = ["install", "uninstall"],
            help_heading = "参数"
        )]
        action: String,
    },

    /// 显示主程序或指定子命令的详细帮助说明与示例
    #[command(
        help_template = SUBCOMMAND_HELP_TEMPLATE,
        after_help = "示例:\n  nexuswan help\n  nexuswan help join\n  nexuswan help up"
    )]
    Help {
        /// 要查看帮助的子命令名称 (如 join、login、up；省略则显示完整主帮助)
        #[arg(value_name = "子命令", help_heading = "参数")]
        topic: Option<String>,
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
        Commands::Help { topic } => {
            let mut root_cmd = Cli::command().bin_name("nexuswan");
            root_cmd.build();
            if let Some(sub_name) = topic.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let matched_name = root_cmd
                    .get_subcommands()
                    .find(|s| {
                        s.get_name().eq_ignore_ascii_case(sub_name)
                            || s.get_all_aliases().any(|a| a.eq_ignore_ascii_case(sub_name))
                    })
                    .map(|s| s.get_name().to_string());
                if let Some(canonical) = matched_name {
                    if let Some(sub) = root_cmd.find_subcommand_mut(&canonical) {
                        sub.print_long_help()?;
                        println!();
                        return Ok(());
                    }
                }
                return Err(ClientError::InvalidConfig(format!(
                    "未知的子命令 `{sub_name}`，请执行 `nexuswan --help` 查看全部可用命令"
                )));
            }
            root_cmd.print_long_help()?;
            println!();
        }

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

        Commands::List => {
            let snap = fetch_cli_state(false).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&snap.profiles)?);
            } else {
                print_profiles_list(&snap);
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
            let resolved_server = match server.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(s) => s.to_string(),
                None => {
                    let snap = fetch_cli_state(false).await.ok();
                    if let Some(saved) = snap
                        .as_ref()
                        .and_then(active_profile_from)
                        .map(|p| p.server_url.clone())
                        .filter(|s| !s.trim().is_empty())
                    {
                        saved
                    } else if is_stdin_tty() {
                        prompt_line("请输入控制端服务器地址 (如 http://192.168.100.104:8090): ")?
                    } else {
                        return Err(ClientError::InvalidConfig(
                            "请通过 --server 指定控制端地址 (例如 --server http://192.168.100.104:8090)".into(),
                        ));
                    }
                }
            };

            let resolved_user = match user.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(u) => u.to_string(),
                None => {
                    if is_stdin_tty() {
                        let entered = prompt_line("请输入面板用户名 [默认 admin]: ")?;
                        if entered.is_empty() {
                            "admin".to_string()
                        } else {
                            entered
                        }
                    } else {
                        return Err(ClientError::InvalidConfig(
                            "请通过 --user 指定登录用户名".into(),
                        ));
                    }
                }
            };

            let pwd = match password {
                Some(p) if !p.is_empty() => p,
                _ => prompt_password(&format!("请输入账号 {resolved_user} 的登录密码: "))?,
            };

            let api = ControlPlaneClient::new(&resolved_server)?;
            let access_token =
                authenticate_with_mfa(&api, &resolved_user, &pwd, mfa.as_deref()).await?;
            let networks = api.list_active_networks(&access_token).await?;
            if networks.is_empty() {
                return Err(ClientError::ApiError(
                    "当前账号下没有可接入的活跃虚拟专网 (WireGuard / Tailscale)".into(),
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
            let resp = send_daemon_request(DaemonRequest::CliUp {
                selector: target.clone(),
            })
            .await?;
            let snap = match unwrap_cli_state(resp) {
                Ok(s) => s,
                Err(err) => {
                    if let Some(sel) = target.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                        if !cli.json
                            && is_stdin_tty()
                            && err.to_string().contains("未找到匹配的已注册专网")
                        {
                            auto_login_and_switch_network(sel).await?
                        } else {
                            return Err(err);
                        }
                    } else {
                        return Err(err);
                    }
                }
            };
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
                if ping {
                    let enriched: Vec<serde_json::Value> = active
                        .lan_peers
                        .iter()
                        .map(|p| {
                            let is_self = p.peer_id == active.peer_id;
                            let (reachable, rtt_ms) = if is_self {
                                (Some(true), Some(0.0))
                            } else if let Some(m) = ping_results.get(&p.assigned_ip_v4) {
                                (Some(m.reachable), m.latency_ms)
                            } else {
                                (None, None)
                            };
                            serde_json::json!({
                                "peer_id": p.peer_id,
                                "name": p.name,
                                "assigned_ip_v4": p.assigned_ip_v4,
                                "device_os": p.device_os,
                                "online": p.online,
                                "is_self": is_self,
                                "reachable": reachable,
                                "rtt_ms": rtt_ms,
                            })
                        })
                        .collect();
                    println!("{}", serde_json::to_string_pretty(&enriched)?);
                } else {
                    println!("{}", serde_json::to_string_pretty(&active.lan_peers)?);
                }
                return Ok(());
            }

            println!(
                "专网「{}」节点目录 (共 {} 台):",
                active.config.network_name,
                active.lan_peers.len()
            );
            let rtt_hdr = if ping { "RTT" } else { "" };
            println!(
                "{:<10} {:<22} {:<18} {:<10} {rtt_hdr}",
                "STATE", "NAME", "VIRTUAL IP", "OS"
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
            if !cli.json {
                println!("PING {target} ({resolved_ip}): {total} packets");
            }

            let mut received = 0u32;
            let mut sum_ms = 0.0f64;
            let mut samples = Vec::with_capacity(total as usize);
            for seq in 1..=total {
                let res = ping_ip_once(&resolved_ip).await?;
                if res.reachable {
                    let ms = res.latency_ms.unwrap_or(0.0);
                    received += 1;
                    sum_ms += ms;
                    if !cli.json {
                        println!("  seq={seq} from {}: time={ms:.1} ms", res.address);
                    }
                } else if !cli.json {
                    println!("  seq={seq} from {}: request timeout", res.address);
                }
                samples.push(serde_json::json!({
                    "seq": seq,
                    "reachable": res.reachable,
                    "rtt_ms": res.latency_ms,
                }));
                if seq < total {
                    tokio::time::sleep(Duration::from_millis(600)).await;
                }
            }

            let loss_pct = ((total - received) as f64 / total as f64) * 100.0;
            let avg_ms = if received > 0 {
                Some(sum_ms / received as f64)
            } else {
                None
            };

            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "target": target,
                        "address": resolved_ip,
                        "transmitted": total,
                        "received": received,
                        "loss_pct": loss_pct,
                        "avg_rtt_ms": avg_ms,
                        "samples": samples,
                    }))?
                );
            } else if let Some(avg) = avg_ms {
                println!(
                    "--- {} ping statistics: {total} transmitted, {received} received, {loss_pct:.0}% loss, avg {avg:.1} ms ---",
                    resolved_ip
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
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .or_else(|| {
                    snap.as_ref()
                        .and_then(active_profile_from)
                        .map(|p| p.server_url.clone())
                })
                .ok_or_else(|| {
                    ClientError::InvalidConfig("尚未接入专网，请通过 --server 指定控制端地址".into())
                })?;

            let resolved_user = match user.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(u) => u.to_string(),
                None => {
                    if is_stdin_tty() {
                        let entered = prompt_line("请输入面板用户名 [默认 admin]: ")?;
                        if entered.is_empty() {
                            "admin".to_string()
                        } else {
                            entered
                        }
                    } else {
                        return Err(ClientError::InvalidConfig(
                            "请通过 --user 指定面板用户名".into(),
                        ));
                    }
                }
            };

            let pwd = match password {
                Some(p) if !p.is_empty() => p,
                _ => prompt_password(&format!("请输入账号 {resolved_user} 的登录密码: "))?,
            };

            let api = ControlPlaneClient::new(&resolved_server)?;
            let token = authenticate_with_mfa(&api, &resolved_user, &pwd, mfa.as_deref()).await?;
            api.redeem_code(&token, &code).await?;
            let updated_snap = match send_daemon_request(DaemonRequest::CliSync).await {
                Ok(DaemonResponse::OkCliState(s)) => Some(*s),
                _ => None,
            };
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "redeemed": true,
                        "code": code.trim(),
                        "state": updated_snap,
                    }))?
                );
            } else {
                println!("✓ 兑换码核销成功！");
                if let Some(updated) = updated_snap {
                    print_status_dashboard(&updated);
                }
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
        Ok(resp) => {
            let mut snap = unwrap_cli_state(resp)?;
            nexuswan_core::ipc::evaluate_daemon_upgrade_flag(
                &mut snap.daemon,
                env!("CARGO_PKG_VERSION"),
            );
            Ok(snap)
        }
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
        DaemonResponse::OkCliState(snap) => Ok(*snap),
        DaemonResponse::Error { message } => Err(ClientError::TunnelError(message)),
        _ => Err(ClientError::TunnelError("守护进程返回了未知的响应类型".into())),
    }
}

/// Automatically installs/starts (or hot-upgrades) `nexuswan-daemon` if offline or outdated and the user ran `sudo nexuswan ...`.
async fn ensure_daemon_ready() -> ClientResult<()> {
    let status = query_daemon_status_graceful().await;
    if status.running && !status.needs_upgrade {
        return Ok(());
    }

    #[cfg(unix)]
    if unsafe { libc::geteuid() } != 0 {
        if status.running {
            eprintln!(
                "提示: 检测到后台守护服务版本较旧 (v{})，建议执行 `sudo nexuswan service install` 更新至 v{}",
                status.version,
                env!("CARGO_PKG_VERSION")
            );
            return Ok(());
        }
        return Err(ClientError::ServiceInstallFailed(
            "后台服务 nexuswan-daemon 未运行，请使用 `sudo nexuswan service install` 或 `sudo systemctl start nexuswan-daemon` 启动".into(),
        ));
    }

    if status.running && status.needs_upgrade {
        println!(
            "检测到后台服务 nexuswan-daemon 版本较旧 (v{})，正在自动热更新至 v{}...",
            status.version,
            env!("CARGO_PKG_VERSION")
        );
    } else {
        println!("检测到 nexuswan-daemon 未运行，正在自动注册并启动后台服务...");
    }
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
        for _ in 0..25 {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let st = query_daemon_status_graceful().await;
            if st.running && !st.needs_upgrade {
                println!("✓ nexuswan-daemon 系统服务已启动并就绪 (v{})", st.version);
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
            "  [{}] [{}] {} ({} · 入口 {} · 在线 {}/{})",
            idx + 1,
            format_driver_badge(&net.driver_type),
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
    if snap.daemon.connected {
        if let Some(live_id) = snap.daemon.active_profile_id.as_deref() {
            // If a Desktop GUI profile (`prf_...`) is currently connected, do not misattribute its IP/metrics to an unrelated saved CLI profile
            return snap.profiles.iter().find(|p| p.profile_id == live_id);
        }
    }
    if let Some(id) = snap.active_profile_id.as_deref() {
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
    if snap.daemon.needs_upgrade {
        println!(
            "守护服务 : 运行中 (v{} · 内核较旧，建议执行 `sudo nexuswan service install` 更新后台服务)",
            snap.daemon.version
        );
    } else {
        println!("守护服务 : 运行中 (v{})", snap.daemon.version);
    }
    println!("隧道状态 : {conn_state}");

    if let Some(p) = active_profile_from(snap) {
        let ip = snap
            .daemon
            .assigned_ip
            .as_deref()
            .or_else(|| p.config.interface.addresses.first().map(String::as_str))
            .unwrap_or("-");
        let iface = snap.daemon.interface_name.as_deref().unwrap_or("-");
        let is_mesh = is_tailscale_mesh_driver(&p.config.driver_type);

        println!(
            "当前专网 : {} [{}] (配置 v{})",
            p.config.network_name,
            format_driver_badge(&p.config.driver_type),
            p.config.config_version
        );
        println!("控制端   : {}", p.server_url);
        println!("本机设备 : {} (开机自连: {})", p.device_name, if p.auto_connect { "开启" } else { "关闭" });
        println!("虚拟网卡 : {iface} · 专网 IP: {ip}");
        if is_mesh {
            let derp_ep = p
                .config
                .derp_relay
                .as_ref()
                .map(|r| r.endpoint.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(p.config.gateway.endpoint.as_str());
            if snap.daemon.connected {
                let derp_state = if snap.metrics.derp_connected {
                    "已连接"
                } else {
                    "连接中"
                };
                println!(
                    "组网传输 : Tailscale P2P + DERP ({derp_ep} [{derp_state}] · P2P 直连 {} 台)",
                    snap.metrics.p2p_direct_peers
                );
            } else {
                println!("组网传输 : Tailscale P2P + DERP ({derp_ep})");
            }
        } else {
            println!("网关入口 : {}", p.config.gateway.endpoint);
        }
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
        if snap.profiles.len() > 1 {
            let names: Vec<String> = snap
                .profiles
                .iter()
                .map(|item| {
                    if item.profile_id == p.profile_id && snap.daemon.connected {
                        format!("{}*", item.config.network_name)
                    } else {
                        item.config.network_name.clone()
                    }
                })
                .collect();
            println!(
                "已存专网 : {} (执行 `sudo nexuswan up <专网名>` 一键切换)",
                names.join(", ")
            );
        }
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

fn prompt_line(prompt: &str) -> ClientResult<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut buf = String::new();
    io::stdin().read_line(&mut buf)?;
    Ok(buf.trim().to_string())
}

fn prompt_password(prompt: &str) -> ClientResult<String> {
    print!("{prompt}");
    io::stdout().flush()?;

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;

        struct TermiosEchoGuard {
            fd: i32,
            orig: libc::termios,
            active: bool,
        }

        impl Drop for TermiosEchoGuard {
            fn drop(&mut self) {
                if self.active {
                    unsafe {
                        libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
                    }
                    println!();
                }
            }
        }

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
        let _guard = TermiosEchoGuard {
            fd,
            orig,
            active: has_tty,
        };
        let mut buf = String::new();
        io::stdin().read_line(&mut buf)?;
        Ok(buf.trim_end_matches(&['\r', '\n'][..]).to_string())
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

fn format_driver_badge(driver: &str) -> &'static str {
    if is_tailscale_mesh_driver(driver) {
        "TAILSCALE"
    } else if driver.eq_ignore_ascii_case("wireguard") || driver.trim().is_empty() {
        "WIREGUARD"
    } else {
        "CUSTOM"
    }
}

fn is_stdin_tty() -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        unsafe { libc::isatty(io::stdin().as_raw_fd()) == 1 }
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn print_profiles_list(snap: &CliStateSnapshot) {
    if snap.profiles.is_empty() {
        println!("本机尚未注册任何虚拟专网，请执行 `sudo nexuswan join <链接或密钥>` 或 `sudo nexuswan login`");
        return;
    }

    println!("本机已保存的虚拟专网配置 (共 {} 个):", snap.profiles.len());
    println!(
        "{:<11} {:<11} {:<18} {:<16} NETWORK ID",
        "STATE", "PROTOCOL", "NETWORK", "VIRTUAL IP"
    );
    println!("{}", "─".repeat(88));
    for p in &snap.profiles {
        let is_connected = snap.daemon.connected
            && snap.daemon.active_profile_id.as_deref() == Some(p.profile_id.as_str());
        let state = if is_connected { "CONNECTED" } else { "SAVED" };
        let ip = p
            .config
            .interface
            .addresses
            .first()
            .map(|s| s.split('/').next().unwrap_or(s.as_str()))
            .unwrap_or("-");
        println!(
            "{:<11} {:<11} {:<18} {:<16} {}",
            state,
            format_driver_badge(&p.config.driver_type),
            truncate_str(&p.config.network_name, 16),
            ip,
            p.config.network_id
        );
    }
    println!("提示: 执行 `sudo nexuswan up \"<专网名或ID>\"` 即可一键切换连接");
}

async fn auto_login_and_switch_network(selector: &str) -> ClientResult<CliStateSnapshot> {
    let existing = fetch_cli_state(false).await?;
    let server_url = if let Some(saved_srv) = existing
        .profiles
        .first()
        .map(|p| p.server_url.clone())
        .filter(|s| !s.trim().is_empty())
    {
        saved_srv
    } else {
        print!("本机尚未保存专网「{selector}」，请输入控制端地址 (如 http://192.168.100.104:8090): ");
        io::stdout().flush()?;
        let mut srv_buf = String::new();
        io::stdin().read_line(&mut srv_buf)?;
        let trimmed = srv_buf.trim().to_string();
        if trimmed.is_empty() {
            return Err(ClientError::InvalidConfig(format!(
                "未找到匹配的已注册专网 ({selector})"
            )));
        }
        trimmed
    };

    println!(
        "提示: 本机尚未注册专网「{selector}」，正在通过控制端 {server_url} 验证账号自动注册并切换..."
    );
    print!("请输入面板用户名 [默认 admin]: ");
    io::stdout().flush()?;
    let mut user_buf = String::new();
    io::stdin().read_line(&mut user_buf)?;
    let user = if user_buf.trim().is_empty() {
        "admin".to_string()
    } else {
        user_buf.trim().to_string()
    };

    let pwd = prompt_password(&format!("请输入账号 {user} 的登录密码: "))?;
    let api = ControlPlaneClient::new(&server_url)?;
    let access_token = authenticate_with_mfa(&api, &user, &pwd, None).await?;
    let networks = api.list_active_networks(&access_token).await?;
    let chosen = networks
        .iter()
        .find(|n| n.id == selector || n.name.eq_ignore_ascii_case(selector))
        .ok_or_else(|| {
            let available: Vec<String> = networks
                .iter()
                .map(|n| format!("{} [{}]", n.name, format_driver_badge(&n.driver_type)))
                .collect();
            ClientError::InvalidConfig(format!(
                "控制端未找到名为 `{selector}` 的活跃虚拟专网 (可用专网: {})",
                if available.is_empty() {
                    "无".to_string()
                } else {
                    available.join(", ")
                }
            ))
        })?;

    let resp = send_daemon_request(DaemonRequest::CliJoinLogin(CliJoinLoginInput {
        server_url: api.base_url().to_string(),
        access_token,
        network_id: chosen.id.clone(),
        device_name: None,
        auto_connect: true,
    }))
    .await?;
    unwrap_cli_state(resp)
}
