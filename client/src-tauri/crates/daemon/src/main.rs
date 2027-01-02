mod headless;
mod ipc_server;
mod net_routes;
mod service_mgr;
mod subnet_router;
mod wg_engine;

use std::sync::Arc;
use tokio::sync::watch;
use tracing::{error, info};

use crate::headless::HeadlessController;
use crate::net_routes::cleanup_stale_platform_dns_on_boot;
use crate::service_mgr::{install_system_service, uninstall_system_service};
use crate::wg_engine::TunnelManager;

#[derive(Default)]
struct CliOptions {
    install_service: bool,
    uninstall_service: bool,
    authorized_uid: Option<u32>,
    show_help: bool,
    show_version: bool,
}

fn print_daemon_help() {
    println!(
        "\
nexuswan-daemon v{ver}
NexusWAN 特权后台组网守护进程 (托管 WireGuard 与 Tailscale P2P/DERP 隧道、系统路由及开机自连)

用法:
  nexuswan-daemon [选项]

选项:
  --install-service       安装并启动系统级后台服务 (systemd / launchd / Windows Service)
  --uninstall-service     停止隧道并卸载系统级后台服务
  --authorized-uid <UID>  限制允许访问本地 IPC 套接字的指定 Unix 用户 UID (可选)
  -h, --help              显示此帮助说明
  -V, --version           显示守护进程版本号

环境变量与运行路径:
  RUST_LOG                日志级别控制 (默认 `nexuswan_daemon=info`，调试可设为 `debug`)
  状态存储目录            Unix: `/var/lib/nexuswan` · Windows: `C:\\ProgramData\\NexusWAN`
  本地 IPC 通道           Unix: `/var/run/nexuswan-daemon.sock` · Windows: `127.0.0.1:39993`

提示:
  日常入网、查看状态、切换专网与节点测速请使用命令行客户端 `nexuswan` (执行 `nexuswan --help` 查看详情)。",
        ver = env!("CARGO_PKG_VERSION")
    );
}

fn parse_cli_args() -> CliOptions {
    let mut opts = CliOptions::default();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "-h" | "--help" | "help" => opts.show_help = true,
            "-V" | "--version" => opts.show_version = true,
            "--install-service" => opts.install_service = true,
            "--uninstall-service" => opts.uninstall_service = true,
            "--authorized-uid" => {
                if let Some(val) = args.get(idx + 1) {
                    opts.authorized_uid = val.parse::<u32>().ok();
                    idx += 1;
                }
            }
            other => {
                eprintln!("未知参数: {other} (执行 `nexuswan-daemon --help` 查看支持的选项)");
                std::process::exit(2);
            }
        }
        idx += 1;
    }
    opts
}

#[tokio::main]
async fn main() {
    let opts = parse_cli_args();
    if opts.show_help {
        print_daemon_help();
        return;
    }
    if opts.show_version {
        println!("nexuswan-daemon {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "nexuswan_daemon=info".into()),
        )
        .with_target(false)
        .init();

    if opts.install_service {
        if let Err(err) = install_system_service(opts.authorized_uid) {
            error!(error = %err, "Failed to install nexuswan-daemon service");
            std::process::exit(1);
        }
        return;
    }

    if opts.uninstall_service {
        if let Err(err) = uninstall_system_service() {
            error!(error = %err, "Failed to uninstall nexuswan-daemon service");
            std::process::exit(1);
        }
        return;
    }

    let manager = Arc::new(TunnelManager::new());
    let headless = match HeadlessController::new(Arc::clone(&manager)) {
        Ok(ctrl) => Arc::new(ctrl),
        Err(err) => {
            error!(error = %err, "Failed to initialize headless state controller");
            std::process::exit(1);
        }
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Clear any stale OS DNS dynamic-store entries left behind by an unclean crash before restoring saved tunnels
    let boot_headless = Arc::clone(&headless);
    tokio::spawn(async move {
        cleanup_stale_platform_dns_on_boot().await;
        boot_headless.restore_on_boot().await;
    });

    // Launch 60s autonomous hot-sync loop
    let sync_headless = Arc::clone(&headless);
    let sync_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        sync_headless.run_background_sync_loop(sync_shutdown).await;
    });

    let sig_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        info!("Received OS termination signal; shutting down nexuswan-daemon cleanly...");
        let _ = sig_tx.send(true);
    });

    if let Err(err) = ipc_server::serve_ipc(
        Arc::clone(&manager),
        Arc::clone(&headless),
        opts.authorized_uid,
        shutdown_rx,
    )
    .await
    {
        error!(error = %err, "IPC server terminated with error");
    }

    // Guarantee clean route & DNS teardown and control-plane offline report on daemon stop
    let was_connected = manager.status().await.connected;
    let _ = manager.disconnect().await;
    if was_connected {
        headless.report_active_disconnect_best_effort().await;
    }
    info!("nexuswan-daemon exited cleanly");
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
        let mut sigint = signal(SignalKind::interrupt()).expect("SIGINT handler");
        tokio::select! {
            _ = sigterm.recv() => {}
            _ = sigint.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
