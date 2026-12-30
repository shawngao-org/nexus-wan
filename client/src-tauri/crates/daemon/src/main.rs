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
use crate::service_mgr::{install_system_service, uninstall_system_service};
use crate::wg_engine::TunnelManager;

#[derive(Default)]
struct CliOptions {
    install_service: bool,
    uninstall_service: bool,
    authorized_uid: Option<u32>,
}

fn parse_cli_args() -> CliOptions {
    let mut opts = CliOptions::default();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--install-service" => opts.install_service = true,
            "--uninstall-service" => opts.uninstall_service = true,
            "--authorized-uid" => {
                if let Some(val) = args.get(idx + 1) {
                    opts.authorized_uid = val.parse::<u32>().ok();
                    idx += 1;
                }
            }
            _ => {}
        }
        idx += 1;
    }
    opts
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "nexuswan_daemon=info".into()),
        )
        .with_target(false)
        .init();

    let opts = parse_cli_args();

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

    // Restore saved auto-connect tunnel in background so IPC socket binds immediately
    let boot_headless = Arc::clone(&headless);
    tokio::spawn(async move {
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
