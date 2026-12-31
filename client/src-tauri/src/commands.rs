use std::sync::Arc;

use serde::Serialize;
use tauri::{AppHandle, Manager, State};

use nexuswan_core::control_api::detect_host_identity;
use nexuswan_core::error::{ClientError, CommandErrorPayload};
use nexuswan_core::ipc::{
    DaemonRequest, DaemonResponse, DaemonStatusReport, DaemonTunnelSpec, PublicTunnelSpec,
    TunnelLiveMetrics,
};
use nexuswan_core::net_probe::{ping_ip_once, PeerPingMeasurement};

use crate::ipc_client::{
    install_daemon_elevated, query_daemon_status_graceful, send_daemon_request,
};
use crate::tray::{refresh_tray_state, show_main_window, TrayMenuState};
use crate::vault_store::KeyVaultStore;

#[derive(Debug, Clone, Serialize)]
pub struct ClientHostInfo {
    pub device_name: String,
    pub device_os: String,
    pub app_version: String,
}

#[tauri::command]
pub async fn client_host_info() -> Result<ClientHostInfo, CommandErrorPayload> {
    let (device_name, device_os) = detect_host_identity();
    Ok(ClientHostInfo {
        device_name,
        device_os,
        app_version: env!("CARGO_PKG_VERSION").to_string(),
    })
}

#[tauri::command]
pub fn window_show(app: AppHandle) {
    show_main_window(&app);
}

#[tauri::command]
pub async fn daemon_status(app: AppHandle) -> Result<DaemonStatusReport, CommandErrorPayload> {
    let status = query_daemon_status_graceful().await;
    refresh_tray_state(&app, &status);
    Ok(status)
}

#[tauri::command]
pub async fn daemon_install(app: AppHandle) -> Result<DaemonStatusReport, CommandErrorPayload> {
    let status = install_daemon_elevated()
        .await
        .map_err(CommandErrorPayload::from)?;
    refresh_tray_state(&app, &status);
    Ok(status)
}

#[tauri::command]
pub async fn keypair_ensure(
    vault: State<'_, Arc<KeyVaultStore>>,
    profile_id: String,
) -> Result<String, CommandErrorPayload> {
    vault.ensure_keypair(&profile_id).map_err(Into::into)
}

#[tauri::command]
pub async fn keypair_delete(
    vault: State<'_, Arc<KeyVaultStore>>,
    profile_id: String,
) -> Result<bool, CommandErrorPayload> {
    vault.delete_keypair(&profile_id)?;
    Ok(true)
}

#[tauri::command]
pub async fn tunnel_connect(
    app: AppHandle,
    vault: State<'_, Arc<KeyVaultStore>>,
    profile_id: String,
    spec: PublicTunnelSpec,
) -> Result<DaemonStatusReport, CommandErrorPayload> {
    let pre_status = query_daemon_status_graceful().await;
    if !pre_status.running || pre_status.needs_upgrade {
        install_daemon_elevated()
            .await
            .map_err(CommandErrorPayload::from)?;
    }

    let private_key = vault.load_private_key(&profile_id)?;
    let daemon_spec = DaemonTunnelSpec {
        profile_id,
        private_key,
        public: spec,
    };

    let resp = send_daemon_request(DaemonRequest::Connect(daemon_spec)).await?;
    match resp {
        DaemonResponse::OkStatus(mut status) => {
            nexuswan_core::ipc::evaluate_daemon_upgrade_flag(&mut status, env!("CARGO_PKG_VERSION"));
            refresh_tray_state(&app, &status);
            Ok(status)
        }
        DaemonResponse::Error { message } => Err(ClientError::TunnelError(message).into()),
        _ => Err(ClientError::TunnelError("守护进程返回了非预期的状态响应".into()).into()),
    }
}

#[tauri::command]
pub async fn tunnel_hot_reload(
    app: AppHandle,
    vault: State<'_, Arc<KeyVaultStore>>,
    profile_id: String,
    spec: PublicTunnelSpec,
) -> Result<DaemonStatusReport, CommandErrorPayload> {
    let private_key = vault.load_private_key(&profile_id)?;
    let daemon_spec = DaemonTunnelSpec {
        profile_id,
        private_key,
        public: spec,
    };

    let resp = send_daemon_request(DaemonRequest::HotReload(daemon_spec)).await?;
    match resp {
        DaemonResponse::OkStatus(mut status) => {
            nexuswan_core::ipc::evaluate_daemon_upgrade_flag(&mut status, env!("CARGO_PKG_VERSION"));
            refresh_tray_state(&app, &status);
            Ok(status)
        }
        DaemonResponse::Error { message } => Err(ClientError::TunnelError(message).into()),
        _ => Err(ClientError::TunnelError("守护进程返回了非预期的热重载响应".into()).into()),
    }
}

#[tauri::command]
pub async fn tunnel_disconnect(app: AppHandle) -> Result<DaemonStatusReport, CommandErrorPayload> {
    match send_daemon_request(DaemonRequest::Disconnect).await {
        Ok(DaemonResponse::Error { message }) => {
            return Err(ClientError::TunnelError(message).into());
        }
        Ok(_) => {}
        Err(ClientError::DaemonUnavailable) => {}
        Err(err) => return Err(err.into()),
    }
    let status = query_daemon_status_graceful().await;
    refresh_tray_state(&app, &status);
    Ok(status)
}

#[tauri::command]
pub async fn tunnel_live_metrics(app: AppHandle) -> Result<TunnelLiveMetrics, CommandErrorPayload> {
    let metrics = match send_daemon_request(DaemonRequest::Metrics).await {
        Ok(DaemonResponse::OkMetrics(m)) => m,
        _ => TunnelLiveMetrics::default(),
    };

    if !metrics.connected {
        let was_connected = app
            .try_state::<TrayMenuState>()
            .map(|s| s.was_connected())
            .unwrap_or(false);
        if was_connected {
            let status = query_daemon_status_graceful().await;
            refresh_tray_state(&app, &status);
        }
    }

    Ok(metrics)
}

#[tauri::command]
pub async fn ping_lan_peer(address: String) -> Result<PeerPingMeasurement, CommandErrorPayload> {
    ping_ip_once(&address).await.map_err(Into::into)
}
