mod commands;
mod ipc_client;
mod tray;
mod vault_store;

use std::sync::Arc;
use tauri::WindowEvent;

use crate::vault_store::KeyVaultStore;

pub fn run() {
    #[cfg(target_os = "linux")]
    if std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none() {
        // Prevents WebKit2GTK 4.1 blank/white window rendering on Wayland, NVIDIA, and VM GPUs
        std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "nexuswan_client=info".into()),
        )
        .with_target(false)
        .init();

    let vault = Arc::new(
        KeyVaultStore::new().expect("Failed to initialize NexusWAN encrypted local key vault"),
    );

    tauri::Builder::default()
        .manage(vault)
        .setup(|app| {
            tray::setup_system_tray(app.handle())?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                // Keep client alive in system tray when user closes main window
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::client_host_info,
            commands::daemon_status,
            commands::daemon_install,
            commands::keypair_ensure,
            commands::keypair_delete,
            commands::tunnel_connect,
            commands::tunnel_hot_reload,
            commands::tunnel_disconnect,
            commands::tunnel_live_metrics,
            commands::ping_lan_peer,
        ])
        .run(tauri::generate_context!())
        .expect("Error while running NexusWAN desktop client");
}
