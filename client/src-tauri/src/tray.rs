use std::sync::atomic::{AtomicBool, Ordering};

use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, Wry};

use nexuswan_core::ipc::{DaemonRequest, DaemonStatusReport};

use crate::ipc_client::{query_daemon_status_graceful, send_daemon_request};

const TRAY_ID: &str = "nexuswan-main-tray";

pub struct TrayMenuState {
    status_item: MenuItem<Wry>,
    toggle_item: MenuItem<Wry>,
    is_connected: AtomicBool,
}

impl TrayMenuState {
    pub fn was_connected(&self) -> bool {
        self.is_connected.load(Ordering::Relaxed)
    }
}

pub fn setup_system_tray(app: &AppHandle) -> tauri::Result<()> {
    let status_item = MenuItem::with_id(app, "status", "状态：未连接", false, None::<&str>)?;
    let sep_top = PredefinedMenuItem::separator(app)?;
    let show_item = MenuItem::with_id(app, "show", "打开 NexusWAN 主面板", true, None::<&str>)?;
    let toggle_item =
        MenuItem::with_id(app, "toggle_tunnel", "连接当前专网", true, None::<&str>)?;
    let sep_bottom = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "quit", "退出 NexusWAN", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[
            &status_item,
            &sep_top,
            &show_item,
            &toggle_item,
            &sep_bottom,
            &quit_item,
        ],
    )?;

    app.manage(TrayMenuState {
        status_item,
        toggle_item,
        is_connected: AtomicBool::new(false),
    });

    let builder = TrayIconBuilder::with_id(TRAY_ID);
    #[cfg(target_os = "macos")]
    let builder = {
        let tray_icon = Image::from_bytes(include_bytes!("../icons/tray-macos-template.png"))?;
        builder.icon_templated(tray_icon)
    };
    #[cfg(not(target_os = "macos"))]
    let builder = {
        let tray_icon = Image::from_bytes(include_bytes!("../icons/tray.png"))?;
        builder.icon(tray_icon)
    };

    builder
        .tooltip("NexusWAN · 未连接")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app_handle, event| match event.id().as_ref() {
            "show" => show_main_window(app_handle),
            "toggle_tunnel" => {
                let handle = app_handle.clone();
                tauri::async_runtime::spawn(async move {
                    let current = query_daemon_status_graceful().await;
                    if current.connected {
                        let prev_profile_id = current.active_profile_id.clone();
                        let _ = send_daemon_request(DaemonRequest::Disconnect).await;
                        let after = query_daemon_status_graceful().await;
                        refresh_tray_state(&handle, &after);
                        let _ = handle.emit("nexuswan://tray-disconnected", prev_profile_id);
                    } else {
                        refresh_tray_state(&handle, &current);
                        let _ = handle.emit("nexuswan://tray-connect-requested", ());
                    }
                });
            }
            "quit" => {
                let handle = app_handle.clone();
                tauri::async_runtime::spawn(async move {
                    let current = query_daemon_status_graceful().await;
                    let is_headless_cli_tunnel = current
                        .active_profile_id
                        .as_deref()
                        .map(|id| id.starts_with("cli_"))
                        .unwrap_or(false);
                    if current.connected && !is_headless_cli_tunnel {
                        let _ = send_daemon_request(DaemonRequest::Disconnect).await;
                    }
                    handle.exit(0);
                });
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        })
        .build(app)?;

    Ok(())
}

pub fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
    }
}

pub fn refresh_tray_state(app: &AppHandle, status: &DaemonStatusReport) {
    if let Some(menu_state) = app.try_state::<TrayMenuState>() {
        menu_state
            .is_connected
            .store(status.connected, Ordering::Relaxed);

        let status_label = if status.connected {
            let net = status.active_network_name.as_deref().unwrap_or("专网");
            let ip = status.assigned_ip.as_deref().unwrap_or("-");
            format!("状态：已连接 · {net} ({ip})")
        } else if status.running {
            "状态：未连接".to_string()
        } else {
            "状态：未连接 (守护待启用)".to_string()
        };
        let _ = menu_state.status_item.set_text(&status_label);

        let action_label = if status.connected {
            "断开当前专网连接"
        } else {
            "连接当前专网"
        };
        let _ = menu_state.toggle_item.set_text(action_label);
    }

    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let tip = if status.connected {
            let net = status.active_network_name.as_deref().unwrap_or("专网");
            let ip = status.assigned_ip.as_deref().unwrap_or("-");
            format!("NexusWAN · 已连接 {net} ({ip})")
        } else if status.running {
            "NexusWAN · 守护就绪 (未连接)".to_string()
        } else {
            "NexusWAN · 守护服务未激活".to_string()
        };
        let _ = tray.set_tooltip(Some(&tip));
    }
}
