use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager};

use nexuswan_core::ipc::{DaemonRequest, DaemonStatusReport};

use crate::ipc_client::send_daemon_request;

const TRAY_ID: &str = "nexuswan-main-tray";

pub fn setup_system_tray(app: &AppHandle) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, "show", "打开 NexusWAN 主面板", true, None::<&str>)?;
    let disconnect_item =
        MenuItem::with_id(app, "disconnect", "断开当前专网连接", true, None::<&str>)?;
    let separator = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "quit", "退出 NexusWAN", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[&show_item, &disconnect_item, &separator, &quit_item],
    )?;

    let tray_icon = Image::from_bytes(include_bytes!("../icons/tray.png"))?;

    TrayIconBuilder::with_id(TRAY_ID)
        .icon(tray_icon)
        .tooltip("NexusWAN · 未连接")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app_handle, event| match event.id().as_ref() {
            "show" => show_main_window(app_handle),
            "disconnect" => {
                let handle = app_handle.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = send_daemon_request(DaemonRequest::Disconnect).await;
                    let _ = handle.emit("nexuswan://tray-disconnected", ());
                });
            }
            "quit" => {
                let handle = app_handle.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = send_daemon_request(DaemonRequest::Disconnect).await;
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

pub fn refresh_tray_tooltip(app: &AppHandle, status: &DaemonStatusReport) {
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
