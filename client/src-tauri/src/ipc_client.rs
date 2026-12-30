use std::path::PathBuf;
use std::time::Duration;
use tokio::process::Command;

use nexuswan_core::error::{ClientError, ClientResult};
pub use nexuswan_core::ipc::{query_daemon_status_graceful, send_daemon_request};
use nexuswan_core::ipc::DaemonStatusReport;

/// Triggers native OS privilege elevation to install and start `nexuswan-daemon`,
/// then polls local IPC until the background service becomes responsive.
pub async fn install_daemon_elevated() -> ClientResult<DaemonStatusReport> {
    let daemon_bin = locate_daemon_binary()?;

    #[cfg(target_os = "macos")]
    {
        let euid = unsafe { libc::geteuid() };
        let escaped_bin = daemon_bin
            .to_string_lossy()
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        let apple_script = format!(
            "do shell script \"\\\"{escaped_bin}\\\" --install-service --authorized-uid {euid}\" with administrator privileges"
        );
        let out = Command::new("/usr/bin/osascript")
            .args(["-e", &apple_script])
            .output()
            .await
            .map_err(|e| ClientError::ServiceInstallFailed(format!("无法拉起 macOS 授权弹窗: {e}")))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(ClientError::ServiceInstallFailed(format!(
                "管理员授权取消或服务安装失败: {stderr}"
            )));
        }
    }

    #[cfg(target_os = "linux")]
    {
        let euid = unsafe { libc::geteuid() }.to_string();
        let out = Command::new("pkexec")
            .arg(&daemon_bin)
            .args(["--install-service", "--authorized-uid", &euid])
            .output()
            .await
            .map_err(|e| ClientError::ServiceInstallFailed(format!("无法执行 pkexec 提权: {e}")))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(ClientError::ServiceInstallFailed(format!(
                "Polkit 提权安装服务失败: {stderr}"
            )));
        }
    }

    #[cfg(target_os = "windows")]
    {
        let bin_str = daemon_bin.to_string_lossy().replace('\'', "''");
        let ps_cmd = format!(
            "Start-Process -FilePath '{bin_str}' -ArgumentList '--install-service' -Verb RunAs -Wait"
        );
        let out = Command::new("powershell")
            .args(["-NoProfile", "-Command", &ps_cmd])
            .output()
            .await
            .map_err(|e| ClientError::ServiceInstallFailed(format!("无法拉起 UAC 授权: {e}")))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(ClientError::ServiceInstallFailed(format!(
                "Windows 服务提权注册失败: {stderr}"
            )));
        }
    }

    for _ in 0..15 {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let report = query_daemon_status_graceful().await;
        if report.running {
            return Ok(report);
        }
    }

    Err(ClientError::ServiceInstallFailed(
        "服务已完成注册，但尚未检测到本地 IPC 响应，请检查系统服务日志".into(),
    ))
}

fn locate_daemon_binary() -> ClientResult<PathBuf> {
    let bin_name = if cfg!(windows) {
        "nexuswan-daemon.exe"
    } else {
        "nexuswan-daemon"
    };

    if let Ok(current_exe) = std::env::current_exe() {
        if let Some(dir) = current_exe.parent() {
            let sibling = dir.join(bin_name);
            if sibling.exists() {
                return Ok(sibling);
            }
            let resources = dir.join("../Resources").join(bin_name);
            if resources.exists() {
                return Ok(resources);
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        let installed = PathBuf::from("/usr/local/libexec/nexuswan-daemon");
        if installed.exists() {
            return Ok(installed);
        }
    }

    #[cfg(target_os = "linux")]
    {
        let installed = PathBuf::from("/usr/local/sbin/nexuswan-daemon");
        if installed.exists() {
            return Ok(installed);
        }
    }

    Err(ClientError::ServiceInstallFailed(format!(
        "未在应用程序目录找到守护服务程序 ({bin_name})"
    )))
}
