use std::path::PathBuf;
use std::process::Command;
use tracing::info;

use nexuswan_core::error::{ClientError, ClientResult};

#[cfg(target_os = "macos")]
const MACOS_PLIST_PATH: &str = "/Library/LaunchDaemons/io.nexuswan.daemon.plist";

#[cfg(target_os = "linux")]
const LINUX_UNIT_PATH: &str = "/etc/systemd/system/nexuswan-daemon.service";

/// Installs and starts `nexuswan-daemon` as a persistent OS privileged background service.
pub fn install_system_service(authorized_uid: Option<u32>) -> ClientResult<()> {
    let exe_path = resolve_daemon_install_binary()?;
    let exe_str = exe_path.to_string_lossy();

    #[cfg(target_os = "macos")]
    {
        let mut args_xml = format!("        <string>{exe_str}</string>\n");
        if let Some(uid) = authorized_uid {
            args_xml.push_str(&format!(
                "        <string>--authorized-uid</string>\n        <string>{uid}</string>\n"
            ));
        }

        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>io.nexuswan.daemon</string>
    <key>ProgramArguments</key>
    <array>
{args_xml}    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/var/log/nexuswan-daemon.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/nexuswan-daemon.err.log</string>
</dict>
</plist>
"#
        );

        std::fs::write(MACOS_PLIST_PATH, plist)
            .map_err(|e| ClientError::ServiceInstallFailed(format!("写入 LaunchDaemon plist 失败: {e}")))?;

        let _ = Command::new("/bin/launchctl")
            .args(["bootout", "system/io.nexuswan.daemon"])
            .output();

        let status = Command::new("/bin/launchctl")
            .args(["bootstrap", "system", MACOS_PLIST_PATH])
            .status()
            .map_err(|e| ClientError::ServiceInstallFailed(format!("执行 launchctl 失败: {e}")))?;

        if !status.success() {
            // Fallback for older macOS launchctl semantics
            let fallback = Command::new("/bin/launchctl")
                .args(["load", "-w", MACOS_PLIST_PATH])
                .status()
                .map_err(|e| ClientError::ServiceInstallFailed(format!("执行 launchctl load 失败: {e}")))?;
            if !fallback.success() {
                return Err(ClientError::ServiceInstallFailed(
                    "launchctl 启动 io.nexuswan.daemon 失败".into(),
                ));
            }
        }
        info!("Installed and started macOS LaunchDaemon io.nexuswan.daemon");
    }

    #[cfg(target_os = "linux")]
    {
        let uid_flag = authorized_uid
            .map(|u| format!(" --authorized-uid {u}"))
            .unwrap_or_default();
        let unit = format!(
            r#"[Unit]
Description=NexusWAN Privileged WireGuard Network Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={exe_str}{uid_flag}
Restart=always
RestartSec=2
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
"#
        );

        std::fs::write(LINUX_UNIT_PATH, unit)
            .map_err(|e| ClientError::ServiceInstallFailed(format!("写入 systemd unit 失败: {e}")))?;

        let _ = Command::new("systemctl").arg("daemon-reload").status();
        let status = Command::new("systemctl")
            .args(["enable", "--now", "nexuswan-daemon.service"])
            .status()
            .map_err(|e| ClientError::ServiceInstallFailed(format!("执行 systemctl 失败: {e}")))?;
        if !status.success() {
            return Err(ClientError::ServiceInstallFailed(
                "systemctl enable --now nexuswan-daemon 失败".into(),
            ));
        }
        info!("Installed and started systemd service nexuswan-daemon.service");
    }

    #[cfg(target_os = "windows")]
    {
        let _ = authorized_uid;
        let _ = Command::new("sc.exe").args(["stop", "NexusWANDaemon"]).output();
        let _ = Command::new("sc.exe").args(["delete", "NexusWANDaemon"]).output();

        let bin_arg = format!("binPath= \"{exe_str}\"");
        let create = Command::new("sc.exe")
            .args([
                "create",
                "NexusWANDaemon",
                &bin_arg,
                "start=",
                "auto",
                "DisplayName=",
                "NexusWAN Network Daemon",
            ])
            .status()
            .map_err(|e| ClientError::ServiceInstallFailed(format!("执行 sc.exe create 失败: {e}")))?;
        if !create.success() {
            return Err(ClientError::ServiceInstallFailed(
                "注册 Windows 服务 NexusWANDaemon 失败".into(),
            ));
        }
        let _ = Command::new("sc.exe").args(["start", "NexusWANDaemon"]).status();
        info!("Installed and started Windows Service NexusWANDaemon");
    }

    Ok(())
}

/// Stops and removes the OS privileged background service.
pub fn uninstall_system_service() -> ClientResult<()> {
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", "system/io.nexuswan.daemon"])
            .output();
        let _ = std::fs::remove_file(MACOS_PLIST_PATH);
        let _ = std::fs::remove_file("/usr/local/libexec/nexuswan-daemon");
    }

    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("systemctl")
            .args(["disable", "--now", "nexuswan-daemon.service"])
            .output();
        let _ = std::fs::remove_file(LINUX_UNIT_PATH);
        let _ = Command::new("systemctl").arg("daemon-reload").output();
        let _ = std::fs::remove_file("/usr/local/sbin/nexuswan-daemon");
    }

    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("sc.exe").args(["stop", "NexusWANDaemon"]).output();
        let _ = Command::new("sc.exe").args(["delete", "NexusWANDaemon"]).output();
    }

    Ok(())
}

/// Copies the running daemon binary into a root-owned immutable system path (`/usr/local/libexec` or `/usr/local/sbin`)
/// so unprivileged processes cannot tamper with the executable after installation (preventing privilege escalation).
fn resolve_daemon_install_binary() -> ClientResult<PathBuf> {
    let current = std::env::current_exe()
        .map_err(|e| ClientError::ServiceInstallFailed(format!("无法获取当前程序路径: {e}")))?;

    #[cfg(target_os = "macos")]
    {
        let dest_dir = PathBuf::from("/usr/local/libexec");
        std::fs::create_dir_all(&dest_dir)
            .map_err(|e| ClientError::ServiceInstallFailed(format!("创建 /usr/local/libexec 失败: {e}")))?;
        let dest = dest_dir.join("nexuswan-daemon");
        if current != dest {
            std::fs::copy(&current, &dest)
                .map_err(|e| ClientError::ServiceInstallFailed(format!("复制守护进程二进制失败: {e}")))?;
            set_root_executable_perms(&dest)?;
        }
        return Ok(dest);
    }

    #[cfg(target_os = "linux")]
    {
        let dest_dir = PathBuf::from("/usr/local/sbin");
        std::fs::create_dir_all(&dest_dir)
            .map_err(|e| ClientError::ServiceInstallFailed(format!("创建 /usr/local/sbin 失败: {e}")))?;
        let dest = dest_dir.join("nexuswan-daemon");
        if current != dest {
            std::fs::copy(&current, &dest)
                .map_err(|e| ClientError::ServiceInstallFailed(format!("复制守护进程二进制失败: {e}")))?;
            set_root_executable_perms(&dest)?;
        }
        return Ok(dest);
    }

    #[cfg(target_os = "windows")]
    {
        let dest_dir = PathBuf::from(r"C:\Program Files\NexusWAN");
        let _ = std::fs::create_dir_all(&dest_dir);
        let dest = dest_dir.join("nexuswan-daemon.exe");
        if current != dest {
            let _ = std::fs::copy(&current, &dest);
        }
        if dest.exists() {
            return Ok(dest);
        }
        Ok(current)
    }
}

#[cfg(unix)]
fn set_root_executable_perms(path: &PathBuf) -> ClientResult<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| ClientError::ServiceInstallFailed(format!("设置 0755 权限失败: {e}")))?;
    Ok(())
}
