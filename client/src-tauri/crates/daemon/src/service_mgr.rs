use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;
use tracing::info;

use nexuswan_core::error::{ClientError, ClientResult};
#[cfg(unix)]
use nexuswan_core::ipc::UNIX_SOCKET_PATH;

#[cfg(target_os = "macos")]
const MACOS_PLIST_PATH: &str = "/Library/LaunchDaemons/io.nexuswan.daemon.plist";

#[cfg(target_os = "linux")]
const LINUX_UNIT_PATH: &str = "/etc/systemd/system/nexuswan-daemon.service";

/// Installs (or atomically hot-upgrades) and starts `nexuswan-daemon` as a persistent OS privileged background service.
pub fn install_system_service(authorized_uid: Option<u32>) -> ClientResult<()> {
    // 1. Stop any currently running service instance cleanly BEFORE replacing executables
    #[cfg(target_os = "macos")]
    stop_macos_launchd_service();

    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("sc.exe").args(["stop", "NexusWANDaemon"]).output();
        let _ = Command::new("sc.exe").args(["delete", "NexusWANDaemon"]).output();
        thread::sleep(Duration::from_millis(300));
    }

    // 2. Atomically install `nexuswan-daemon` (and sibling `nexuswan` CLI if bundled in `.app` / tarball)
    let exe_path = resolve_daemon_install_binary()?;
    let exe_str = exe_path.to_string_lossy();

    #[cfg(target_os = "macos")]
    {
        let escaped_exe = exe_str
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        let mut args_xml = format!("        <string>{escaped_exe}</string>\n");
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
        let _ = std::fs::remove_file(UNIX_SOCKET_PATH);

        let mut bootstrapped = false;
        for _ in 0..8 {
            let status = Command::new("/bin/launchctl")
                .args(["bootstrap", "system", MACOS_PLIST_PATH])
                .status()
                .map_err(|e| ClientError::ServiceInstallFailed(format!("执行 launchctl 失败: {e}")))?;
            if status.success() {
                bootstrapped = true;
                break;
            }
            thread::sleep(Duration::from_millis(200));
        }

        if !bootstrapped {
            // Fallback for older macOS launchctl semantics or already-registered label
            let fallback = Command::new("/bin/launchctl")
                .args(["load", "-w", MACOS_PLIST_PATH])
                .status()
                .map_err(|e| ClientError::ServiceInstallFailed(format!("执行 launchctl load 失败: {e}")))?;
            if !fallback.success() {
                let kick = Command::new("/bin/launchctl")
                    .args(["kickstart", "-k", "system/io.nexuswan.daemon"])
                    .status()
                    .map_err(|e| ClientError::ServiceInstallFailed(format!("执行 launchctl kickstart 失败: {e}")))?;
                if !kick.success() {
                    return Err(ClientError::ServiceInstallFailed(
                        "launchctl 启动 io.nexuswan.daemon 失败".into(),
                    ));
                }
            }
        } else {
            let _ = Command::new("/bin/launchctl")
                .args(["kickstart", "system/io.nexuswan.daemon"])
                .output();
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
        let _ = Command::new("systemctl")
            .args(["enable", "nexuswan-daemon.service"])
            .status();
        let status = Command::new("systemctl")
            .args(["restart", "nexuswan-daemon.service"])
            .status()
            .map_err(|e| ClientError::ServiceInstallFailed(format!("执行 systemctl 失败: {e}")))?;
        if !status.success() {
            return Err(ClientError::ServiceInstallFailed(
                "systemctl restart nexuswan-daemon 失败".into(),
            ));
        }
        info!("Installed and started systemd service nexuswan-daemon.service");
    }

    #[cfg(target_os = "windows")]
    {
        let _ = authorized_uid;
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

#[cfg(target_os = "macos")]
fn stop_macos_launchd_service() {
    let is_loaded = Command::new("/bin/launchctl")
        .args(["print", "system/io.nexuswan.daemon"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !is_loaded {
        return;
    }

    let out = Command::new("/bin/launchctl")
        .args(["bootout", "system/io.nexuswan.daemon"])
        .output();
    if !out.map(|o| o.status.success()).unwrap_or(false) && Path::new(MACOS_PLIST_PATH).exists() {
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", "system", MACOS_PLIST_PATH])
            .output();
    }

    // Wait up to 2.5s for launchd to complete service teardown so subsequent `bootstrap` never races
    for _ in 0..25 {
        let still_loaded = Command::new("/bin/launchctl")
            .args(["print", "system/io.nexuswan.daemon"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !still_loaded {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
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

/// Atomically copies the running daemon binary into a root-owned immutable system path
/// (`/usr/local/libexec` or `/usr/local/sbin`) via temp-file + `rename` so running binaries
/// and macOS Apple Silicon vnode code-signature caches are never corrupted in-place.
fn resolve_daemon_install_binary() -> ClientResult<PathBuf> {
    let current = std::env::current_exe()
        .map_err(|e| ClientError::ServiceInstallFailed(format!("无法获取当前程序路径: {e}")))?;

    #[cfg(target_os = "macos")]
    {
        let dest_dir = PathBuf::from("/usr/local/libexec");
        std::fs::create_dir_all(&dest_dir)
            .map_err(|e| ClientError::ServiceInstallFailed(format!("创建 /usr/local/libexec 失败: {e}")))?;
        let dest = dest_dir.join("nexuswan-daemon");
        atomic_install_unix_executable(&current, &dest)?;
        sync_sibling_cli_binary(&current, Path::new("/usr/local/bin/nexuswan"));
        Ok(dest)
    }

    #[cfg(target_os = "linux")]
    {
        let dest_dir = PathBuf::from("/usr/local/sbin");
        std::fs::create_dir_all(&dest_dir)
            .map_err(|e| ClientError::ServiceInstallFailed(format!("创建 /usr/local/sbin 失败: {e}")))?;
        let dest = dest_dir.join("nexuswan-daemon");
        atomic_install_unix_executable(&current, &dest)?;
        sync_sibling_cli_binary(&current, Path::new("/usr/local/bin/nexuswan"));
        Ok(dest)
    }

    #[cfg(target_os = "windows")]
    {
        let dest_dir = PathBuf::from(r"C:\Program Files\NexusWAN");
        std::fs::create_dir_all(&dest_dir).map_err(|e| {
            ClientError::ServiceInstallFailed(format!(r"创建 C:\Program Files\NexusWAN 失败: {e}"))
        })?;
        let dest = dest_dir.join("nexuswan-daemon.exe");
        if current != dest {
            std::fs::copy(&current, &dest).map_err(|e| {
                ClientError::ServiceInstallFailed(format!(
                    r"安装守护进程至 C:\Program Files\NexusWAN 失败: {e}"
                ))
            })?;
            if let Some(parent) = current.parent() {
                for extra in ["wintun.dll", "nexuswan.exe"] {
                    let src_extra = parent.join(extra);
                    let dst_extra = dest_dir.join(extra);
                    if src_extra.exists() && src_extra != dst_extra {
                        let _ = std::fs::copy(&src_extra, &dst_extra);
                    }
                }
            }
        }
        Ok(dest)
    }
}

#[cfg(unix)]
fn atomic_install_unix_executable(src: &Path, dest: &Path) -> ClientResult<()> {
    if src == dest {
        set_root_executable_perms(dest)?;
        return Ok(());
    }
    let tmp = dest.with_extension(format!("install.{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    std::fs::copy(src, &tmp).map_err(|e| {
        ClientError::ServiceInstallFailed(format!("复制程序二进制至 {tmp:?} 失败: {e}"))
    })?;
    if let Err(err) = set_root_executable_perms(&tmp) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    std::fs::rename(&tmp, dest).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        ClientError::ServiceInstallFailed(format!("原子替换 {dest:?} 失败: {e}"))
    })?;
    Ok(())
}

/// Best-effort sync of sibling `nexuswan` CLI when upgrading via `.app` bundle or tarball.
#[cfg(unix)]
fn sync_sibling_cli_binary(daemon_src: &Path, cli_dest: &Path) {
    let Some(parent) = daemon_src.parent() else {
        return;
    };
    let sibling_cli = parent.join("nexuswan");
    if !sibling_cli.exists() || sibling_cli == cli_dest {
        return;
    }
    if let Some(dest_dir) = cli_dest.parent() {
        if std::fs::create_dir_all(dest_dir).is_ok() {
            let _ = atomic_install_unix_executable(&sibling_cli, cli_dest);
        }
    }
}

#[cfg(unix)]
fn set_root_executable_perms(path: &Path) -> ClientResult<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| ClientError::ServiceInstallFailed(format!("设置 0755 权限失败: {e}")))?;
    Ok(())
}
