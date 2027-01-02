use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{watch, Semaphore};
use tracing::{error, info, warn};

use nexuswan_core::crypto::constant_time_eq;
use nexuswan_core::error::ClientResult;
use nexuswan_core::ipc::{
    read_ipc_frame, write_ipc_frame, AuthDaemonEnvelope, DaemonRequest, DaemonResponse,
};

use crate::headless::HeadlessController;
use crate::wg_engine::TunnelManager;

const MAX_CONCURRENT_IPC_CLIENTS: usize = 64;
const IPC_READ_TIMEOUT: Duration = Duration::from_secs(15);

/// Dispatches an authenticated `DaemonRequest` to `TunnelManager` (dataplane) or `HeadlessController` (CLI autonomy).
async fn dispatch_request(
    manager: &TunnelManager,
    headless: &HeadlessController,
    req: DaemonRequest,
) -> DaemonResponse {
    match req {
        DaemonRequest::Status => DaemonResponse::OkStatus(manager.status().await),
        DaemonRequest::Metrics => DaemonResponse::OkMetrics(manager.metrics().await),
        DaemonRequest::Connect(spec) => match manager.connect(spec).await {
            Ok(status) => DaemonResponse::OkStatus(status),
            Err(err) => DaemonResponse::Error {
                message: err.to_string(),
            },
        },
        DaemonRequest::HotReload(spec) => match manager.hot_reload(spec).await {
            Ok(status) => DaemonResponse::OkStatus(status),
            Err(err) => DaemonResponse::Error {
                message: err.to_string(),
            },
        },
        DaemonRequest::Disconnect => match manager.disconnect().await {
            Ok(()) => DaemonResponse::OkAck {
                message: "隧道已安全断开".into(),
            },
            Err(err) => DaemonResponse::Error {
                message: err.to_string(),
            },
        },

        // Headless CLI operations
        DaemonRequest::CliState => DaemonResponse::OkCliState(Box::new(headless.snapshot().await)),
        DaemonRequest::CliJoinToken(input) => match headless.join_with_token(input).await {
            Ok(snap) => DaemonResponse::OkCliState(Box::new(snap)),
            Err(err) => DaemonResponse::Error {
                message: err.to_string(),
            },
        },
        DaemonRequest::CliJoinLogin(input) => match headless.join_with_login(input).await {
            Ok(snap) => DaemonResponse::OkCliState(Box::new(snap)),
            Err(err) => DaemonResponse::Error {
                message: err.to_string(),
            },
        },
        DaemonRequest::CliUp { selector } => match headless.bring_up(selector).await {
            Ok(snap) => DaemonResponse::OkCliState(Box::new(snap)),
            Err(err) => DaemonResponse::Error {
                message: err.to_string(),
            },
        },
        DaemonRequest::CliDown => match headless.bring_down().await {
            Ok(snap) => DaemonResponse::OkCliState(Box::new(snap)),
            Err(err) => DaemonResponse::Error {
                message: err.to_string(),
            },
        },
        DaemonRequest::CliSync => match headless.sync_active_now().await {
            Ok(snap) => DaemonResponse::OkCliState(Box::new(snap)),
            Err(err) => DaemonResponse::Error {
                message: err.to_string(),
            },
        },
        DaemonRequest::CliLeave { selector } => match headless.leave_profile(selector).await {
            Ok(snap) => DaemonResponse::OkCliState(Box::new(snap)),
            Err(err) => DaemonResponse::Error {
                message: err.to_string(),
            },
        },
    }
}

async fn handle_stream<S>(
    mut stream: S,
    manager: Arc<TunnelManager>,
    headless: Arc<HeadlessController>,
    expected_secret: Option<Arc<String>>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let envelope: AuthDaemonEnvelope =
        match tokio::time::timeout(IPC_READ_TIMEOUT, read_ipc_frame(&mut stream)).await {
            Ok(Ok(env)) => env,
            Ok(Err(err)) => {
                warn!(error = %err, "Rejected malformed or unauthorized IPC frame");
                return;
            }
            Err(_) => {
                warn!("Timed out waiting for local IPC request frame");
                return;
            }
        };

    if let Some(expected) = expected_secret.as_deref() {
        let provided = envelope.ipc_secret.as_deref().unwrap_or("");
        if !constant_time_eq(expected.as_bytes(), provided.as_bytes()) {
            let _ = write_ipc_frame(
                &mut stream,
                &DaemonResponse::Error {
                    message: "本地 IPC 密钥校验失败".into(),
                },
            )
            .await;
            return;
        }
    }

    let response = dispatch_request(&manager, &headless, envelope.request).await;
    if let Err(err) = tokio::time::timeout(IPC_READ_TIMEOUT, write_ipc_frame(&mut stream, &response)).await {
        warn!(error = %err, "Timed out writing IPC response");
    }
}

#[cfg(unix)]
pub async fn serve_ipc(
    manager: Arc<TunnelManager>,
    headless: Arc<HeadlessController>,
    authorized_uid: Option<u32>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> ClientResult<()> {
    use nexuswan_core::ipc::UNIX_SOCKET_PATH;
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixListener;

    let _ = std::fs::remove_file(UNIX_SOCKET_PATH);
    if let Some(parent) = std::path::Path::new(UNIX_SOCKET_PATH).parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    let listener = UnixListener::bind(UNIX_SOCKET_PATH)?;
    std::fs::set_permissions(UNIX_SOCKET_PATH, std::fs::Permissions::from_mode(0o666))?;
    let client_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CLIENTS));

    info!(
        socket = UNIX_SOCKET_PATH,
        ?authorized_uid,
        "NexusWAN privileged IPC server listening on Unix Domain Socket"
    );

    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((mut stream, _)) => {
                        let cred_ok = match stream.peer_cred() {
                            Ok(cred) => {
                                let peer_uid = cred.uid();
                                match authorized_uid {
                                    Some(allowed) => peer_uid == 0 || peer_uid == allowed,
                                    // Allow root (0) and interactive human accounts (including systemd-homed 60001..60513
                                    // and enterprise LDAP/SSSD/AD UIDs >= 65536), while blocking system daemons (1..499),
                                    // systemd DynamicUser (61184..65519), and `nobody`/`nogroup` (65534, 65535, u32::MAX - 1).
                                    None => {
                                        peer_uid == 0
                                            || (peer_uid >= 500
                                                && !(61184..=65535).contains(&peer_uid)
                                                && peer_uid != u32::MAX - 1)
                                    }
                                }
                            }
                            Err(_) => false,
                        };

                        if !cred_ok {
                            warn!("Rejected Unix socket connection from unauthorized local UID");
                            let _ = write_ipc_frame(
                                &mut stream,
                                &DaemonResponse::Error {
                                    message: "当前系统用户无权调用 NexusWAN 特权守护服务".into(),
                                },
                            )
                            .await;
                            continue;
                        }

                        let Ok(permit) = Arc::clone(&client_sem).try_acquire_owned() else {
                            warn!("Dropped excess concurrent IPC socket connection");
                            continue;
                        };
                        let mgr = Arc::clone(&manager);
                        let hl = Arc::clone(&headless);
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_stream(stream, mgr, hl, None).await;
                        });
                    }
                    Err(err) => {
                        error!(error = %err, "UnixListener accept error");
                    }
                }
            }
        }
    }

    let _ = std::fs::remove_file(UNIX_SOCKET_PATH);
    Ok(())
}

#[cfg(windows)]
pub async fn serve_ipc(
    manager: Arc<TunnelManager>,
    headless: Arc<HeadlessController>,
    _authorized_uid: Option<u32>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> ClientResult<()> {
    use nexuswan_core::ipc::{WINDOWS_LOOPBACK_ADDR, WINDOWS_SECRET_PATH};
    use tokio::net::TcpListener;

    let secret_path = std::path::Path::new(WINDOWS_SECRET_PATH);
    if let Some(parent) = secret_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let secret = if let Ok(existing) = std::fs::read_to_string(secret_path) {
        let trimmed = existing.trim().to_string();
        if trimmed.len() >= 32 {
            trimmed
        } else {
            generate_hex_secret()
        }
    } else {
        generate_hex_secret()
    };
    std::fs::write(secret_path, &secret)?;
    // Harden Windows ACL on ipc.secret using locale-independent well-known SIDs:
    // SYSTEM (S-1-5-18): Full, Administrators (S-1-5-32-544): Full, Authenticated Users (S-1-5-11): Read
    // (blocks Guest, Anonymous, and Low-Integrity / AppContainer sandboxes).
    let _ = std::process::Command::new("icacls")
        .args([
            WINDOWS_SECRET_PATH,
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(F)",
            "*S-1-5-32-544:(F)",
            "*S-1-5-11:(R)",
        ])
        .output();
    let shared_secret = Arc::new(secret);
    let client_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CLIENTS));

    let listener = TcpListener::bind(WINDOWS_LOOPBACK_ADDR).await?;
    info!(
        addr = WINDOWS_LOOPBACK_ADDR,
        "NexusWAN privileged IPC server listening on authenticated loopback"
    );

    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let Ok(permit) = Arc::clone(&client_sem).try_acquire_owned() else {
                            continue;
                        };
                        let mgr = Arc::clone(&manager);
                        let hl = Arc::clone(&headless);
                        let sec = Arc::clone(&shared_secret);
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_stream(stream, mgr, hl, Some(sec)).await;
                        });
                    }
                    Err(err) => {
                        error!(error = %err, "TcpListener accept error");
                    }
                }
            }
        }
    }

    Ok(())
}

#[cfg(windows)]
fn generate_hex_secret() -> String {
    use rand::RngCore;
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    raw.iter().map(|b| format!("{b:02x}")).collect()
}
