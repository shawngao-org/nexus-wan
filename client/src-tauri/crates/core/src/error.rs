use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("本地特权网络守护服务 (nexuswan-daemon) 未运行，请先一键启用后台服务")]
    DaemonUnavailable,

    #[error("本地 IPC 鉴权被拒绝: {0}")]
    IpcUnauthorized(String),

    #[error("隧道配置无效: {0}")]
    InvalidConfig(String),

    #[error("本地密钥保险库错误: {0}")]
    VaultError(String),

    #[error("虚拟网卡与路由引擎错误: {0}")]
    TunnelError(String),

    #[error("系统服务提权操作失败: {0}")]
    ServiceInstallFailed(String),

    #[error("控制端接口请求失败: {0}")]
    ApiError(String),

    #[error("I/O 通信异常: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON 编解码异常: {0}")]
    Serialization(#[from] serde_json::Error),
}

pub type ClientResult<T> = Result<T, ClientError>;

/// Structured error payload serialized across Tauri `invoke()` boundaries to React UI.
#[derive(Debug, Clone, Serialize)]
pub struct CommandErrorPayload {
    pub code: &'static str,
    pub message: String,
}

impl From<ClientError> for CommandErrorPayload {
    fn from(err: ClientError) -> Self {
        let code = match &err {
            ClientError::DaemonUnavailable => "DAEMON_UNAVAILABLE",
            ClientError::IpcUnauthorized(_) => "IPC_UNAUTHORIZED",
            ClientError::InvalidConfig(_) => "INVALID_CONFIG",
            ClientError::VaultError(_) => "VAULT_ERROR",
            ClientError::TunnelError(_) => "TUNNEL_ERROR",
            ClientError::ServiceInstallFailed(_) => "SERVICE_INSTALL_FAILED",
            ClientError::ApiError(_) => "API_ERROR",
            ClientError::Io(_) => "IO_ERROR",
            ClientError::Serialization(_) => "SERIALIZATION_ERROR",
        };
        Self {
            code,
            message: err.to_string(),
        }
    }
}
