use std::net::IpAddr;
use std::time::Duration;

use reqwest::Client;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{ClientError, ClientResult};
use crate::mesh_types::{
    default_driver_type, default_isolation_mode, default_keepalive, default_mtu,
    is_tailscale_mesh_driver, CompiledFirewallRuleSpec, DerpRelaySpec, MeshPeerSpec,
    PublicTunnelSpec,
};

const MAX_API_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct ApiEnvelope<T> {
    pub success: bool,
    pub data: Option<T>,
    pub error: Option<ApiErrorPayload>,
}

#[derive(Debug, Deserialize)]
struct ApiErrorPayload {
    pub code: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelInterfaceConfig {
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub dns: Vec<String>,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelGatewayConfig {
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub preshared_key: Option<String>,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    #[serde(default = "default_keepalive")]
    pub persistent_keepalive: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientTunnelConfig {
    pub config_version: i32,
    #[serde(default)]
    pub topology_hash: String,
    pub network_id: String,
    pub network_name: String,
    #[serde(default = "default_driver_type")]
    pub driver_type: String,
    #[serde(default = "default_isolation_mode")]
    pub isolation_mode: String,
    #[serde(default)]
    pub routed_subnets: Vec<String>,
    pub interface: TunnelInterfaceConfig,
    pub gateway: TunnelGatewayConfig,
    #[serde(default)]
    pub derp_relay: Option<DerpRelaySpec>,
    #[serde(default)]
    pub mesh_peers: Vec<MeshPeerSpec>,
    #[serde(default)]
    pub firewall_rules: Vec<CompiledFirewallRuleSpec>,
}

impl ClientTunnelConfig {
    pub fn to_public_tunnel_spec(&self) -> PublicTunnelSpec {
        PublicTunnelSpec {
            network_id: self.network_id.clone(),
            network_name: self.network_name.clone(),
            driver_type: if self.driver_type.trim().is_empty() {
                "wireguard".to_string()
            } else {
                self.driver_type.clone()
            },
            config_version: self.config_version,
            topology_hash: self.topology_hash.clone(),
            isolation_mode: if self.isolation_mode.trim().is_empty() {
                "mesh".to_string()
            } else {
                self.isolation_mode.clone()
            },
            addresses: self.interface.addresses.clone(),
            dns: self.interface.dns.clone(),
            mtu: if self.interface.mtu >= 1280 {
                self.interface.mtu
            } else {
                1420
            },
            server_public_key: self.gateway.public_key.clone(),
            preshared_key: self.gateway.preshared_key.clone(),
            endpoint: self.gateway.endpoint.clone(),
            allowed_ips: self.gateway.allowed_ips.clone(),
            routed_subnets: self.routed_subnets.clone(),
            persistent_keepalive: if self.gateway.persistent_keepalive > 0 {
                self.gateway.persistent_keepalive
            } else {
                25
            },
            derp_relay: self.derp_relay.clone(),
            mesh_peers: self.mesh_peers.clone(),
            firewall_rules: self.firewall_rules.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClientQuotaSnapshot {
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub rate_up_kbps: i64,
    #[serde(default)]
    pub rate_down_kbps: i64,
    #[serde(default)]
    pub traffic_used_bytes: i64,
    #[serde(default)]
    pub traffic_limit_bytes: i64,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanPeerEntry {
    pub peer_id: String,
    pub name: String,
    pub assigned_ip_v4: String,
    #[serde(default)]
    pub device_os: String,
    #[serde(default)]
    pub online: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientEnrollResult {
    pub peer_id: String,
    pub device_token: String,
    pub sync_interval_sec: u64,
    pub config: ClientTunnelConfig,
    pub quota_snapshot: ClientQuotaSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientSyncResult {
    pub up_to_date: bool,
    pub config_version: i32,
    #[serde(default)]
    pub topology_hash: String,
    pub config: Option<ClientTunnelConfig>,
    pub quota_snapshot: ClientQuotaSnapshot,
    #[serde(default)]
    pub lan_peers: Vec<LanPeerEntry>,
}

#[derive(Debug, Clone, Default)]
pub struct ClientSyncTelemetry {
    pub topology_hash: Option<String>,
    pub disco_key: Option<String>,
    pub endpoints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSummary {
    pub id: String,
    pub name: String,
    pub driver_type: String,
    pub cidr_v4: String,
    pub public_endpoint: String,
    pub status: String,
    #[serde(default)]
    pub peer_count: i64,
    #[serde(default)]
    pub online_peer_count: i64,
}

#[derive(Debug, Clone)]
pub enum LoginOutcome {
    Authenticated(String),
    MfaRequired { mfa_ticket: String },
}

#[derive(Debug, Deserialize)]
struct LoginAttemptResponse {
    #[serde(default)]
    pub mfa_required: bool,
    #[serde(default)]
    pub mfa_ticket: String,
    #[serde(default)]
    pub access_token: String,
}

#[derive(Debug, Deserialize)]
struct LoginTokensResponse {
    pub access_token: String,
}

/// Detects local `(device_name, device_os)` consistently across GUI, Daemon, and CLI.
pub fn detect_host_identity() -> (String, String) {
    let device_name = hostname::get()
        .ok()
        .and_then(|h| {
            let s = h.to_string_lossy().trim().to_string();
            if s.is_empty() { None } else { Some(s) }
        })
        .unwrap_or_else(|| "nexuswan-node".to_string());

    let device_os = if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    }
    .to_string();

    (device_name, device_os)
}

fn should_default_to_http(raw_host_port: &str) -> bool {
    let authority = raw_host_port.split('/').next().unwrap_or("");
    let (host_only, port_opt) = if let Some(rest) = authority.strip_prefix('[') {
        let (h, tail) = rest.split_once(']').unwrap_or((rest, ""));
        let p = tail
            .strip_prefix(':')
            .and_then(|s| s.parse::<u16>().ok());
        (h.trim(), p)
    } else if authority.matches(':').count() > 1 {
        (authority.trim(), None)
    } else if let Some((h, p_str)) = authority.split_once(':') {
        (h.trim(), p_str.trim().parse::<u16>().ok())
    } else {
        (authority.trim(), None)
    };

    if port_opt == Some(443) {
        return false;
    }
    if matches!(port_opt, Some(80 | 8080 | 8090)) {
        return true;
    }

    let lower = host_only.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") || lower.ends_with(".local") {
        return true;
    }

    // Bare IPv4 / IPv6 literals (e.g. `192.168.100.104:8090`, `119.23.249.87:8090`) default to `http://`
    // unless port 443 was explicitly requested, matching standard self-hosted VPS deployments.
    host_only.parse::<IpAddr>().is_ok()
}

/// Normalizes a control-plane base URL:
/// - Localhost and bare IPv4/IPv6 literals (`192.168.100.104:8090`, `119.23.249.87:8090`) default to `http://` (unless `:443`).
/// - Domain names (`nw.example.com`) default to `https://` (unless `:80`/`:8080`/`:8090`).
pub fn normalize_server_url(raw: &str) -> ClientResult<String> {
    let mut trimmed = raw.trim().trim_end_matches('/').to_string();
    if trimmed.is_empty() {
        return Err(ClientError::InvalidConfig("控制端地址不能为空".into()));
    }
    if !trimmed.contains("://") {
        let scheme = if should_default_to_http(&trimmed) {
            "http"
        } else {
            "https"
        };
        trimmed = format!("{scheme}://{trimmed}");
    }
    let mut parsed = Url::parse(&trimmed)
        .map_err(|e| ClientError::InvalidConfig(format!("无效的控制端 URL ({trimmed}): {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ClientError::InvalidConfig(
            "控制端 URL 不允许内嵌账号或密码".into(),
        ));
    }
    parsed.set_query(None);
    parsed.set_fragment(None);
    match parsed.scheme() {
        "http" | "https" => Ok(parsed.as_str().trim_end_matches('/').to_string()),
        other => Err(ClientError::InvalidConfig(format!(
            "控制端 URL 仅支持 http/https 协议 (当前: {other})"
        ))),
    }
}

/// Parses `nexuswan://enroll?server=...&token=...`, `https://...?token=...`, or bare `nxwe_...` token.
pub fn parse_enroll_input(
    raw_input: &str,
    fallback_server: Option<&str>,
) -> ClientResult<(String, String)> {
    let text = raw_input.trim();
    if text.is_empty() {
        return Err(ClientError::InvalidConfig("接入链接或接入码不能为空".into()));
    }

    if text.len() > 11 && text[..11].eq_ignore_ascii_case("nexuswan://") {
        let http_equiv = format!("http://nexuswan.local/{}", &text[11..]);
        let parsed = Url::parse(&http_equiv)
            .map_err(|e| ClientError::InvalidConfig(format!("解析 nexuswan:// 链接失败: {e}")))?;
        let mut server_param = None;
        let mut token_param = None;
        for (k, v) in parsed.query_pairs() {
            if k == "server" && !v.trim().is_empty() {
                server_param = Some(v.into_owned());
            } else if k == "token" && !v.trim().is_empty() {
                token_param = Some(v.into_owned());
            }
        }
        let srv_raw = server_param
            .as_deref()
            .or(fallback_server)
            .ok_or_else(|| ClientError::InvalidConfig("接入链接中缺少 server 参数，请通过 --server 指定".into()))?;
        let token = token_param
            .ok_or_else(|| ClientError::InvalidConfig("接入链接中缺少 token 参数".into()))?;
        return Ok((normalize_server_url(srv_raw)?, token));
    }

    if text.starts_with("http://") || text.starts_with("https://") {
        if let Ok(parsed) = Url::parse(text) {
            let mut token_param = None;
            let mut server_param = None;
            for (k, v) in parsed.query_pairs() {
                if k == "token" && !v.trim().is_empty() {
                    token_param = Some(v.into_owned());
                } else if k == "server" && !v.trim().is_empty() {
                    server_param = Some(v.into_owned());
                }
            }
            if let Some(tok) = token_param {
                let origin = format!(
                    "{}://{}{}",
                    parsed.scheme(),
                    parsed.host_str().unwrap_or(""),
                    parsed.port().map(|p| format!(":{p}")).unwrap_or_default()
                );
                let srv = server_param.unwrap_or(origin);
                return Ok((normalize_server_url(&srv)?, tok));
            }
        }
    }

    let srv_raw = fallback_server.ok_or_else(|| {
        ClientError::InvalidConfig(
            "使用纯接入码时需通过 --server 指定控制端地址 (例如 --server http://192.168.100.104:8090)".into(),
        )
    })?;
    Ok((normalize_server_url(srv_raw)?, text.to_string()))
}

/// Typed asynchronous HTTP client for NexusWAN Control Plane endpoints.
pub struct ControlPlaneClient {
    base_url: String,
    http: Client,
}

impl ControlPlaneClient {
    pub fn new(server_url: &str) -> ClientResult<Self> {
        let base_url = normalize_server_url(server_url)?;
        let http = Client::builder()
            .timeout(Duration::from_secs(12))
            .connect_timeout(Duration::from_secs(5))
            .user_agent(concat!("NexusWAN-Client/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| ClientError::ApiError(format!("初始化 HTTP 客户端失败: {e}")))?;
        Ok(Self { base_url, http })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    async fn parse_envelope<T: DeserializeOwned>(mut resp: reqwest::Response) -> ClientResult<T> {
        let status = resp.status();
        if let Some(len) = resp.content_length() {
            if len > MAX_API_RESPONSE_BYTES as u64 {
                return Err(ClientError::ApiError("服务端响应体积超出安全上限".into()));
            }
        }
        let mut body_bytes = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| ClientError::ApiError(format!("读取服务端响应失败: {e}")))?
        {
            if body_bytes.len().saturating_add(chunk.len()) > MAX_API_RESPONSE_BYTES {
                return Err(ClientError::ApiError("服务端响应体积超出安全上限".into()));
            }
            body_bytes.extend_from_slice(&chunk);
        }

        let env: ApiEnvelope<T> = serde_json::from_slice(&body_bytes).map_err(|_| {
            ClientError::ApiError(format!(
                "服务端返回非 JSON 响应 (HTTP {})",
                status.as_u16()
            ))
        })?;

        if !status.is_success() || !env.success {
            let msg = env
                .error
                .and_then(|e| e.message.or(e.code))
                .unwrap_or_else(|| format!("请求失败 (HTTP {})", status.as_u16()));
            return Err(ClientError::ApiError(msg));
        }

        env.data
            .ok_or_else(|| ClientError::ApiError("服务端返回数据为空".into()))
    }

    pub async fn enroll_with_token(
        &self,
        enroll_token: &str,
        device_name: &str,
        device_os: &str,
        public_key: &str,
    ) -> ClientResult<ClientEnrollResult> {
        let url = format!("{}/api/v1/client/enroll", self.base_url);
        let resp = self
            .http
            .post(url)
            .json(&serde_json::json!({
                "enroll_token": enroll_token,
                "device_name": device_name,
                "device_os": device_os,
                "public_key": public_key,
            }))
            .send()
            .await
            .map_err(|e| ClientError::ApiError(format!("连接控制端失败: {e}")))?;
        Self::parse_envelope(resp).await
    }

    pub async fn login(
        &self,
        username: &str,
        password: &str,
        mfa_code: Option<&str>,
    ) -> ClientResult<LoginOutcome> {
        let url = format!("{}/api/v1/auth/login", self.base_url);
        let mut payload = serde_json::json!({
            "username": username,
            "password": password,
        });
        if let Some(code) = mfa_code.map(str::trim).filter(|s| !s.is_empty()) {
            payload["mfa_code"] = serde_json::Value::String(code.to_string());
        }
        let resp = self
            .http
            .post(url)
            .json(&payload)
            .send()
            .await
            .map_err(|e| ClientError::ApiError(format!("登录请求失败: {e}")))?;
        let attempt: LoginAttemptResponse = Self::parse_envelope(resp).await?;
        if attempt.mfa_required {
            return Ok(LoginOutcome::MfaRequired {
                mfa_ticket: attempt.mfa_ticket,
            });
        }
        if attempt.access_token.is_empty() {
            return Err(ClientError::ApiError("服务端未返回有效访问令牌".into()));
        }
        Ok(LoginOutcome::Authenticated(attempt.access_token))
    }

    pub async fn verify_login_mfa(&self, mfa_ticket: &str, code: &str) -> ClientResult<String> {
        let url = format!("{}/api/v1/auth/login/mfa", self.base_url);
        let resp = self
            .http
            .post(url)
            .json(&serde_json::json!({
                "mfa_ticket": mfa_ticket.trim(),
                "code": code.trim(),
            }))
            .send()
            .await
            .map_err(|e| ClientError::ApiError(format!("两步验证请求失败: {e}")))?;
        let tokens: LoginTokensResponse = Self::parse_envelope(resp).await?;
        Ok(tokens.access_token)
    }

    pub async fn list_active_networks(&self, access_token: &str) -> ClientResult<Vec<NetworkSummary>> {
        let url = format!("{}/api/v1/networks", self.base_url);
        let resp = self
            .http
            .get(url)
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|e| ClientError::ApiError(format!("拉取专网列表失败: {e}")))?;
        let all: Vec<NetworkSummary> = Self::parse_envelope(resp).await?;
        Ok(all
            .into_iter()
            .filter(|n| {
                (n.driver_type.eq_ignore_ascii_case("wireguard")
                    || is_tailscale_mesh_driver(&n.driver_type))
                    && n.status == "active"
            })
            .collect())
    }

    pub async fn register_by_login(
        &self,
        access_token: &str,
        network_id: &str,
        device_name: &str,
        device_os: &str,
        public_key: &str,
    ) -> ClientResult<ClientEnrollResult> {
        let clean_net_id = network_id.trim();
        if clean_net_id.is_empty()
            || !clean_net_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(ClientError::InvalidConfig("无效的专网 ID".into()));
        }
        let mut parsed = Url::parse(&self.base_url)
            .map_err(|e| ClientError::InvalidConfig(format!("构建注册 URL 失败: {e}")))?;
        parsed
            .path_segments_mut()
            .map_err(|_| ClientError::InvalidConfig("无效的控制端基础 URL".into()))?
            .extend(["api", "v1", "client", "networks", clean_net_id, "register"]);
        let resp = self
            .http
            .post(parsed)
            .bearer_auth(access_token)
            .json(&serde_json::json!({
                "device_name": device_name,
                "device_os": device_os,
                "public_key": public_key,
            }))
            .send()
            .await
            .map_err(|e| ClientError::ApiError(format!("注册设备请求失败: {e}")))?;
        Self::parse_envelope(resp).await
    }

    pub async fn sync_tunnel(
        &self,
        device_token: &str,
        current_version: i32,
        tunnel_active: Option<bool>,
    ) -> ClientResult<ClientSyncResult> {
        self.sync_tunnel_with_telemetry(device_token, current_version, tunnel_active, None)
            .await
    }

    pub async fn sync_tunnel_with_telemetry(
        &self,
        device_token: &str,
        current_version: i32,
        tunnel_active: Option<bool>,
        telemetry: Option<&ClientSyncTelemetry>,
    ) -> ClientResult<ClientSyncResult> {
        let mut parsed = Url::parse(&format!("{}/api/v1/client/tunnel/sync", self.base_url))
            .map_err(|e| ClientError::InvalidConfig(format!("构建同步 URL 失败: {e}")))?;
        {
            let mut qp = parsed.query_pairs_mut();
            qp.append_pair("current_version", &current_version.to_string());
            if let Some(active) = tunnel_active {
                qp.append_pair("tunnel_active", if active { "true" } else { "false" });
            }
            if let Some(meta) = telemetry {
                if let Some(th) = meta.topology_hash.as_deref().filter(|s| !s.is_empty()) {
                    qp.append_pair("topology_hash", th);
                }
                if let Some(dk) = meta.disco_key.as_deref().filter(|s| !s.is_empty()) {
                    qp.append_pair("disco_key", dk);
                }
                if !meta.endpoints.is_empty() {
                    qp.append_pair("endpoints", &meta.endpoints.join(","));
                }
            }
        }
        let resp = self
            .http
            .get(parsed)
            .header("X-Device-Token", device_token)
            .send()
            .await
            .map_err(|e| ClientError::ApiError(format!("同步控制端状态失败: {e}")))?;
        Self::parse_envelope(resp).await
    }

    pub async fn report_disconnect(&self, device_token: &str) -> ClientResult<()> {
        let url = format!("{}/api/v1/client/tunnel/disconnect", self.base_url);
        let resp = self
            .http
            .post(url)
            .timeout(Duration::from_millis(2500))
            .header("X-Device-Token", device_token)
            .json(&serde_json::json!({}))
            .send()
            .await
            .map_err(|e| ClientError::ApiError(format!("上报离线状态失败: {e}")))?;
        let _: serde_json::Value = Self::parse_envelope(resp).await?;
        Ok(())
    }

    pub async fn redeem_code(&self, access_token: &str, code: &str) -> ClientResult<()> {
        let url = format!("{}/api/v1/me/redeem", self.base_url);
        let resp = self
            .http
            .post(url)
            .bearer_auth(access_token)
            .json(&serde_json::json!({ "code": code.trim() }))
            .send()
            .await
            .map_err(|e| ClientError::ApiError(format!("核销兑换码请求失败: {e}")))?;
        let _: serde_json::Value = Self::parse_envelope(resp).await?;
        Ok(())
    }
}
