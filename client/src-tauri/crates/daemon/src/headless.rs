use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::sync::{watch, Mutex};
use tracing::{info, warn};

use nexuswan_core::control_api::{
    detect_host_identity, parse_enroll_input, ClientEnrollResult, ClientQuotaSnapshot,
    ClientSyncTelemetry, ClientTunnelConfig, ControlPlaneClient, LanPeerEntry,
};
use nexuswan_core::crypto::{generate_wireguard_keypair, LocalVault};
use nexuswan_core::error::{ClientError, ClientResult};
use nexuswan_core::ipc::{
    CliJoinLoginInput, CliJoinTokenInput, CliStateSnapshot, DaemonTunnelSpec, HeadlessProfileView,
};

use crate::wg_engine::TunnelManager;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredHeadlessProfile {
    pub profile_id: String,
    pub server_url: String,
    pub device_name: String,
    pub device_os: String,
    pub peer_id: String,
    pub public_key: String,
    /// Encrypted via `LocalVault::seal_with_aad(private_key, &profile_id)`
    pub private_key_enc: String,
    /// Encrypted via `LocalVault::seal_with_aad(device_token, &profile_id)`
    pub device_token_enc: String,
    pub sync_interval_sec: u64,
    pub auto_connect: bool,
    pub config: ClientTunnelConfig,
    pub quota_snapshot: ClientQuotaSnapshot,
    #[serde(default)]
    pub lan_peers: Vec<LanPeerEntry>,
    #[serde(default)]
    pub last_synced_epoch_sec: u64,
}

impl StoredHeadlessProfile {
    fn to_view(&self) -> HeadlessProfileView {
        HeadlessProfileView {
            profile_id: self.profile_id.clone(),
            server_url: self.server_url.clone(),
            device_name: self.device_name.clone(),
            peer_id: self.peer_id.clone(),
            public_key: self.public_key.clone(),
            sync_interval_sec: self.sync_interval_sec,
            auto_connect: self.auto_connect,
            config: self.config.clone(),
            quota_snapshot: self.quota_snapshot.clone(),
            lan_peers: self.lan_peers.clone(),
            last_synced_epoch_sec: self.last_synced_epoch_sec,
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct HeadlessDiskState {
    pub active_profile_id: Option<String>,
    #[serde(default)]
    pub profiles: Vec<StoredHeadlessProfile>,
}

/// Manages autonomous headless profiles, encrypted at-rest credentials, boot auto-connect,
/// and 60-second background control-plane hot-sync for servers without a GUI desktop.
pub struct HeadlessController {
    manager: Arc<TunnelManager>,
    state_file: PathBuf,
    vault: LocalVault,
    state: Mutex<HeadlessDiskState>,
}

impl HeadlessController {
    pub fn new(manager: Arc<TunnelManager>) -> ClientResult<Self> {
        let dir = resolve_state_dir();
        std::fs::create_dir_all(&dir)?;
        restrict_dir_perms(&dir);

        let seed_path = dir.join(".vault.seed");
        let seed = load_or_create_seed(&seed_path)?;
        let (host, _) = detect_host_identity();
        let mut composite = Vec::with_capacity(host.len() + seed.len() + 1);
        composite.extend_from_slice(host.as_bytes());
        composite.push(b':');
        composite.extend_from_slice(&seed);

        let state_file = dir.join("headless_profiles.json");
        let initial_state = read_disk_state(&state_file).unwrap_or_default();

        Ok(Self {
            manager,
            state_file,
            vault: LocalVault::new(&composite),
            state: Mutex::new(initial_state),
        })
    }

    /// Cold-start boot restoration: automatically brings up the saved tunnel on OS boot.
    pub async fn restore_on_boot(&self) {
        let candidate = {
            let guard = self.state.lock().await;
            let active_id = guard.active_profile_id.clone();
            active_id.and_then(|id| {
                guard
                    .profiles
                    .iter()
                    .find(|p| p.profile_id == id && p.auto_connect)
                    .cloned()
            })
        };

        let Some(profile) = candidate else {
            return;
        };

        info!(
            profile_id = %profile.profile_id,
            network = %profile.config.network_name,
            "Restoring autonomous headless WireGuard tunnel on daemon boot"
        );

        // Attempt a fast pre-connect full sync to fetch any route/gateway changes made while offline;
        // if network isn't ready yet, proceed with cached config for true cold-start offline autonomy!
        let _ = self.sync_profile_by_id(&profile.profile_id, true).await;

        if let Err(err) = self.connect_stored_profile(&profile.profile_id).await {
            warn!(error = %err, "Boot auto-connect deferred; background sync loop will retry");
        }
    }

    /// Background autonomous control-plane sync loop (ticks every 2s, syncing active profile every 5..10s, or 1.5s after Tailscale mesh startup).
    pub async fn run_background_sync_loop(self: Arc<Self>, mut shutdown_rx: watch::Receiver<bool>) {
        let mut ticker = tokio::time::interval(Duration::from_secs(2));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    let live_status = self.manager.status().await;
                    let due_profile_id = {
                        let guard = self.state.lock().await;
                        // Skip headless polling while a desktop GUI profile owns the active tunnel
                        if live_status.connected
                            && live_status.active_profile_id != guard.active_profile_id
                        {
                            None
                        } else {
                            let now = now_epoch_sec();
                            guard.active_profile_id.as_ref().and_then(|id| {
                                guard.profiles.iter().find(|p| &p.profile_id == id).and_then(|p| {
                                    let interval = p.sync_interval_sec.clamp(5, 10);
                                    if now >= p.last_synced_epoch_sec
                                        && now.saturating_sub(p.last_synced_epoch_sec) >= interval
                                    {
                                        Some(p.profile_id.clone())
                                    } else {
                                        None
                                    }
                                })
                            })
                        }
                    };

                    if let Some(pid) = due_profile_id {
                        if let Err(err) = self.sync_profile_by_id(&pid, false).await {
                            let err_msg = err.to_string();
                            let is_revoked = err_msg.contains("凭证已失效")
                                || err_msg.contains("已被管理员吊销");
                            {
                                let mut guard = self.state.lock().await;
                                if let Some(p) = guard.profiles.iter_mut().find(|p| p.profile_id == pid) {
                                    if is_revoked {
                                        p.auto_connect = false;
                                        p.last_synced_epoch_sec = now_epoch_sec().saturating_add(300);
                                        let _ = self.persist_locked(&guard);
                                    } else {
                                        p.last_synced_epoch_sec = now_epoch_sec().saturating_add(20);
                                    }
                                }
                            }
                            warn!(profile_id = %pid, error = %err, "Background headless sync warning");
                        }
                    }
                }
            }
        }
    }

    pub async fn snapshot(&self) -> CliStateSnapshot {
        let daemon = self.manager.status().await;
        let metrics = self.manager.metrics().await;
        let guard = self.state.lock().await;
        CliStateSnapshot {
            daemon,
            metrics,
            active_profile_id: guard.active_profile_id.clone(),
            profiles: guard.profiles.iter().map(|p| p.to_view()).collect(),
        }
    }

    pub async fn join_with_token(&self, input: CliJoinTokenInput) -> ClientResult<CliStateSnapshot> {
        let (server_url, enroll_token) =
            parse_enroll_input(&input.enroll_input, input.server_url.as_deref())?;
        let (default_host, device_os) = detect_host_identity();
        let device_name = input
            .device_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&default_host)
            .to_string();

        let (priv_b64, pub_b64) = generate_wireguard_keypair();
        let client = ControlPlaneClient::new(&server_url)?;
        let enroll_res = client
            .enroll_with_token(&enroll_token, &device_name, &device_os, &pub_b64)
            .await?;

        self.finalize_enrollment(
            server_url,
            device_name,
            device_os,
            priv_b64,
            pub_b64,
            enroll_res,
            input.auto_connect,
        )
        .await
    }

    pub async fn join_with_login(&self, input: CliJoinLoginInput) -> ClientResult<CliStateSnapshot> {
        let (default_host, device_os) = detect_host_identity();
        let device_name = input
            .device_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&default_host)
            .to_string();

        let (priv_b64, pub_b64) = generate_wireguard_keypair();
        let client = ControlPlaneClient::new(&input.server_url)?;
        let normalized_url = client.base_url().to_string();
        let enroll_res = client
            .register_by_login(
                &input.access_token,
                &input.network_id,
                &device_name,
                &device_os,
                &pub_b64,
            )
            .await?;

        self.finalize_enrollment(
            normalized_url,
            device_name,
            device_os,
            priv_b64,
            pub_b64,
            enroll_res,
            input.auto_connect,
        )
        .await
    }

    pub async fn bring_up(&self, selector: Option<String>) -> ClientResult<CliStateSnapshot> {
        let target_id = {
            let mut guard = self.state.lock().await;
            let resolved = resolve_profile_id(&guard, selector.as_deref())?;
            if let Some(p) = guard.profiles.iter_mut().find(|p| p.profile_id == resolved) {
                p.auto_connect = true;
            }
            guard.active_profile_id = Some(resolved.clone());
            self.persist_locked(&guard)?;
            resolved
        };

        let _ = self.sync_profile_by_id(&target_id, true).await;
        self.connect_stored_profile(&target_id).await?;
        Ok(self.snapshot().await)
    }

    pub async fn bring_down(&self) -> ClientResult<CliStateSnapshot> {
        let disconnect_creds = {
            let mut guard = self.state.lock().await;
            let mut creds = None;
            if let Some(active_id) = guard.active_profile_id.clone() {
                if let Some(p) = guard.profiles.iter_mut().find(|p| p.profile_id == active_id) {
                    p.auto_connect = false;
                    if let Ok(tok) = self.vault.open_with_aad(&p.device_token_enc, &p.profile_id) {
                        creds = Some((p.server_url.clone(), tok));
                    }
                }
                self.persist_locked(&guard)?;
            }
            creds
        };
        self.manager.disconnect().await?;
        if let Some((srv, tok)) = disconnect_creds {
            if let Ok(api) = ControlPlaneClient::new(&srv) {
                let _ = api.report_disconnect(&tok).await;
            }
        }
        Ok(self.snapshot().await)
    }

    /// Best-effort control-plane offline report called after local tunnel teardown on daemon shutdown.
    pub async fn report_active_disconnect_best_effort(&self) {
        let creds = {
            let guard = self.state.lock().await;
            guard.active_profile_id.as_ref().and_then(|active_id| {
                guard
                    .profiles
                    .iter()
                    .find(|p| &p.profile_id == active_id)
                    .and_then(|p| {
                        self.vault
                            .open_with_aad(&p.device_token_enc, &p.profile_id)
                            .ok()
                            .map(|tok| (p.server_url.clone(), tok))
                    })
            })
        };
        if let Some((srv, tok)) = creds {
            if let Ok(api) = ControlPlaneClient::new(&srv) {
                let _ = api.report_disconnect(&tok).await;
            }
        }
    }

    pub async fn sync_active_now(&self) -> ClientResult<CliStateSnapshot> {
        let target_id = {
            let guard = self.state.lock().await;
            resolve_profile_id(&guard, None)?
        };
        self.sync_profile_by_id(&target_id, true).await?;
        Ok(self.snapshot().await)
    }

    pub async fn leave_profile(&self, selector: Option<String>) -> ClientResult<CliStateSnapshot> {
        let (removed_id, disconnect_creds) = {
            let mut guard = self.state.lock().await;
            let target_id = resolve_profile_id(&guard, selector.as_deref())?;
            let creds = guard
                .profiles
                .iter()
                .find(|p| p.profile_id == target_id)
                .and_then(|p| {
                    self.vault
                        .open_with_aad(&p.device_token_enc, &p.profile_id)
                        .ok()
                        .map(|tok| (p.server_url.clone(), tok))
                });
            guard.profiles.retain(|p| p.profile_id != target_id);
            if guard.active_profile_id.as_deref() == Some(target_id.as_str()) {
                guard.active_profile_id = guard.profiles.first().map(|p| p.profile_id.clone());
            }
            self.persist_locked(&guard)?;
            (target_id, creds)
        };

        let status = self.manager.status().await;
        if status.connected && status.active_profile_id.as_deref() == Some(removed_id.as_str()) {
            self.manager.disconnect().await?;
            if let Some((srv, tok)) = disconnect_creds {
                if let Ok(api) = ControlPlaneClient::new(&srv) {
                    let _ = api.report_disconnect(&tok).await;
                }
            }
        }

        Ok(self.snapshot().await)
    }

    async fn finalize_enrollment(
        &self,
        server_url: String,
        device_name: String,
        device_os: String,
        priv_b64: String,
        pub_b64: String,
        enroll_res: ClientEnrollResult,
        auto_connect: bool,
    ) -> ClientResult<CliStateSnapshot> {
        let mut rand_suffix = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut rand_suffix);
        let profile_id = format!(
            "cli_{}_{}",
            now_epoch_sec(),
            rand_suffix.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );

        let priv_enc = self.vault.seal_with_aad(&priv_b64, &profile_id)?;
        let tok_enc = self
            .vault
            .seal_with_aad(&enroll_res.device_token, &profile_id)?;

        // Fetch initial LAN peer directory immediately
        let mut lan_peers = Vec::new();
        let mut latest_config = enroll_res.config;
        let mut latest_quota = enroll_res.quota_snapshot;
        if let Ok(client) = ControlPlaneClient::new(&server_url) {
            if let Ok(sync_res) = client
                .sync_tunnel(&enroll_res.device_token, latest_config.config_version, None)
                .await
            {
                lan_peers = sync_res.lan_peers;
                latest_quota = sync_res.quota_snapshot;
                if let Some(cfg) = sync_res.config {
                    latest_config = cfg;
                }
            }
        }

        let stored = StoredHeadlessProfile {
            profile_id: profile_id.clone(),
            server_url,
            device_name,
            device_os,
            peer_id: enroll_res.peer_id,
            public_key: pub_b64,
            private_key_enc: priv_enc,
            device_token_enc: tok_enc,
            sync_interval_sec: enroll_res.sync_interval_sec.clamp(5, 10),
            auto_connect,
            config: latest_config,
            quota_snapshot: latest_quota,
            lan_peers,
            last_synced_epoch_sec: now_epoch_sec(),
        };

        {
            let mut guard = self.state.lock().await;
            // Replace previous profile for the exact same network_id + server_url if re-enrolling
            guard.profiles.retain(|p| {
                !(p.server_url == stored.server_url
                    && p.config.network_id == stored.config.network_id)
            });
            guard.profiles.insert(0, stored);
            if auto_connect || guard.active_profile_id.is_none() {
                guard.active_profile_id = Some(profile_id.clone());
            }
            self.persist_locked(&guard)?;
        }

        if auto_connect {
            self.connect_stored_profile(&profile_id).await?;
        }

        Ok(self.snapshot().await)
    }

    async fn connect_stored_profile(&self, profile_id: &str) -> ClientResult<()> {
        let (priv_key, public_spec, quota_status) = {
            let guard = self.state.lock().await;
            let p = guard
                .profiles
                .iter()
                .find(|p| p.profile_id == profile_id)
                .ok_or_else(|| ClientError::InvalidConfig("未找到指定的专网配置".into()))?;
            let priv_key = self.vault.open_with_aad(&p.private_key_enc, &p.profile_id)?;
            (
                priv_key,
                p.config.to_public_tunnel_spec(),
                p.quota_snapshot.status.clone(),
            )
        };

        if !quota_status.is_empty() && quota_status != "active" {
            return Err(ClientError::TunnelError(format!(
                "当前账号/设备状态受限 ({quota_status})，请先续期配额或联系管理员"
            )));
        }

        let is_mesh = public_spec.is_tailscale_mesh();
        self.manager
            .connect(DaemonTunnelSpec {
                profile_id: profile_id.to_string(),
                private_key: priv_key,
                public: public_spec,
            })
            .await?;

        if is_mesh {
            // Schedule an immediate follow-up sync on the next 2s background tick once STUN response arrives
            let mut guard = self.state.lock().await;
            if let Some(p) = guard.profiles.iter_mut().find(|p| p.profile_id == profile_id) {
                p.last_synced_epoch_sec = 0;
            }
        }
        Ok(())
    }

    async fn sync_profile_by_id(&self, profile_id: &str, force_refresh: bool) -> ClientResult<()> {
        let (server_url, device_token, current_ver, current_topo_hash, is_mesh_profile, auto_connect) = {
            let guard = self.state.lock().await;
            let p = guard
                .profiles
                .iter()
                .find(|p| p.profile_id == profile_id)
                .ok_or_else(|| ClientError::InvalidConfig("未找到待同步的专网配置".into()))?;
            let tok = self
                .vault
                .open_with_aad(&p.device_token_enc, &p.profile_id)?;
            let is_mesh = p.config.driver_type.eq_ignore_ascii_case("headscale")
                || p.config.driver_type.eq_ignore_ascii_case("tailscale");
            (
                p.server_url.clone(),
                tok,
                if force_refresh { 0 } else { p.config.config_version },
                if force_refresh {
                    String::new()
                } else {
                    p.config.topology_hash.clone()
                },
                is_mesh,
                p.auto_connect,
            )
        };

        let pre_status = self.manager.status().await;
        let pre_is_connected = pre_status.connected
            && pre_status.active_profile_id.as_deref() == Some(profile_id);
        let report_active = if force_refresh && !pre_is_connected {
            None
        } else {
            Some(pre_is_connected)
        };

        let telemetry_opt = if is_mesh_profile && pre_is_connected {
            let live_m = self.manager.metrics().await;
            Some(ClientSyncTelemetry {
                topology_hash: if current_topo_hash.is_empty() {
                    None
                } else {
                    Some(current_topo_hash)
                } ,
                disco_key: live_m.disco_public_key,
                endpoints: live_m.discovered_endpoints,
            })
        } else if is_mesh_profile && !current_topo_hash.is_empty() {
            Some(ClientSyncTelemetry {
                topology_hash: Some(current_topo_hash),
                disco_key: None,
                endpoints: Vec::new(),
            })
        } else {
            None
        };

        let client = ControlPlaneClient::new(&server_url)?;
        let sync_res = client
            .sync_tunnel_with_telemetry(
                &device_token,
                current_ver,
                report_active,
                telemetry_opt.as_ref(),
            )
            .await?;

        let (version_changed, next_spec, private_key, quota_status) = {
            let mut guard = self.state.lock().await;
            let p = guard
                .profiles
                .iter_mut()
                .find(|p| p.profile_id == profile_id)
                .ok_or_else(|| ClientError::InvalidConfig("专网配置已被移除".into()))?;

            let mut changed = false;
            if !sync_res.up_to_date {
                if let Some(mut new_cfg) = sync_res.config {
                    if !p.config.mesh_peers.is_empty() {
                        for mp in &mut new_cfg.mesh_peers {
                            if mp.endpoints.is_empty() {
                                if let Some(prev) = p.config.mesh_peers.iter().find(|old| {
                                    old.peer_id == mp.peer_id && old.public_key == mp.public_key
                                }) {
                                    if !prev.endpoints.is_empty() {
                                        mp.endpoints = prev.endpoints.clone();
                                    }
                                }
                            }
                        }
                    }
                    changed = new_cfg.config_version != p.config.config_version
                        || new_cfg.topology_hash != p.config.topology_hash
                        || new_cfg.routed_subnets != p.config.routed_subnets
                        || new_cfg.gateway.allowed_ips != p.config.gateway.allowed_ips
                        || new_cfg.interface.dns != p.config.interface.dns;
                    p.config = new_cfg;
                }
            }
            p.quota_snapshot = sync_res.quota_snapshot;
            p.lan_peers = sync_res.lan_peers;
            p.last_synced_epoch_sec = now_epoch_sec();

            let spec = p.config.to_public_tunnel_spec();
            let priv_key = self.vault.open_with_aad(&p.private_key_enc, &p.profile_id)?;
            let q_status = p.quota_snapshot.status.clone();
            self.persist_locked(&guard)?;
            (changed, spec, priv_key, q_status)
        };

        let daemon_status = self.manager.status().await;
        let is_this_connected = daemon_status.connected
            && daemon_status.active_profile_id.as_deref() == Some(profile_id);

        if quota_status != "active" {
            if is_this_connected {
                warn!(
                    profile_id = %profile_id,
                    status = %quota_status,
                    "Quota exhausted or expired; suspending headless tunnel"
                );
                let _ = self.manager.disconnect().await;
                let _ = client.report_disconnect(&device_token).await;
            }
            return Ok(());
        }

        if is_this_connected && version_changed {
            self.manager
                .hot_reload(DaemonTunnelSpec {
                    profile_id: profile_id.to_string(),
                    private_key,
                    public: next_spec,
                })
                .await?;
        } else if !daemon_status.connected && auto_connect {
            // Automatic self-healing reconnect once quota is renewed!
            let _ = self
                .manager
                .connect(DaemonTunnelSpec {
                    profile_id: profile_id.to_string(),
                    private_key,
                    public: next_spec,
                })
                .await;
        }

        Ok(())
    }

    fn persist_locked(&self, state: &HeadlessDiskState) -> ClientResult<()> {
        let json = serde_json::to_string_pretty(state)?;
        let tmp = self.state_file.with_extension("json.tmp");
        std::fs::write(&tmp, json)?;
        restrict_file_perms(&tmp);
        std::fs::rename(&tmp, &self.state_file)?;
        restrict_file_perms(&self.state_file);
        Ok(())
    }
}

fn resolve_profile_id(state: &HeadlessDiskState, selector: Option<&str>) -> ClientResult<String> {
    if let Some(sel) = selector.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(found) = state.profiles.iter().find(|p| {
            p.profile_id == sel
                || p.config.network_id == sel
                || p.config.network_name.eq_ignore_ascii_case(sel)
        }) {
            return Ok(found.profile_id.clone());
        }
        return Err(ClientError::InvalidConfig(format!(
            "未找到匹配的已注册专网 ({sel})"
        )));
    }

    if let Some(active) = &state.active_profile_id {
        if state.profiles.iter().any(|p| &p.profile_id == active) {
            return Ok(active.clone());
        }
    }

    state
        .profiles
        .first()
        .map(|p| p.profile_id.clone())
        .ok_or_else(|| {
            ClientError::InvalidConfig(
                "尚未注册任何虚拟专网，请先运行 `sudo nexuswan join <链接或接入码>`".into(),
            )
        })
}

fn resolve_state_dir() -> PathBuf {
    #[cfg(unix)]
    {
        let sys_dir = PathBuf::from("/var/lib/nexuswan");
        if std::fs::create_dir_all(&sys_dir).is_ok() {
            return sys_dir;
        }
        std::env::temp_dir().join("nexuswan-daemon")
    }
    #[cfg(windows)]
    {
        PathBuf::from(r"C:\ProgramData\NexusWAN")
    }
}

fn read_disk_state(path: &Path) -> ClientResult<HeadlessDiskState> {
    if !path.exists() {
        return Ok(HeadlessDiskState::default());
    }
    let raw = std::fs::read_to_string(path)?;
    if raw.trim().is_empty() {
        return Ok(HeadlessDiskState::default());
    }
    Ok(serde_json::from_str(&raw)?)
}

fn load_or_create_seed(path: &Path) -> ClientResult<Vec<u8>> {
    if path.exists() {
        if let Ok(encoded) = std::fs::read_to_string(path) {
            if let Ok(bytes) = BASE64.decode(encoded.trim()) {
                if bytes.len() >= 32 {
                    return Ok(bytes);
                }
            }
        }
    }
    let mut seed = vec![0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    std::fs::write(path, BASE64.encode(&seed))?;
    restrict_file_perms(path);
    Ok(seed)
}

fn restrict_dir_perms(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn restrict_file_perms(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn now_epoch_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
