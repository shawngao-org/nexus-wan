use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use nexuswan_core::crypto::{
    atomic_write_secret_file, generate_wireguard_keypair, load_or_create_vault_seed,
    public_key_from_private, restrict_dir_0700, LocalVault,
};
use nexuswan_core::error::{ClientError, ClientResult};

const APP_DIR_NAME: &str = "io.nexuswan.client";

#[derive(Debug, Default, Serialize, Deserialize)]
struct VaultDiskFile {
    /// Map of `profile_id` -> `nxwv1:<base64_nonce_and_ciphertext>` (bound to `profile_id` via AES-256-GCM AAD).
    entries: BTreeMap<String, String>,
}

/// Manages per-profile Curve25519 private keys encrypted at rest.
/// Private keys remain strictly inside the Tauri Rust process and are NEVER returned to Webview JS.
pub struct KeyVaultStore {
    vault_file_path: PathBuf,
    cipher: LocalVault,
    lock: Mutex<()>,
}

impl KeyVaultStore {
    pub fn new() -> ClientResult<Self> {
        let cfg_base = dirs::config_dir()
            .ok_or_else(|| ClientError::VaultError("无法定位当前用户配置目录".into()))?
            .join(APP_DIR_NAME);
        let data_base = dirs::data_local_dir()
            .unwrap_or_else(|| cfg_base.clone())
            .join(APP_DIR_NAME);

        std::fs::create_dir_all(&cfg_base)?;
        std::fs::create_dir_all(&data_base)?;
        restrict_dir_0700(&cfg_base);
        restrict_dir_0700(&data_base);

        let seed_path = data_base.join(".vault.seed");
        let random_seed = load_or_create_vault_seed(&seed_path)?;

        let host = hostname::get()
            .map(|h| h.to_string_lossy().to_string())
            .unwrap_or_else(|_| "nexuswan-host".to_string());

        Ok(Self {
            vault_file_path: cfg_base.join("keys.vault.json"),
            cipher: LocalVault::with_legacy_host_fallback(&random_seed, Some(&host)),
            lock: Mutex::new(()),
        })
    }

    /// Ensures a Curve25519 keypair exists for `profile_id` and returns ONLY its Base64 `public_key`.
    pub fn ensure_keypair(&self, profile_id: &str) -> ClientResult<String> {
        let pid = profile_id.trim();
        if pid.is_empty() {
            return Err(ClientError::InvalidConfig("profile_id 不能为空".into()));
        }

        let _guard = self
            .lock
            .lock()
            .map_err(|_| ClientError::VaultError("保险库互斥锁异常".into()))?;

        let mut disk = self.read_disk_unlocked()?;
        if let Some(sealed) = disk.entries.get(pid) {
            if let Ok(priv_b64) = self.cipher.open_with_aad(sealed, pid) {
                if let Ok(pub_b64) = public_key_from_private(&priv_b64) {
                    return Ok(pub_b64);
                }
            }
        }

        let (priv_b64, pub_b64) = generate_wireguard_keypair();
        let sealed = self.cipher.seal_with_aad(&priv_b64, pid)?;
        disk.entries.insert(pid.to_string(), sealed);
        self.write_disk_unlocked(&disk)?;

        Ok(pub_b64)
    }

    /// Decrypts the local WireGuard private key for `profile_id` strictly inside Rust memory.
    pub fn load_private_key(&self, profile_id: &str) -> ClientResult<String> {
        let pid = profile_id.trim();
        let _guard = self
            .lock
            .lock()
            .map_err(|_| ClientError::VaultError("保险库互斥锁异常".into()))?;

        let disk = self.read_disk_unlocked()?;
        let sealed = disk.entries.get(pid).ok_or_else(|| {
            ClientError::VaultError(format!("未找到专网配置 ({pid}) 对应的本地设备私钥，请重新注册该专网"))
        })?;
        self.cipher.open_with_aad(sealed, pid)
    }

    /// Removes the stored private key when the user deletes a profile.
    pub fn delete_keypair(&self, profile_id: &str) -> ClientResult<()> {
        let pid = profile_id.trim();
        let _guard = self
            .lock
            .lock()
            .map_err(|_| ClientError::VaultError("保险库互斥锁异常".into()))?;

        let mut disk = self.read_disk_unlocked()?;
        if disk.entries.remove(pid).is_some() {
            self.write_disk_unlocked(&disk)?;
        }
        Ok(())
    }

    fn read_disk_unlocked(&self) -> ClientResult<VaultDiskFile> {
        if !self.vault_file_path.exists() {
            return Ok(VaultDiskFile::default());
        }
        let raw = std::fs::read_to_string(&self.vault_file_path)?;
        if raw.trim().is_empty() {
            return Ok(VaultDiskFile::default());
        }
        let parsed: VaultDiskFile = serde_json::from_str(&raw)?;
        Ok(parsed)
    }

    fn write_disk_unlocked(&self, data: &VaultDiskFile) -> ClientResult<()> {
        let serialized = serde_json::to_string_pretty(data)?;
        atomic_write_secret_file(&self.vault_file_path, serialized.as_bytes())
    }
}
