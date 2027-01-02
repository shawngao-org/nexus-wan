use std::io::Write;
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::error::{ClientError, ClientResult};

const VAULT_PREFIX: &str = "nxwv1:";

/// Constant-time byte slice equality check (immune to early-exit timing side channels).
#[inline]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Generates an RFC 7748 clamped Curve25519 WireGuard keypair in standard 44-char Base64.
pub fn generate_wireguard_keypair() -> (String, String) {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    (
        BASE64.encode(secret.to_bytes()),
        BASE64.encode(public.to_bytes()),
    )
}

/// Derives the corresponding Base64 WireGuard public key from a Base64 private key.
pub fn public_key_from_private(private_b64: &str) -> ClientResult<String> {
    let bytes = decode_key_32(private_b64)?;
    let secret = StaticSecret::from(bytes);
    let public = PublicKey::from(&secret);
    Ok(BASE64.encode(public.to_bytes()))
}

pub fn decode_key_32(key_b64: &str) -> ClientResult<[u8; 32]> {
    let raw = BASE64
        .decode(key_b64.trim())
        .map_err(|_| ClientError::InvalidConfig("WireGuard 密钥不是有效的 Base64 编码".into()))?;
    if raw.len() != 32 {
        return Err(ClientError::InvalidConfig(
            "WireGuard 密钥长度必须为 32 字节".into(),
        ));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    Ok(arr)
}

/// Restricts a directory to owner-only (`0700`) on Unix.
pub fn restrict_dir_0700(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Restricts a file to owner-only (`0600`) on Unix.
pub fn restrict_file_0600(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Atomically writes secret material with `0600` permissions from initial file creation on Unix
/// (eliminating any transient world-readable `0644` window before `chmod`) + `sync_all` + `rename`.
pub fn atomic_write_secret_file(path: &Path, contents: &[u8]) -> ClientResult<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("secret");
    let tmp_path = path.with_file_name(format!(".{file_name}.{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp_path);

    let mut file = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)?
        }
        #[cfg(not(unix))]
        {
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)?
        }
    };

    if let Err(err) = file.write_all(contents).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    drop(file);

    restrict_file_0600(&tmp_path);
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    restrict_file_0600(path);
    Ok(())
}

/// Loads an existing 32-byte random vault seed from `path` or atomically generates a fresh `0600` seed.
pub fn load_or_create_vault_seed(path: &Path) -> ClientResult<Vec<u8>> {
    if path.exists() {
        restrict_file_0600(path);
        if let Ok(encoded) = std::fs::read_to_string(path) {
            if let Ok(bytes) = BASE64.decode(encoded.trim()) {
                if bytes.len() >= 32 {
                    return Ok(bytes);
                }
            }
        }
    }
    let mut seed = vec![0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let encoded = BASE64.encode(&seed);
    atomic_write_secret_file(path, encoded.as_bytes())?;
    Ok(seed)
}

fn derive_vault_cipher(seed_material: &[u8]) -> Aes256Gcm {
    let mut hasher = Sha256::new();
    hasher.update(b"nexuswan-client-local-vault-v1:");
    hasher.update(seed_material);
    let key_bytes = hasher.finalize();
    Aes256Gcm::new_from_slice(&key_bytes).expect("32-byte key")
}

/// LocalVault encrypts device WireGuard private keys and tokens at rest using AES-256-GCM bound to `profile_id` AAD.
/// Primary encryption derives solely from the persistent CSPRNG `.vault.seed` (immune to DHCP/mDNS hostname changes),
/// while transparently retaining an optional legacy `{hostname}:{seed}` fallback cipher on `open_with_aad` for existing installs.
pub struct LocalVault {
    cipher: Aes256Gcm,
    legacy_cipher: Option<Aes256Gcm>,
}

impl LocalVault {
    pub fn new(machine_seed: &[u8]) -> Self {
        Self {
            cipher: derive_vault_cipher(machine_seed),
            legacy_cipher: None,
        }
    }

    pub fn with_legacy_host_fallback(pure_seed: &[u8], legacy_host: Option<&str>) -> Self {
        let legacy_cipher = legacy_host.map(|host| {
            let mut composite = Vec::with_capacity(host.len() + pure_seed.len() + 1);
            composite.extend_from_slice(host.as_bytes());
            composite.push(b':');
            composite.extend_from_slice(pure_seed);
            derive_vault_cipher(&composite)
        });
        Self {
            cipher: derive_vault_cipher(pure_seed),
            legacy_cipher,
        }
    }

    pub fn seal_with_aad(&self, plaintext: &str, aad: &str) -> ClientResult<String> {
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = self
            .cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|e| ClientError::VaultError(format!("encrypt failed: {e}")))?;

        let mut combined = Vec::with_capacity(12 + ciphertext.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ciphertext);
        Ok(format!("{VAULT_PREFIX}{}", BASE64.encode(combined)))
    }

    pub fn open_with_aad(&self, encoded: &str, aad: &str) -> ClientResult<String> {
        let stripped = encoded
            .strip_prefix(VAULT_PREFIX)
            .ok_or_else(|| ClientError::VaultError("未知的本地密钥密文版本".into()))?;
        let combined = BASE64
            .decode(stripped)
            .map_err(|e| ClientError::VaultError(format!("base64 decode: {e}")))?;
        // Require at least 12-byte GCM nonce + 16-byte authentication tag + 1 plaintext byte
        if combined.len() <= 12 + 16 {
            return Err(ClientError::VaultError("本地密钥密文已损坏".into()));
        }
        let (nonce_bytes, ct) = combined.split_at(12);
        let nonce = Nonce::from_slice(nonce_bytes);

        let decrypt_res = self
            .cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ct,
                    aad: aad.as_bytes(),
                },
            )
            .or_else(|primary_err| match &self.legacy_cipher {
                Some(legacy) => legacy.decrypt(
                    nonce,
                    Payload {
                        msg: ct,
                        aad: aad.as_bytes(),
                    },
                ),
                None => Err(primary_err),
            })
            .map_err(|_| {
                ClientError::VaultError("本地密钥完整性校验失败 (AAD 不匹配或已篡改)".into())
            })?;

        String::from_utf8(decrypt_res)
            .map_err(|e| ClientError::VaultError(format!("utf8 decode: {e}")))
    }
}
