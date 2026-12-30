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

/// LocalVault encrypts device WireGuard private keys at rest using AES-256-GCM bound to profile_id AAD.
pub struct LocalVault {
    cipher: Aes256Gcm,
}

impl LocalVault {
    pub fn new(machine_seed: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"nexuswan-client-local-vault-v1:");
        hasher.update(machine_seed);
        let key_bytes = hasher.finalize();
        let cipher = Aes256Gcm::new_from_slice(&key_bytes).expect("32-byte key");
        Self { cipher }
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
        if combined.len() < 12 {
            return Err(ClientError::VaultError("本地密钥密文已损坏".into()));
        }
        let (nonce_bytes, ct) = combined.split_at(12);
        let plaintext = self
            .cipher
            .decrypt(
                Nonce::from_slice(nonce_bytes),
                Payload {
                    msg: ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| ClientError::VaultError("本地密钥完整性校验失败 (AAD 不匹配或已篡改)".into()))?;

        String::from_utf8(plaintext)
            .map_err(|e| ClientError::VaultError(format!("utf8 decode: {e}")))
    }
}
