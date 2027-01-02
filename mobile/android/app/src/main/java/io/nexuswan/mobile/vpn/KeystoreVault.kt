package io.nexuswan.mobile.vpn

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware-backed Android Keystore AES-256-GCM vault isolating device WireGuard private keys
 * and encrypting sensitive profile device tokens at rest.
 */
class KeystoreVault(context: Context) {
    private val appCtx = context.applicationContext
    private val keyPrefs = appCtx.getSharedPreferences(PREFS_KEY_VAULT, Context.MODE_PRIVATE)
    private val storePrefs = appCtx.getSharedPreferences(PREFS_APP_STORE, Context.MODE_PRIVATE)

    fun ensureKeypair(profileId: String): String = synchronized(VAULT_LOCK) {
        val cleanId = profileId.trim()
        require(cleanId.isNotEmpty()) { "profileId 不能为空" }

        val existingPub = keyPrefs.getString(pubKeySlot(cleanId), null)
        val existingPrivEnc = keyPrefs.getString(privKeySlot(cleanId), null)
        if (!existingPub.isNullOrBlank() && !existingPrivEnc.isNullOrBlank()) {
            return existingPub
        }

        val generated = NativeWireGuard.nativeGenerateKeypair()
        val parts = generated.split('\n')
        require(parts.size >= 2) { "生成 WireGuard 密钥对异常" }
        val privB64 = parts[0].trim()
        val pubB64 = parts[1].trim()

        val sealedPriv = sealWithAad(privB64, cleanId)
        keyPrefs.edit()
            .putString(privKeySlot(cleanId), sealedPriv)
            .putString(pubKeySlot(cleanId), pubB64)
            .apply()
        pubB64
    }

    fun loadPrivateKey(profileId: String): String = synchronized(VAULT_LOCK) {
        val cleanId = profileId.trim()
        val sealed = keyPrefs.getString(privKeySlot(cleanId), null)
            ?: throw IllegalStateException("未找到该专网的本地加密私钥，请重新接入专网")
        openWithAad(sealed, cleanId)
    }

    fun deleteKeypair(profileId: String) = synchronized(VAULT_LOCK) {
        val cleanId = profileId.trim()
        keyPrefs.edit()
            .remove(privKeySlot(cleanId))
            .remove(pubKeySlot(cleanId))
            .apply()
    }

    fun getAppValue(key: String): String? = synchronized(VAULT_LOCK) {
        val raw = storePrefs.getString(key, null) ?: return null
        if (key == SENSITIVE_PROFILES_KEY) {
            return if (raw.startsWith(ENCRYPTED_VALUE_PREFIX)) {
                runCatching {
                    openWithAad(raw.removePrefix(ENCRYPTED_VALUE_PREFIX), key)
                }.getOrNull()
            } else {
                // Transparently upgrade legacy plaintext JSON profiles to Keystore AES-256-GCM
                runCatching {
                    val sealed = ENCRYPTED_VALUE_PREFIX + sealWithAad(raw, key)
                    storePrefs.edit().putString(key, sealed).apply()
                }
                raw
            }
        }
        raw
    }

    fun setAppValue(key: String, value: String?) = synchronized(VAULT_LOCK) {
        val editor = storePrefs.edit()
        if (value == null) {
            editor.remove(key)
        } else if (key == SENSITIVE_PROFILES_KEY) {
            val stored = runCatching {
                ENCRYPTED_VALUE_PREFIX + sealWithAad(value, key)
            }.getOrDefault(value)
            editor.putString(key, stored)
        } else {
            editor.putString(key, value)
        }
        editor.apply()
    }

    private fun getOrCreateMasterKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = ks.getEntry(MASTER_KEY_ALIAS, null) as? KeyStore.SecretKeyEntry
        if (existing != null) {
            return existing.secretKey
        }

        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            MASTER_KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        keyGen.init(spec)
        return keyGen.generateKey()
    }

    private fun sealWithAad(plaintext: String, aad: String): String {
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORM)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateMasterKey())
        cipher.updateAAD(aad.toByteArray(StandardCharsets.UTF_8))
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plaintext.toByteArray(StandardCharsets.UTF_8))

        val combined = ByteArray(1 + iv.size + ciphertext.size)
        combined[0] = iv.size.toByte()
        System.arraycopy(iv, 0, combined, 1, iv.size)
        System.arraycopy(ciphertext, 0, combined, 1 + iv.size, ciphertext.size)
        return Base64.encodeToString(combined, Base64.NO_WRAP)
    }

    private fun openWithAad(encoded: String, aad: String): String {
        val combined = Base64.decode(encoded, Base64.NO_WRAP)
        require(combined.size > 29) { "本地密钥密文已损坏" }
        val ivLen = combined[0].toInt() and 0xFF
        // Require 12..16-byte IV + 16-byte AES-GCM authentication tag + >= 1 byte plaintext
        require(ivLen in 12..16 && combined.size > 1 + ivLen + 16) { "本地密钥 IV 或认证标签长度异常" }

        val iv = combined.copyOfRange(1, 1 + ivLen)
        val ct = combined.copyOfRange(1 + ivLen, combined.size)

        val cipher = Cipher.getInstance(AES_GCM_TRANSFORM)
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateMasterKey(), GCMParameterSpec(128, iv))
        cipher.updateAAD(aad.toByteArray(StandardCharsets.UTF_8))
        val plainBytes = cipher.doFinal(ct)
        return String(plainBytes, StandardCharsets.UTF_8)
    }

    private fun privKeySlot(profileId: String) = "priv_v1_$profileId"
    private fun pubKeySlot(profileId: String) = "pub_v1_$profileId"

    companion object {
        private val VAULT_LOCK = Any()
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val MASTER_KEY_ALIAS = "nexuswan_master_aes_v1"
        private const val AES_GCM_TRANSFORM = "AES/GCM/NoPadding"
        private const val PREFS_KEY_VAULT = "nexuswan_keystore_vault"
        private const val PREFS_APP_STORE = "nexuswan_app_store"
        private const val SENSITIVE_PROFILES_KEY = "nxw_mobile_profiles_v1"
        private const val ENCRYPTED_VALUE_PREFIX = "encv1:"
    }
}
