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
 * Hardware-backed Android Keystore AES-256-GCM vault isolating device WireGuard private keys.
 * Private keys never leave native code or appear in JavaScript memory.
 */
class KeystoreVault(context: Context) {
    private val appCtx = context.applicationContext
    private val keyPrefs = appCtx.getSharedPreferences(PREFS_KEY_VAULT, Context.MODE_PRIVATE)
    private val storePrefs = appCtx.getSharedPreferences(PREFS_APP_STORE, Context.MODE_PRIVATE)

    @Synchronized
    fun ensureKeypair(profileId: String): String {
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
        return pubB64
    }

    @Synchronized
    fun loadPrivateKey(profileId: String): String {
        val cleanId = profileId.trim()
        val sealed = keyPrefs.getString(privKeySlot(cleanId), null)
            ?: throw IllegalStateException("未找到该专网的本地加密私钥，请重新接入专网")
        return openWithAad(sealed, cleanId)
    }

    @Synchronized
    fun deleteKeypair(profileId: String) {
        val cleanId = profileId.trim()
        keyPrefs.edit()
            .remove(privKeySlot(cleanId))
            .remove(pubKeySlot(cleanId))
            .apply()
    }

    fun getAppValue(key: String): String? = storePrefs.getString(key, null)

    fun setAppValue(key: String, value: String?) {
        val editor = storePrefs.edit()
        if (value == null) {
            editor.remove(key)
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
        require(combined.size > 13) { "本地密钥密文已损坏" }
        val ivLen = combined[0].toInt() and 0xFF
        require(ivLen in 12..16 && combined.size > 1 + ivLen) { "本地密钥 IV 参数异常" }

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
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val MASTER_KEY_ALIAS = "nexuswan_master_aes_v1"
        private const val AES_GCM_TRANSFORM = "AES/GCM/NoPadding"
        private const val PREFS_KEY_VAULT = "nexuswan_keystore_vault"
        private const val PREFS_APP_STORE = "nexuswan_app_store"
    }
}
