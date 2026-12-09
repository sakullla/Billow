package app.billow.client

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.annotation.Keep
import java.security.InvalidKeyException
import java.security.KeyStore
import java.security.MessageDigest
import java.security.UnrecoverableKeyException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * AndroidKeyStore-backed AES-256-GCM secret store for WebDAV sync passphrases (R6).
 *
 * Uses only platform APIs (minSdk 24+, zero extra Gradle dependencies) and stores
 * authenticated ciphertext in private [android.content.SharedPreferences]. Never
 * writes plaintext secrets to disk or logs.
 */
@Keep
object BillowSecretStore {
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val KEY_ALIAS = "app.billow.client.secret_store.aes256gcm.v1"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val PREFS_NAME = "billow-secret-store"
    private const val BLOB_VERSION = 1
    private const val PAYLOAD_MARKER_V1: Byte = 0x01
    private const val GCM_TAG_BITS = 128
    private const val GCM_TAG_BYTES = GCM_TAG_BITS / 8
    private const val MIN_IV_BYTES = 12
    private const val MAX_IV_BYTES = 32

    private val lock = Any()

    /**
     * Checks whether `AndroidKeyStore` AES-256-GCM encryption is available on this
     * device without writing any plaintext fallback.
     */
    @Keep
    @JvmStatic
    fun isAvailable(context: Context): Boolean = synchronized(lock) {
        val appContext = context.applicationContext
        try {
            appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            try {
                verifyCipherInit()
            } catch (e: Throwable) {
                if (isRecoverableKeyError(e)) {
                    resetKeyAndStorage(appContext)
                    verifyCipherInit()
                } else {
                    false
                }
            }
        } catch (_: Throwable) {
            false
        }
    }

    private fun verifyCipherInit(): Boolean {
        val key = getOrCreateSecretKey() ?: return false
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        cipher.updateAAD(aadBytes("__probe__"))
        val ciphertext = cipher.doFinal(byteArrayOf(PAYLOAD_MARKER_V1))
        return iv != null && iv.size in MIN_IV_BYTES..MAX_IV_BYTES && ciphertext.size >= 1 + GCM_TAG_BYTES
    }

    /**
     * Decrypts and returns the UTF-8 secret stored under [key], or `null` when absent
     * or when decryption/authentication fails.
     */
    @Keep
    @JvmStatic
    fun get(context: Context, key: String): String? {
        if (key.isBlank()) return null
        return synchronized(lock) {
            try {
                val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                val encoded = prefs.getString(prefKey(key), null) ?: return@synchronized null
                val blob = Base64.decode(encoded, Base64.NO_WRAP)
                if (blob.size < 2) return@synchronized null
                val version = blob[0].toInt() and 0xFF
                if (version != BLOB_VERSION) return@synchronized null
                val ivLen = blob[1].toInt() and 0xFF
                if (ivLen < MIN_IV_BYTES || ivLen > MAX_IV_BYTES) return@synchronized null
                if (blob.size < 2 + ivLen + 1 + GCM_TAG_BYTES) return@synchronized null

                val secretKey = loadExistingSecretKey() ?: return@synchronized null
                val iv = blob.copyOfRange(2, 2 + ivLen)
                val ciphertext = blob.copyOfRange(2 + ivLen, blob.size)
                val cipher = Cipher.getInstance(TRANSFORMATION)
                cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
                cipher.updateAAD(aadBytes(key))
                val decrypted = cipher.doFinal(ciphertext)
                try {
                    if (decrypted.isEmpty() || decrypted[0] != PAYLOAD_MARKER_V1) {
                        return@synchronized null
                    }
                    String(decrypted, 1, decrypted.size - 1, Charsets.UTF_8)
                } finally {
                    decrypted.fill(0)
                }
            } catch (_: Throwable) {
                null
            }
        }
    }

    /**
     * Encrypts [value] with `AndroidKeyStore` AES-256-GCM (fresh random IV + key-bound
     * AAD) and persists only the ciphertext to private SharedPreferences.
     */
    @Keep
    @JvmStatic
    fun set(context: Context, key: String, value: String): Boolean {
        if (key.isBlank()) return false
        return synchronized(lock) {
            val appContext = context.applicationContext
            try {
                val encoded = try {
                    encryptToBase64(key, value)
                } catch (e: Throwable) {
                    if (isRecoverableKeyError(e)) {
                        resetKeyAndStorage(appContext)
                        encryptToBase64(key, value)
                    } else {
                        return@synchronized false
                    }
                } ?: return@synchronized false

                val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                prefs.edit().putString(prefKey(key), encoded).commit()
            } catch (_: Throwable) {
                false
            }
        }
    }

    /** Removes the encrypted entry stored under [key]. */
    @Keep
    @JvmStatic
    fun delete(context: Context, key: String): Boolean {
        if (key.isBlank()) return false
        return synchronized(lock) {
            try {
                val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                prefs.edit().remove(prefKey(key)).commit()
            } catch (_: Throwable) {
                false
            }
        }
    }

    private fun encryptToBase64(key: String, value: String): String? {
        val secretKey = getOrCreateSecretKey() ?: return null
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, secretKey)
        val iv = cipher.iv
        cipher.updateAAD(aadBytes(key))

        val valueBytes = value.toByteArray(Charsets.UTF_8)
        val plaintext = ByteArray(1 + valueBytes.size)
        plaintext[0] = PAYLOAD_MARKER_V1
        System.arraycopy(valueBytes, 0, plaintext, 1, valueBytes.size)
        val ciphertext = try {
            cipher.doFinal(plaintext)
        } finally {
            valueBytes.fill(0)
            plaintext.fill(0)
        }
        if (iv == null || iv.size !in MIN_IV_BYTES..MAX_IV_BYTES) return null

        val blob = ByteArray(2 + iv.size + ciphertext.size)
        blob[0] = BLOB_VERSION.toByte()
        blob[1] = iv.size.toByte()
        System.arraycopy(iv, 0, blob, 2, iv.size)
        System.arraycopy(ciphertext, 0, blob, 2 + iv.size, ciphertext.size)
        return Base64.encodeToString(blob, Base64.NO_WRAP)
    }

    private fun loadExistingSecretKey(): SecretKey? {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        if (!keyStore.containsAlias(KEY_ALIAS)) return null
        return keyStore.getKey(KEY_ALIAS, null) as? SecretKey
    }

    private fun getOrCreateSecretKey(): SecretKey? {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        if (keyStore.containsAlias(KEY_ALIAS)) {
            val existing = keyStore.getKey(KEY_ALIAS, null) as? SecretKey
            if (existing != null) return existing
        }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }

    private fun isRecoverableKeyError(error: Throwable): Boolean =
        error is KeyPermanentlyInvalidatedException ||
            error is UnrecoverableKeyException ||
            error is InvalidKeyException

    private fun resetKeyAndStorage(appContext: Context) {
        runCatching {
            val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            if (keyStore.containsAlias(KEY_ALIAS)) {
                keyStore.deleteEntry(KEY_ALIAS)
            }
        }
        runCatching {
            appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .clear()
                .commit()
        }
    }

    private fun aadBytes(key: String): ByteArray =
        "billow-secret-v1:$key".toByteArray(Charsets.UTF_8)

    private fun prefKey(key: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(key.toByteArray(Charsets.UTF_8))
        val hex = StringBuilder(digest.size * 2 + 3).append("v1_")
        for (byte in digest) {
            val unsigned = byte.toInt() and 0xFF
            hex.append(HEX_CHARS[unsigned ushr 4])
            hex.append(HEX_CHARS[unsigned and 0x0F])
        }
        return hex.toString()
    }

    private val HEX_CHARS = charArrayOf(
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    )
}
