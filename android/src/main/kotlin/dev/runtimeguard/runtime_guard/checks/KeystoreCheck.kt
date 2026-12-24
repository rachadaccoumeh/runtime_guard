package dev.runtimeguard.runtime_guard.checks

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.CheckState
import dev.runtimeguard.runtime_guard.Threat
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.spec.ECGenParameterSpec

/**
 * Uses two keys that cannot leave the device.
 *
 * - Secure hardware: is a key of this device held in hardware?
 * - Device binding: a marker file records the other key. When the marker
 *   exists but the key is absent or different, the app data came from a
 *   different device or a different install.
 *
 * Each check has its own key, so the hardware check can never write a new
 * key over the key that the marker records.
 *
 * The marker is in the no-backup folder, so a normal backup and restore
 * does not report a threat.
 *
 * Limit: a device that loses its keys (reported for some system updates)
 * also reports "device key missing". The check cannot tell that case from
 * moved app data.
 */
internal object KeystoreCheck {
    private const val KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "runtime_guard_device_key"
    private const val HARDWARE_KEY_ALIAS = "runtime_guard_hardware_key"
    private const val MARKER_FILE = "runtime_guard_device_key.marker"
    private const val LOCK_FILE = "runtime_guard_device_key.lock"

    // One lock for both checks: every Flutter engine of the process shares these keys.
    // Two processes of the app share them too, so the binding also has a lock file.

    @Synchronized
    fun checkSecureHardware(context: Context): CheckResultMessage {
        val threat = Threat.SECURE_HARDWARE_NOT_AVAILABLE
        val isHardwareBacked = isHardwareBacked(hardwareKey(context))
            ?: return result(threat, CheckState.UNKNOWN, "key_storage_level_unknown")
        return verdict(threat, if (isHardwareBacked) emptyList() else listOf("software_key_storage"))
    }

    @Synchronized
    fun checkDeviceBinding(context: Context): CheckResultMessage = withProcessLock(context) { readBinding(context) }

    private fun readBinding(context: Context): CheckResultMessage {
        val marker = File(context.noBackupFilesDir, MARKER_FILE)
        val recorded = if (marker.exists()) marker.readText() else null
        if (recorded.isNullOrEmpty()) {
            if (publicKeyHash() == null) createKey(context, KEY_ALIAS)
            val created = publicKeyHash()
                ?: return result(Threat.DEVICE_BINDING, CheckState.UNKNOWN, "device_key_unavailable")
            marker.replaceText(created)
            return result(Threat.DEVICE_BINDING, CheckState.CLEAN)
        }
        return compareWithMarker(
            recorded,
            hasKey = { privateKey(KEY_ALIAS) != null },
            keyHash = ::publicKeyHash,
            useOtherKey = { hardwareKey(context) },
        )
    }

    /**
     * Compares the key with the hash in the marker. An error of the
     * keystore gives "unknown", never "missing" or "changed".
     *
     * @param hasKey loads the private key. Android 12 and later throw for
     *   an error. Before, an error can look like "not found".
     * @param keyHash gives null for each error, so null is not "missing"
     * @param useOtherKey throws when the keystore does not work. It runs
     *   before the second read, so "not found" is an answer of a keystore
     *   that works.
     */
    internal fun compareWithMarker(
        recorded: String,
        hasKey: () -> Boolean,
        keyHash: () -> String?,
        useOtherKey: () -> Unit,
    ): CheckResultMessage {
        try {
            if (!hasKey()) {
                useOtherKey()
                if (!hasKey()) return result(Threat.DEVICE_BINDING, CheckState.DETECTED, "device_key_missing")
            }
            val current = keyHash()
                ?: return result(Threat.DEVICE_BINDING, CheckState.UNKNOWN, "device_key_unavailable")
            return verdict(Threat.DEVICE_BINDING, if (current == recorded) emptyList() else listOf("device_key_changed"))
        } catch (_: Exception) {
            return result(Threat.DEVICE_BINDING, CheckState.UNKNOWN, "device_key_unavailable")
        }
    }

    /**
     * Removes the marker and the key. The next check records this device.
     * The marker goes first: a key with no marker is safe, a marker with no
     * key looks like moved app data.
     */
    @Synchronized
    fun resetDeviceBinding(context: Context) = withProcessLock(context) {
        val marker = File(context.noBackupFilesDir, MARKER_FILE)
        if (!marker.delete() && marker.exists()) throw IOException("The file $MARKER_FILE cannot be deleted.")
        keyStore().deleteEntry(KEY_ALIAS)
    }

    /**
     * Without it, two processes that start together can each make a key,
     * and the marker of one records the key that the other one replaced.
     * The lock ends with the process. When the file system gives no lock,
     * [action] runs without it.
     */
    private fun <T> withProcessLock(context: Context, action: () -> T): T {
        val file = runCatching { RandomAccessFile(File(context.noBackupFilesDir, LOCK_FILE), "rw") }.getOrNull()
            ?: return action()
        return file.use {
            runCatching { it.channel.lock() }
            action()
        }
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    private fun privateKey(alias: String): PrivateKey? = keyStore().getKey(alias, null) as? PrivateKey

    private fun hardwareKey(context: Context): PrivateKey =
        privateKey(HARDWARE_KEY_ALIAS) ?: createKey(context, HARDWARE_KEY_ALIAS)

    private fun publicKeyHash(): String? {
        val publicKey = keyStore().getCertificate(KEY_ALIAS)?.publicKey ?: return null
        return MessageDigest.getInstance("SHA-256").digest(publicKey.encoded).joinToString("") { "%02x".format(it) }
    }

    private fun createKey(context: Context, alias: String): PrivateKey {
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE)
        val hasStrongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        if (hasStrongBox) {
            try {
                generator.initialize(keySpec(alias, strongBox = true))
                return generator.generateKeyPair().private
            } catch (_: Exception) {
                // StrongBox can fail in several ways on a device that
                // declares it. Use the trusted execution environment.
                runCatching { keyStore().deleteEntry(alias) }
            }
        }
        generator.initialize(keySpec(alias, strongBox = false))
        return generator.generateKeyPair().private
    }

    private fun keySpec(alias: String, strongBox: Boolean): KeyGenParameterSpec =
        KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .apply { if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) setIsStrongBoxBacked(true) }
            .build()

    /** Null when the system does not know the place of the key. */
    private fun isHardwareBacked(key: PrivateKey): Boolean? {
        val info = KeyFactory.getInstance(key.algorithm, KEYSTORE).getKeySpec(key, KeyInfo::class.java)
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            isHardwareLevel(info.securityLevel)
        } else {
            @Suppress("DEPRECATION")
            info.isInsideSecureHardware
        }
    }

    /** UNKNOWN_SECURE is at least as good as the trusted environment. UNKNOWN permits no answer. */
    internal fun isHardwareLevel(level: Int): Boolean? = when (level) {
        KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
        KeyProperties.SECURITY_LEVEL_STRONGBOX,
        KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE,
        -> true
        KeyProperties.SECURITY_LEVEL_SOFTWARE -> false
        else -> null
    }
}
