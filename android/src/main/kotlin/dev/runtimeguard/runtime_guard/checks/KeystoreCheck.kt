package dev.runtimeguard.runtime_guard.checks

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.CheckState
import dev.runtimeguard.runtime_guard.Threat
import java.io.File
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.spec.ECGenParameterSpec

/**
 * Uses one key that cannot leave the device.
 *
 * - Secure hardware: is that key held in hardware?
 * - Device binding: a marker file records the key. When the marker exists
 *   but the key is absent or different, the app data came from a
 *   different device or a different install.
 *
 * The marker is in the no-backup folder, so a normal backup and restore
 * does not report a threat.
 */
internal object KeystoreCheck {
    private const val KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "runtime_guard_device_key"
    private const val MARKER_FILE = "runtime_guard_device_key.marker"

    fun checkSecureHardware(context: Context): CheckResultMessage {
        val key = privateKey() ?: createKey(context)
        return verdict(
            Threat.SECURE_HARDWARE_NOT_AVAILABLE,
            if (isHardwareBacked(key)) emptyList() else listOf("software_key_storage"),
        )
    }

    @Synchronized
    fun checkDeviceBinding(context: Context): CheckResultMessage {
        val marker = File(context.noBackupFilesDir, MARKER_FILE)
        val recorded = if (marker.exists()) marker.readText() else null
        val current = publicKeyHash()
        return when {
            recorded == null -> {
                if (current == null) createKey(context)
                marker.writeText(publicKeyHash().orEmpty())
                result(Threat.DEVICE_BINDING, CheckState.CLEAN)
            }
            current == null -> result(Threat.DEVICE_BINDING, CheckState.DETECTED, "device_key_missing")
            current != recorded -> result(Threat.DEVICE_BINDING, CheckState.DETECTED, "device_key_changed")
            else -> result(Threat.DEVICE_BINDING, CheckState.CLEAN)
        }
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    private fun privateKey(): PrivateKey? = keyStore().getKey(KEY_ALIAS, null) as? PrivateKey

    private fun publicKeyHash(): String? {
        val publicKey = keyStore().getCertificate(KEY_ALIAS)?.publicKey ?: return null
        return MessageDigest.getInstance("SHA-256").digest(publicKey.encoded).joinToString("") { "%02x".format(it) }
    }

    private fun createKey(context: Context): PrivateKey {
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE)
        val hasStrongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        if (hasStrongBox) {
            try {
                generator.initialize(keySpec(strongBox = true))
                return generator.generateKeyPair().private
            } catch (_: StrongBoxUnavailableException) {
                // Use the trusted execution environment.
            }
        }
        generator.initialize(keySpec(strongBox = false))
        return generator.generateKeyPair().private
    }

    private fun keySpec(strongBox: Boolean): KeyGenParameterSpec =
        KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .apply { if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) setIsStrongBoxBacked(true) }
            .build()

    private fun isHardwareBacked(key: PrivateKey): Boolean {
        val info = KeyFactory.getInstance(key.algorithm, KEYSTORE).getKeySpec(key, KeyInfo::class.java)
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            info.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ||
                info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
        } else {
            @Suppress("DEPRECATION")
            info.isInsideSecureHardware
        }
    }
}
