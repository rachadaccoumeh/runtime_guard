package dev.runtimeguard.runtime_guard.checks

import android.content.Context
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.os.Build
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.CheckState
import dev.runtimeguard.runtime_guard.NativeConfigMessage
import dev.runtimeguard.runtime_guard.Threat
import java.security.MessageDigest

/**
 * Compares the package name and the signing certificate with the expected
 * values from the configuration.
 *
 * Limit: a hook on the package manager can return the expected values, so
 * the server must check the certificate too.
 */
internal object IntegrityCheck {
    fun check(context: Context, config: NativeConfigMessage): CheckResultMessage {
        val expectedHashes = config.androidSigningCertificateHashes.map(::normalizeHash).toSet()
        val expectedNames = config.androidPackageNames
        if (expectedHashes.isEmpty() && expectedNames.isEmpty()) {
            return result(Threat.APP_INTEGRITY, CheckState.UNKNOWN, "not_configured")
        }
        // A wrong value in the configuration must not report every user as a threat.
        if (!expectedHashes.all(::isSha256Hex)) {
            return result(Threat.APP_INTEGRITY, CheckState.UNKNOWN, "bad_hash_configuration")
        }
        return verdict(
            Threat.APP_INTEGRITY,
            buildList {
                if (expectedNames.isNotEmpty() && context.packageName !in expectedNames) add("package_name")
                if (expectedHashes.isNotEmpty() && !isSignedBy(context, expectedHashes)) add("signing_certificate")
            },
        )
    }

    /** Accepts "AB:CD", "ab cd" and "abcd" forms of a SHA-256 hex hash. */
    internal fun normalizeHash(hash: String): String =
        hash.filter { it.isLetterOrDigit() }.lowercase()

    internal fun isSha256Hex(normalizedHash: String): Boolean =
        normalizedHash.length == 64 && normalizedHash.all { it in '0'..'9' || it in 'a'..'f' }

    private fun isSignedBy(context: Context, expected: Set<String>): Boolean {
        val packageManager = context.packageManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val signingInfo = packageManager
                .getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
                .signingInfo ?: return false
            return if (signingInfo.hasMultipleSigners()) {
                val signers = signingInfo.apkContentsSigners
                signers.isNotEmpty() && signers.all { it.sha256() in expected }
            } else {
                signingInfo.signingCertificateHistory?.any { it.sha256() in expected } == true
            }
        }
        @Suppress("DEPRECATION")
        val signatures = packageManager
            .getPackageInfo(context.packageName, PackageManager.GET_SIGNATURES)
            .signatures ?: return false
        return signatures.isNotEmpty() && signatures.all { it.sha256() in expected }
    }

    private fun Signature.sha256(): String =
        MessageDigest.getInstance("SHA-256").digest(toByteArray()).joinToString("") { "%02x".format(it) }
}
