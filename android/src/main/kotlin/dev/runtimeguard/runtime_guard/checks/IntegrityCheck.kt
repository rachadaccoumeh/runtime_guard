package dev.runtimeguard.runtime_guard.checks

import android.content.Context
import android.content.pm.PackageInfo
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
 * The certificate is read 2 times: from the record that the system keeps
 * of the installed app, and from the app file itself. A tool that signs
 * the app again and then gives the old certificate for the first read
 * does not always change the second read.
 *
 * Limit: a hook on the package manager or on file reads can return the
 * expected values for both reads, so the server must check the
 * certificate too.
 */
internal object IntegrityCheck {
    /** The app file does not change while the process runs, and the read verifies the full file. */
    @Volatile
    private var appFileSigners: Signers? = null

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
        val installed = if (expectedHashes.isEmpty()) null else installedSigners(context)
        val appFile = if (expectedHashes.isEmpty()) null else appFileSigners(context)
        return verdict(
            Threat.APP_INTEGRITY,
            signals = buildList {
                if (expectedNames.isNotEmpty() && context.packageName !in expectedNames) add("package_name")
                if (installed != null && !isExpected(installed, expectedHashes)) add("signing_certificate")
                if (appFile != null && !isExpected(appFile, expectedHashes)) add("app_file_certificate")
            },
            unreadable = buildList {
                if (expectedHashes.isNotEmpty() && installed == null) add("signing_certificate_unreadable")
                if (expectedHashes.isNotEmpty() && appFile == null) add("app_file_certificate_unreadable")
            },
        )
    }

    /**
     * The certificate hashes of one read. With one signer the list is its
     * history, so a certificate from before a key change also counts and
     * one match is enough. With several signers each one must match.
     */
    internal class Signers(val hashes: List<String>, val mustAllMatch: Boolean)

    internal fun isExpected(signers: Signers, expected: Set<String>): Boolean = when {
        signers.hashes.isEmpty() -> false
        signers.mustAllMatch -> signers.hashes.all(expected::contains)
        else -> signers.hashes.any(expected::contains)
    }

    /** Accepts "AB:CD", "ab cd" and "abcd" forms of a SHA-256 hex hash. */
    internal fun normalizeHash(hash: String): String =
        hash.filter { it.isLetterOrDigit() }.lowercase()

    internal fun isSha256Hex(normalizedHash: String): Boolean =
        normalizedHash.length == 64 && normalizedHash.all { it in '0'..'9' || it in 'a'..'f' }

    private fun installedSigners(context: Context): Signers? =
        signers { flags -> context.packageManager.getPackageInfo(context.packageName, flags) }

    private fun appFileSigners(context: Context): Signers? = appFileSigners ?: signers { flags ->
        context.packageManager.getPackageArchiveInfo(context.applicationInfo.sourceDir, flags)
    }.also { appFileSigners = it }

    /** Null when the system gives no certificate for this read. */
    private fun signers(read: (Int) -> PackageInfo?): Signers? = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val signingInfo = read(PackageManager.GET_SIGNING_CERTIFICATES)?.signingInfo
            if (signingInfo != null) {
                return@runCatching if (signingInfo.hasMultipleSigners()) {
                    Signers(signingInfo.apkContentsSigners.orEmpty().map { it.sha256() }, mustAllMatch = true)
                } else {
                    Signers(signingInfo.signingCertificateHistory.orEmpty().map { it.sha256() }, mustAllMatch = false)
                }
            }
        }
        @Suppress("DEPRECATION")
        read(PackageManager.GET_SIGNATURES)?.signatures?.let { all -> Signers(all.map { it.sha256() }, mustAllMatch = true) }
    }.getOrNull()

    /** The flag that makes the system put the certificates into a [PackageInfo]. */
    @Suppress("DEPRECATION")
    internal val SIGNER_FLAG: Int =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) PackageManager.GET_SIGNING_CERTIFICATES
        else PackageManager.GET_SIGNATURES

    /** The hashes of all certificates of an app that was read with [SIGNER_FLAG]: the signers of now and of before. */
    internal fun certificateHashes(info: PackageInfo): Set<String> = runCatching {
        val certificates = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            info.signingInfo?.let { it.apkContentsSigners.orEmpty().toList() + it.signingCertificateHistory.orEmpty() }
        } else {
            @Suppress("DEPRECATION")
            info.signatures?.toList()
        }
        certificates.orEmpty().map { it.sha256() }.toSet()
    }.getOrDefault(emptySet())

    private fun Signature.sha256(): String =
        MessageDigest.getInstance("SHA-256").digest(toByteArray()).joinToString("") { "%02x".format(it) }
}
