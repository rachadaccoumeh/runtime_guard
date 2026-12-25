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
import java.io.File
import java.security.MessageDigest

/**
 * Compares the package name and the signing certificate with the expected
 * values from the configuration, and tests that the app file is the file
 * that the system installed.
 *
 * The certificate is read 2 times: from the record that the system keeps
 * of the installed app, and from the app file itself. A tool that signs
 * the app again and then gives the old certificate for the first read
 * does not always change the second read. When the bootloader check has
 * read a key attestation, the app that the system wrote into it is a third
 * source.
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
        // These signs need no configuration.
        val ownSignals = pathSignals(context) +
            attestationSignals(BootAttestation.applicationId, context.packageName, expectedHashes) {
                installedSigners(context)?.hashes
            }
        return compare(
            ownSignals = ownSignals,
            packageName = context.packageName,
            expectedNames = config.androidPackageNames,
            expectedHashes = expectedHashes,
            readInstalled = { installedSigners(context) },
            readAppFile = { appFileSigners(context) },
        )
    }

    /**
     * Compares with the configuration. The certificates are read only when
     * there is a correct hash to compare them with.
     *
     * @param expectedHashes hashes from [normalizeHash]
     */
    internal fun compare(
        ownSignals: List<String>,
        packageName: String,
        expectedNames: List<String>,
        expectedHashes: Set<String>,
        readInstalled: () -> Signers?,
        readAppFile: () -> Signers?,
    ): CheckResultMessage {
        if (expectedHashes.isEmpty() && expectedNames.isEmpty()) {
            return withOwnSignals(ownSignals, "not_configured")
        }
        // A wrong value in the configuration must not report every user as a threat.
        if (!expectedHashes.all(::isSha256Hex)) {
            return withOwnSignals(ownSignals, "bad_hash_configuration")
        }
        val installed = if (expectedHashes.isEmpty()) null else readInstalled()
        val appFile = if (expectedHashes.isEmpty()) null else readAppFile()
        return verdict(
            Threat.APP_INTEGRITY,
            signals = buildList {
                addAll(ownSignals)
                if (expectedNames.isNotEmpty() && packageName !in expectedNames) add("package_name")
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
     * The result when the comparison with the configuration cannot run.
     * [ownSignals] do not need the configuration, so they still count.
     */
    private fun withOwnSignals(ownSignals: List<String>, configurationReason: String): CheckResultMessage =
        if (ownSignals.isEmpty()) result(Threat.APP_INTEGRITY, CheckState.UNKNOWN, configurationReason)
        else verdict(Threat.APP_INTEGRITY, ownSignals)

    /**
     * The app of a key attestation must be this app. This check does not
     * make the attestation itself: it can be slow, and then the other
     * signs of this check would be lost in the time limit of the scan.
     *
     * @param readInstalledHashes the certificate history of the installed
     *   app, which also has the certificate from before a key change
     */
    internal fun attestationSignals(
        attested: BootAttestation.ApplicationId?,
        packageName: String,
        expectedHashes: Set<String>,
        readInstalledHashes: () -> List<String>?,
    ): List<String> {
        if (attested == null) return emptyList()
        // With more than one app the certificates are from the first one, which can have an older key.
        val installedHashes = if (attested.packageNames.size == 1) readInstalledHashes() else null
        return buildList {
            if (attested.isComplete && packageName !in attested.packageNames) add("attested_package_name")
            if (installedHashes != null && attested.certificateHashes.none { it in expectedHashes || it in installedHashes }) {
                add("attested_certificate")
            }
        }
    }

    /**
     * The app file must be the file that the system installed. A tool that
     * makes a changed copy of an app keeps the original file in the folder
     * of the app and gives its path to the app.
     *
     * The check does not compare the form of the path. Android gives no
     * stable form for the install folder: it changed in Android 8 and
     * again in Android 11, and an app can also be on a memory card.
     */
    private fun pathSignals(context: Context): List<String> = buildList {
        val info = context.applicationInfo
        if (isInsideFolder(realPath(info.sourceDir), realPath(info.dataDir))) add("app_file_in_data_folder")
    }

    /** The path with all links resolved, or null when the system cannot resolve it. */
    private fun realPath(path: String?): String? =
        if (path.isNullOrEmpty()) null else runCatching { File(path).canonicalPath }.getOrNull()

    /** True when [path] is a file or a folder inside [folder]. Both paths must be resolved. */
    internal fun isInsideFolder(path: String?, folder: String?): Boolean =
        path != null && !folder.isNullOrEmpty() && path.startsWith("$folder/")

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
        val info = read(signerReadFlags(Build.VERSION.SDK_INT))
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val signingInfo = info?.signingInfo
            if (signingInfo != null) {
                return@runCatching if (signingInfo.hasMultipleSigners()) {
                    signersOf(signingInfo.apkContentsSigners.orEmpty().map { it.sha256() }, mustAllMatch = true)
                } else {
                    signersOf(signingInfo.signingCertificateHistory.orEmpty().map { it.sha256() }, mustAllMatch = false)
                }
            }
        }
        @Suppress("DEPRECATION")
        signersOf(info?.signatures.orEmpty().map { it.sha256() }, mustAllMatch = true)
    }.getOrNull()

    /** An empty list is no answer of the system, so it must not count as a wrong certificate. */
    internal fun signersOf(hashes: List<String>, mustAllMatch: Boolean): Signers? =
        if (hashes.isEmpty()) null else Signers(hashes, mustAllMatch)

    /**
     * Both flags in one read. For an app file, Android 9, 10 and 13 read
     * the certificates only when the old flag is set, and the old flag
     * alone gives only the oldest certificate after a key change.
     */
    @Suppress("DEPRECATION")
    internal fun signerReadFlags(sdk: Int): Int =
        if (sdk >= Build.VERSION_CODES.P) PackageManager.GET_SIGNING_CERTIFICATES or PackageManager.GET_SIGNATURES
        else PackageManager.GET_SIGNATURES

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

    /** The [certificateHashes] of an installed app. Empty when the system does not show the app or gives none. */
    internal fun certificateHashes(packages: PackageManager, packageName: String): Set<String> = runCatching {
        certificateHashes(packages.getPackageInfo(packageName, SIGNER_FLAG))
    }.getOrDefault(emptySet())

    private fun Signature.sha256(): String =
        MessageDigest.getInstance("SHA-256").digest(toByteArray()).joinToString("") { "%02x".format(it) }
}
