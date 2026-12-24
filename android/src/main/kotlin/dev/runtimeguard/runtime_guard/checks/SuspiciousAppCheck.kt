package dev.runtimeguard.runtime_guard.checks

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.CheckState
import dev.runtimeguard.runtime_guard.NativeConfigMessage
import dev.runtimeguard.runtime_guard.Threat

/**
 * Finds other installed apps that the configuration names as unsafe:
 * by package name, by signing certificate, or by a set of permissions.
 * A permission set that the app has is one reason. A set that the app
 * only requests is a different reason, which the Dart side counts as weak.
 * A watched name is reported in the same way, also weak.
 *
 * The check sees only the apps that the system shows to this app (see
 * the README for the manifest entry). It never reports "clean" when it
 * sees no other app.
 *
 * Each reason ends with the package name of the app that it is about.
 */
internal object SuspiciousAppCheck {
    private const val BLOCKED_APP = "blocked_app:"
    private const val WATCHED_APP = "watched_app:"
    private const val BLOCKED_SIGNER = "blocked_signer:"
    private const val RISKY_PERMISSIONS = "risky_permissions:"
    private const val RISKY_PERMISSIONS_GRANTED = "risky_permissions_granted:"

    /** What the check needs to know about one installed app. */
    data class InstalledApp(
        val packageName: String,
        val isSystemApp: Boolean,
        val installer: String?,
        val requestedPermissions: Set<String>,
        val grantedPermissions: Set<String> = emptySet(),
        val signerHashes: Set<String> = emptySet(),
    )

    fun check(context: Context, config: NativeConfigMessage): CheckResultMessage {
        val blockedNames = config.androidBlockedPackageNames.toSet()
        val watchedNames = config.androidWatchedPackageNames.toSet() - blockedNames
        val riskySets = config.androidRiskyPermissionSets.map { it.toSet() }.filter { it.isNotEmpty() }
        val blockedSigners = config.androidBlockedSigningCertificateHashes.map(IntegrityCheck::normalizeHash).toSet()
        if (blockedNames.isEmpty() && watchedNames.isEmpty() && riskySets.isEmpty() && blockedSigners.isEmpty()) {
            return result(Threat.MALWARE, CheckState.UNKNOWN, "not_configured")
        }
        // A wrong value in the configuration must not look like a rule that finds nothing.
        if (!blockedSigners.all(IntegrityCheck::isSha256Hex)) {
            return result(Threat.MALWARE, CheckState.UNKNOWN, "bad_hash_configuration")
        }
        val packages = context.packageManager
        val others = packages.visiblePackages(withSigners = blockedSigners.isNotEmpty())
            .filter { it.packageName != context.packageName }
        val apps = others.map { it.toInstalledApp(packages) }
        val probed = blockedNames.filter(packages::isInstalled).map { BLOCKED_APP + it } +
            watchedNames.filter(packages::isInstalled).map { WATCHED_APP + it }
        val found = (probed +
            signals(apps, blockedNames, riskySets, config.androidTrustedAppSources.toSet(), blockedSigners)).distinct()
        val (signals, unreadable) = AcceptedApps.remove(found, config.androidAcceptedApps) {
            IntegrityCheck.certificateHashes(packages, it)
        }
        return verdict(
            Threat.MALWARE,
            signals,
            unreadable.ifEmpty { if (apps.none { !it.isSystemApp }) listOf("no_visible_apps") else emptyList() },
        )
    }

    /**
     * A blocked name or signer always gives a signal. The permission rule
     * skips system apps and apps from a trusted source.
     */
    fun signals(
        apps: List<InstalledApp>,
        blockedNames: Set<String>,
        riskySets: List<Set<String>>,
        trustedSources: Set<String>,
        blockedSigners: Set<String> = emptySet(),
    ): List<String> = buildList {
        for (app in apps) {
            if (app.packageName in blockedNames) add(BLOCKED_APP + app.packageName)
            if (app.signerHashes.any(blockedSigners::contains)) add(BLOCKED_SIGNER + app.packageName)
            if (app.isSystemApp || app.installer in trustedSources) continue
            when {
                riskySets.any(app.grantedPermissions::containsAll) -> add(RISKY_PERMISSIONS_GRANTED + app.packageName)
                riskySets.any(app.requestedPermissions::containsAll) -> add(RISKY_PERMISSIONS + app.packageName)
            }
        }
    }

    /** The certificates make the answer larger, so they are read only for the signer rule. */
    private fun PackageManager.visiblePackages(withSigners: Boolean): List<PackageInfo> {
        val flags = PackageManager.GET_PERMISSIONS or if (withSigners) IntegrityCheck.SIGNER_FLAG else 0
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            @Suppress("DEPRECATION")
            getInstalledPackages(flags)
        }
    }

    private fun PackageInfo.toInstalledApp(packages: PackageManager) = InstalledApp(
        packageName = packageName,
        isSystemApp = ((applicationInfo?.flags ?: 0) and ApplicationInfo.FLAG_SYSTEM) != 0,
        installer = packages.installerOf(packageName),
        requestedPermissions = requestedPermissions?.toSet().orEmpty(),
        grantedPermissions = grantedPermissions(),
        signerHashes = IntegrityCheck.certificateHashes(this),
    )

    private fun PackageInfo.grantedPermissions(): Set<String> {
        val names = requestedPermissions ?: return emptySet()
        val flags = requestedPermissionsFlags ?: return emptySet()
        return names.filterIndexed { index, _ ->
            (flags.getOrElse(index) { 0 } and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
        }.toSet()
    }

    private fun PackageManager.installerOf(packageName: String): String? =
        runCatching { InstallSourceReader.facts(this, packageName).installer }.getOrNull()
}
