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
 * by package name, or by a set of permissions that the app requests.
 *
 * The check sees only the apps that the system shows to this app (see
 * the README for the manifest entry). It never reports "clean" when it
 * sees no other app.
 *
 * Each reason ends with the package name of the app that it is about.
 */
internal object SuspiciousAppCheck {
    private const val BLOCKED_APP = "blocked_app:"
    private const val RISKY_PERMISSIONS = "risky_permissions:"

    /** What the check needs to know about one installed app. */
    data class InstalledApp(
        val packageName: String,
        val isSystemApp: Boolean,
        val installer: String?,
        val requestedPermissions: Set<String>,
    )

    fun check(context: Context, config: NativeConfigMessage): CheckResultMessage {
        val blockedNames = config.androidBlockedPackageNames.toSet()
        val riskySets = config.androidRiskyPermissionSets.map { it.toSet() }.filter { it.isNotEmpty() }
        if (blockedNames.isEmpty() && riskySets.isEmpty()) {
            return result(Threat.MALWARE, CheckState.UNKNOWN, "not_configured")
        }
        val packages = context.packageManager
        val others = packages.visiblePackages().filter { it.packageName != context.packageName }
        val apps = others.map { it.toInstalledApp(packages) }
        val probed = blockedNames.filter(packages::isInstalled)
        val signals = (probed.map { BLOCKED_APP + it } +
            signals(apps, blockedNames, riskySets, config.androidTrustedAppSources.toSet())).distinct()
        return when {
            signals.isNotEmpty() -> result(Threat.MALWARE, CheckState.DETECTED, *signals.toTypedArray())
            apps.none { !it.isSystemApp } -> result(Threat.MALWARE, CheckState.UNKNOWN, "no_visible_apps")
            else -> result(Threat.MALWARE, CheckState.CLEAN)
        }
    }

    /**
     * A blocked name always gives a signal. The permission rule skips
     * system apps and apps from a trusted source.
     */
    fun signals(
        apps: List<InstalledApp>,
        blockedNames: Set<String>,
        riskySets: List<Set<String>>,
        trustedSources: Set<String>,
    ): List<String> = buildList {
        for (app in apps) {
            if (app.packageName in blockedNames) add(BLOCKED_APP + app.packageName)
            val isExempt = app.isSystemApp || app.installer in trustedSources
            if (!isExempt && riskySets.any(app.requestedPermissions::containsAll)) {
                add(RISKY_PERMISSIONS + app.packageName)
            }
        }
    }

    private fun PackageManager.visiblePackages(): List<PackageInfo> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
        } else {
            @Suppress("DEPRECATION")
            getInstalledPackages(PackageManager.GET_PERMISSIONS)
        }

    private fun PackageInfo.toInstalledApp(packages: PackageManager) = InstalledApp(
        packageName = packageName,
        isSystemApp = ((applicationInfo?.flags ?: 0) and ApplicationInfo.FLAG_SYSTEM) != 0,
        installer = packages.installerOf(packageName),
        requestedPermissions = requestedPermissions?.toSet().orEmpty(),
    )

    private fun PackageManager.installerOf(packageName: String): String? = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            getInstallSourceInfo(packageName).let { it.initiatingPackageName ?: it.installingPackageName }
        } else {
            @Suppress("DEPRECATION")
            getInstallerPackageName(packageName)
        }
    }.getOrNull()
}
