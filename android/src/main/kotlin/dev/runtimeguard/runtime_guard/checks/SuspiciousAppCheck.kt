package dev.runtimeguard.runtime_guard.checks

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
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
        // The certificates make the answer larger, so they are read only for the signer rule.
        val signerFlag = if (blockedSigners.isEmpty()) 0 else IntegrityCheck.SIGNER_FLAG
        // The names are also asked one by one below, so a list that cannot be read does not hide them.
        val list = AppList.read(packages, PackageManager.GET_PERMISSIONS or signerFlag)
        val apps = list?.apps.orEmpty().filter { it.packageName != context.packageName }.map { it.toInstalledApp() }
        val probed = blockedNames.filter(packages::isInstalled).map { BLOCKED_APP + it } +
            watchedNames.filter(packages::isInstalled).map { WATCHED_APP + it }
        val found = (probed +
            signals(apps, blockedNames, riskySets, config.androidTrustedAppSources.toSet(), blockedSigners) {
                packages.installerOf(it)
            }).distinct()
        val (signals, unreadable) = AcceptedApps.remove(found, config.androidAcceptedApps) {
            IntegrityCheck.certificateHashes(packages, it)
        }
        return verdict(
            Threat.MALWARE,
            signals,
            unreadable.ifEmpty { listOfNotNull(listProblem(list?.isComplete, hasUserApp = apps.any { !it.isSystemApp })) },
        )
    }

    /**
     * Why the app list is no answer, or null when it is one.
     *
     * @param isComplete null when the system gave no list
     */
    internal fun listProblem(isComplete: Boolean?, hasUserApp: Boolean): String? = when {
        isComplete == null -> "app_list_unreadable"
        !hasUserApp -> "no_visible_apps"
        !isComplete -> "app_list_incomplete"
        else -> null
    }

    /**
     * A blocked name or signer always gives a signal. The permission rule
     * skips system apps and apps from a trusted source.
     *
     * @param installerOf the name of the app that installed a package. It is
     *   one call to the system for each app, so only an app with the
     *   permissions of a set needs it.
     */
    fun signals(
        apps: List<InstalledApp>,
        blockedNames: Set<String>,
        riskySets: List<Set<String>>,
        trustedSources: Set<String>,
        blockedSigners: Set<String> = emptySet(),
        installerOf: (packageName: String) -> String? = { null },
    ): List<String> = buildList {
        for (app in apps) {
            if (app.packageName in blockedNames) add(BLOCKED_APP + app.packageName)
            if (app.signerHashes.any(blockedSigners::contains)) add(BLOCKED_SIGNER + app.packageName)
            if (app.isSystemApp) continue
            val reason = when {
                riskySets.any(app.grantedPermissions::containsAll) -> RISKY_PERMISSIONS_GRANTED
                riskySets.any(app.requestedPermissions::containsAll) -> RISKY_PERMISSIONS
                else -> continue
            }
            if (trustedSources.isEmpty() || installerOf(app.packageName) !in trustedSources) add(reason + app.packageName)
        }
    }

    private fun PackageInfo.toInstalledApp() = InstalledApp(
        packageName = packageName,
        isSystemApp = ((applicationInfo?.flags ?: 0) and ApplicationInfo.FLAG_SYSTEM) != 0,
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
