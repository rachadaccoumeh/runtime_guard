package dev.runtimeguard.runtime_guard.checks

import android.Manifest
import android.annotation.SuppressLint
import android.app.AppOpsManager
import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationManager
import android.os.Build
import android.os.SystemClock
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.CheckState
import dev.runtimeguard.runtime_guard.Threat

/**
 * Finds a fake location with 2 sources:
 *
 * - The mock mark of each recent location. The system sets this mark
 *   itself on each location from a mock provider, so a fake GPS app
 *   cannot remove it.
 * - The app that the device has selected as its mock location app.
 *
 * The check never asks for a permission. The mock mark needs a location
 * permission that the app already has. The selected app is read without
 * one.
 *
 * Limits: a rooted device, a hook framework or an app-cloning host can
 * remove the mock mark inside this app. Use this check together with the
 * root, hook, clone, emulator and integrity checks. An external
 * satellite receiver that works as a mock provider also reports
 * "detected".
 */
internal object LocationCheck {
    private const val MAXIMUM_AGE_NANOSECONDS = 5 * 60 * 1_000_000_000L
    private const val MOCK_PERMISSION = "android.permission.ACCESS_MOCK_LOCATION"

    /** Old versions of the fused location provider mark a mock location with this extra. */
    private const val MOCK_EXTRA = "mockLocation"

    private val LOCATION_PERMISSIONS = listOf(
        Manifest.permission.ACCESS_FINE_LOCATION,
        Manifest.permission.ACCESS_COARSE_LOCATION,
    )

    /**
     * @param newLocation a location that a listener received now, or null for a scan
     */
    @SuppressLint("MissingPermission")
    fun check(context: Context, newLocation: Location? = null): CheckResultMessage {
        val selectedApps = selectedMockApps(context).map { "mock_app_selected:$it" }
        if (!hasLocationPermission(context)) {
            return if (selectedApps.isEmpty()) {
                result(Threat.LOCATION_SPOOFING, CheckState.UNKNOWN, "no_location_permission")
            } else {
                verdict(Threat.LOCATION_SPOOFING, selectedApps)
            }
        }
        val manager = context.getSystemService(LocationManager::class.java)
        val lastKnown = manager.getProviders(true).mapNotNull { provider ->
            runCatching { manager.getLastKnownLocation(provider) }.getOrNull()
        }
        // An old location can be from a mock provider that is no longer active.
        val recent = (lastKnown + listOfNotNull(newLocation)).filter(::isRecent)
        val signals = (if (recent.any(::isMock)) listOf("mock_location") else emptyList()) + selectedApps
        return when {
            signals.isNotEmpty() -> verdict(Threat.LOCATION_SPOOFING, signals)
            recent.isEmpty() -> result(Threat.LOCATION_SPOOFING, CheckState.UNKNOWN, "no_recent_location")
            else -> result(Threat.LOCATION_SPOOFING, CheckState.CLEAN)
        }
    }

    fun isMock(location: Location): Boolean {
        val hasMockMark = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            location.isMock
        } else {
            @Suppress("DEPRECATION")
            location.isFromMockProvider
        }
        return hasMockMark || location.extras?.getBoolean(MOCK_EXTRA, false) == true
    }

    /**
     * The visible apps that request the mock location permission and that
     * the device permits to give mock locations. Developer options
     * permits one app. The system shows this app only when the manifest
     * makes it visible (see the README).
     */
    private fun selectedMockApps(context: Context): List<String> {
        val appOps = context.getSystemService(AppOpsManager::class.java) ?: return emptyList()
        return context.packageManager.packagesWithMockPermission()
            .filter { it.packageName != context.packageName }
            .filter { info -> info.applicationInfo?.uid?.let { isMockPermitted(appOps, it, info.packageName) } == true }
            .map { it.packageName }
    }

    /** A system that does not let the app read the setting gives "not permitted". */
    private fun isMockPermitted(appOps: AppOpsManager, uid: Int, packageName: String): Boolean = runCatching {
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            appOps.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_MOCK_LOCATION, uid, packageName)
        } else {
            @Suppress("DEPRECATION")
            appOps.checkOpNoThrow(AppOpsManager.OPSTR_MOCK_LOCATION, uid, packageName)
        }
        mode == AppOpsManager.MODE_ALLOWED
    }.getOrDefault(false)

    private fun PackageManager.packagesWithMockPermission(): List<PackageInfo> {
        val installed = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
        } else {
            @Suppress("DEPRECATION")
            getInstalledPackages(PackageManager.GET_PERMISSIONS)
        }
        return installed.filter { it.requestedPermissions?.contains(MOCK_PERMISSION) == true }
    }

    private fun hasLocationPermission(context: Context): Boolean = LOCATION_PERMISSIONS.any {
        context.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED
    }

    fun isRecent(location: Location): Boolean =
        SystemClock.elapsedRealtimeNanos() - location.elapsedRealtimeNanos <= MAXIMUM_AGE_NANOSECONDS
}
