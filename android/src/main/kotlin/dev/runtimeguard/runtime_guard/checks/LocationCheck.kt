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
import android.os.IBinder
import android.os.SystemClock
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.CheckState
import dev.runtimeguard.runtime_guard.Threat

/**
 * Finds a fake location with 6 sources:
 *
 * - The mock mark of each recent location. The system sets this mark
 *   itself on each location from a mock provider, so a fake GPS app
 *   cannot remove it.
 * - The app that the device has selected as its mock location app.
 * - The satellite provider of the system. A test provider that replaces
 *   it and does not declare that it needs satellites is not the real one.
 * - A self-test of the location class, see [LocationSelfTest]. It finds
 *   a hook inside this process that changes positions or hides the mark.
 * - The object through which this process talks to the location service,
 *   and the provider list of that service. An app-cloning host with a
 *   location function answers in the place of the system.
 * - The creation time of each location. A cloning host makes its
 *   locations inside this process, with no mock mark and with a creation
 *   time that the system never gives.
 *
 * The check never asks for a permission. The mock mark needs a location
 * permission that the app already has. The other 3 sources are read
 * without one.
 *
 * Limits: a rooted device with a changed system, or an app-cloning host
 * that hides its objects and gives complete locations, can give a false
 * location with no sign. Use this check together with the
 * root, hook, clone, emulator and integrity checks. An external
 * satellite receiver that works as a mock provider also reports
 * "detected".
 */
internal object LocationCheck {
    private const val MAXIMUM_AGE_NANOSECONDS = 5 * 60 * 1_000_000_000L
    private const val MOCK_PERMISSION = "android.permission.ACCESS_MOCK_LOCATION"

    /** Old versions of the fused location provider mark a mock location with this extra. */
    private const val MOCK_EXTRA = "mockLocation"

    private const val LOCATION_SERVICE_INTERFACE = "android.location.ILocationManager"

    /** The class of each object through which an app talks to a service of the system. */
    private const val SYSTEM_SERVICE_OBJECT_CLASS = "android.os.BinderProxy"

    /** The location service is not ready in the first second after the device start. */
    private const val MINIMUM_CREATION_NANOSECONDS = 1_000_000_000L

    private val LOCATION_PERMISSIONS = listOf(
        Manifest.permission.ACCESS_FINE_LOCATION,
        Manifest.permission.ACCESS_COARSE_LOCATION,
    )

    /**
     * @param newLocation a location that a listener received now, or null for a scan
     */
    @SuppressLint("MissingPermission")
    fun check(context: Context, newLocation: Location? = null): CheckResultMessage {
        val manager = context.getSystemService(LocationManager::class.java)
        val mockApps = mockAppSetting(context)
        val isServiceReplaced = isLocationServiceReplaced()
        val setupSignals = listOfNotNull(
            "location_class_hooked".takeIf { LocationSelfTest.isLocationClassHooked() },
            "location_method_native".takeIf { LocationSelfTest.hasNativeLocationMethod() },
            "satellite_provider_replaced".takeIf { isSatelliteProviderReplaced(manager) },
            "location_service_replaced".takeIf { isServiceReplaced == true },
            "passive_provider_missing".takeIf {
                isPassiveProviderMissing(runCatching { manager.allProviders }.getOrNull())
            },
        ) + mockApps.selected.map { "mock_app_selected:$it" }
        if (!hasLocationPermission(context)) {
            return if (setupSignals.isEmpty()) {
                result(Threat.LOCATION_SPOOFING, CheckState.UNKNOWN, "no_location_permission")
            } else {
                verdict(Threat.LOCATION_SPOOFING, setupSignals)
            }
        }
        val lastKnown = manager.getProviders(true).mapNotNull { provider ->
            runCatching { manager.getLastKnownLocation(provider) }.getOrNull()
        }
        // An old location can be from a mock provider that is no longer active.
        val known = lastKnown + listOfNotNull(newLocation)
        val recent = known.filter(::isRecent)
        val signals = listOfNotNull(
            "mock_location".takeIf { recent.any(::isMock) },
            "location_creation_time_invalid".takeIf { known.any { isCreationTimeInvalid(it.elapsedRealtimeNanos) } },
        ) + setupSignals
        return verdict(
            Threat.LOCATION_SPOOFING,
            signals,
            unreadableSources(recent.isEmpty(), mockApps.isUnreadable, isServiceReplaced == null),
        )
    }

    /** A source that gives no answer is not a clean answer. */
    fun unreadableSources(
        hasNoRecentLocation: Boolean,
        isMockAppSettingUnreadable: Boolean,
        isLocationServiceUnreadable: Boolean,
    ): List<String> = listOfNotNull(
        "no_recent_location".takeIf { hasNoRecentLocation },
        "mock_app_setting_unreadable".takeIf { isMockAppSettingUnreadable },
        "location_service_unreadable".takeIf { isLocationServiceUnreadable },
    )

    /**
     * The system gives each location a creation time, counted from the
     * device start. A cloning host that makes its locations inside this
     * process leaves this value at 0 or gives it one fixed small value.
     */
    fun isCreationTimeInvalid(elapsedRealtimeNanos: Long): Boolean =
        elapsedRealtimeNanos < MINIMUM_CREATION_NANOSECONDS

    /**
     * The system has the passive provider on each device and shows it to
     * each app. Some cloning hosts answer with a fixed list that does not
     * have it. A list that cannot be read, or an empty list, gives no signal.
     */
    fun isPassiveProviderMissing(providers: List<String>?): Boolean =
        !providers.isNullOrEmpty() && LocationManager.PASSIVE_PROVIDER !in providers

    /**
     * An app talks to the location service through an object of one fixed
     * system class, and this object has no interface inside the app
     * process. A cloning host with a location function puts its own object
     * in this place, so that it can answer in the place of the system.
     *
     * Null when the system does not let the app read the object.
     */
    private fun isLocationServiceReplaced(): Boolean? = runCatching {
        val service = Class.forName("android.os.ServiceManager")
            .getMethod("getService", String::class.java)
            .invoke(null, Context.LOCATION_SERVICE) as? IBinder
        service?.let {
            isServiceObjectReplaced(it.javaClass.name, it.queryLocalInterface(LOCATION_SERVICE_INTERFACE) != null)
        }
    }.getOrNull()

    fun isServiceObjectReplaced(className: String, hasLocalInterface: Boolean): Boolean =
        className != SYSTEM_SERVICE_OBJECT_CLASS || hasLocalInterface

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
     * The real satellite provider declares that it needs satellites in
     * each Android version. A test provider with other values has taken
     * its place. A test provider that copies the real values is not
     * found here. A failed read gives no signal.
     */
    private fun isSatelliteProviderReplaced(manager: LocationManager): Boolean = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            manager.getProviderProperties(LocationManager.GPS_PROVIDER)?.hasSatelliteRequirement() == false
        } else {
            @Suppress("DEPRECATION")
            manager.getProvider(LocationManager.GPS_PROVIDER)?.requiresSatellite() == false
        }
    }.getOrDefault(false)

    /**
     * The visible apps that request the mock location permission and that
     * the device permits to give mock locations. Developer options
     * permits one app. The system shows this app only when the manifest
     * makes it visible (see the README).
     */
    private fun mockAppSetting(context: Context): MockAppSetting {
        val appOps = context.getSystemService(AppOpsManager::class.java)
            ?: return MockAppSetting(emptyList(), isUnreadable = true)
        val answers = context.packageManager.packagesWithMockPermission()
            .filter { it.packageName != context.packageName }
            .associate { info -> info.packageName to info.applicationInfo?.uid?.let { isMockPermitted(appOps, it, info.packageName) } }
        return MockAppSetting(
            selected = answers.filterValues { it == true }.keys.toList(),
            isUnreadable = answers.values.any { it == null },
        )
    }

    /** [isUnreadable] is true when the system did not let the app read the setting of an app. */
    private class MockAppSetting(val selected: List<String>, val isUnreadable: Boolean)

    /** Null when the system does not let the app read the setting. */
    private fun isMockPermitted(appOps: AppOpsManager, uid: Int, packageName: String): Boolean? = runCatching {
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            appOps.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_MOCK_LOCATION, uid, packageName)
        } else {
            @Suppress("DEPRECATION")
            appOps.checkOpNoThrow(AppOpsManager.OPSTR_MOCK_LOCATION, uid, packageName)
        }
        mode == AppOpsManager.MODE_ALLOWED
    }.getOrNull()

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
