package dev.runtimeguard.runtime_guard.checks

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationManager
import android.os.Build
import android.os.SystemClock
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.CheckState
import dev.runtimeguard.runtime_guard.Threat

/**
 * Reads the mock flag of the last known location. The check never asks
 * for a permission: it works only when the app already has a location
 * permission.
 *
 * Limits: root and hook tools can clear the mock flag. An external GNSS
 * receiver that works as a mock provider also reports "detected".
 */
internal object LocationCheck {
    private const val MAXIMUM_AGE_NANOSECONDS = 5 * 60 * 1_000_000_000L

    private val LOCATION_PERMISSIONS = listOf(
        Manifest.permission.ACCESS_FINE_LOCATION,
        Manifest.permission.ACCESS_COARSE_LOCATION,
    )

    @SuppressLint("MissingPermission")
    fun check(context: Context): CheckResultMessage {
        val hasPermission = LOCATION_PERMISSIONS.any {
            context.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED
        }
        if (!hasPermission) return result(Threat.LOCATION_SPOOFING, CheckState.UNKNOWN, "no_location_permission")
        val manager = context.getSystemService(LocationManager::class.java)
        val locations = manager.getProviders(true).mapNotNull { provider ->
            runCatching { manager.getLastKnownLocation(provider) }.getOrNull()
        }
        // An old fix can be from a mock provider that is no longer active.
        val recent = locations.filter(::isRecent)
        return when {
            recent.isEmpty() -> result(Threat.LOCATION_SPOOFING, CheckState.UNKNOWN, "no_recent_location")
            recent.any { it.isMockCompat() } -> result(Threat.LOCATION_SPOOFING, CheckState.DETECTED, "mock_location")
            else -> result(Threat.LOCATION_SPOOFING, CheckState.CLEAN)
        }
    }

    private fun isRecent(location: Location): Boolean =
        SystemClock.elapsedRealtimeNanos() - location.elapsedRealtimeNanos <= MAXIMUM_AGE_NANOSECONDS

    private fun Location.isMockCompat(): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            isMock
        } else {
            @Suppress("DEPRECATION")
            isFromMockProvider
        }
}
