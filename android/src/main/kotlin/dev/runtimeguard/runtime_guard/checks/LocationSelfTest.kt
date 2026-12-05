package dev.runtimeguard.runtime_guard.checks

import android.location.Location
import android.os.Build
import android.os.Bundle
import android.os.Parcel
import java.lang.reflect.Method
import java.lang.reflect.Modifier

/**
 * Finds a hook on the location class inside this process.
 *
 * A tool that changes positions, or that hides the mock mark, replaces
 * methods of the location class. This test makes a location with known
 * values and reads them back: directly, from a copy, and from a parcel,
 * which is how the system gives a location to an app. A value that
 * differs shows a replaced method. The system never changes these
 * values, so a clean device cannot fail the test.
 *
 * Limit: a hook that changes only the locations of the system, or that
 * works outside this process, is not found.
 */
internal object LocationSelfTest {
    /** Not a provider of the system: a hook that renames providers changes it. */
    private const val PROVIDER = "runtime_guard_probe"
    private const val LATITUDE = 12.345678
    private const val LONGITUDE = -98.765432
    private const val ACCURACY = 7.5f
    private const val MOCK_EXTRA = "mockLocation"

    /** The methods that a tool replaces to change a position or to hide the mock mark. */
    private val GUARDED_METHODS = setOf(
        "isMock", "isFromMockProvider", "getExtras", "getProvider",
        "getLatitude", "getLongitude", "getAccuracy",
    )

    /**
     * True when the system reports one of the guarded methods as native.
     * The system has all of them in managed code. Some old hook frameworks
     * mark a method as native when they replace it.
     *
     * Limit: a current hook framework does not set this mark.
     */
    fun hasNativeLocationMethod(): Boolean = runCatching {
        hasNativeMethod(Location::class.java.declaredMethods.asList(), GUARDED_METHODS)
    }.getOrDefault(false)

    internal fun hasNativeMethod(methods: List<Method>, names: Set<String>): Boolean =
        methods.any { it.name in names && Modifier.isNative(it.modifiers) }

    fun isLocationClassHooked(): Boolean = runCatching {
        val probe = Location(PROVIDER).apply {
            latitude = LATITUDE
            longitude = LONGITUDE
            accuracy = ACCURACY
            extras = Bundle().apply { putBoolean(MOCK_EXTRA, true) }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) isMock = true
        }
        listOf(probe, Location(probe), fromParcel(probe)).any(::isChanged)
    }.getOrDefault(false)

    private fun isChanged(location: Location): Boolean =
        location.latitude != LATITUDE ||
            location.longitude != LONGITUDE ||
            location.accuracy != ACCURACY ||
            location.provider != PROVIDER ||
            location.extras?.getBoolean(MOCK_EXTRA) != true ||
            (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && !location.isMock)

    private fun fromParcel(location: Location): Location {
        val parcel = Parcel.obtain()
        try {
            location.writeToParcel(parcel, 0)
            parcel.setDataPosition(0)
            return Location.CREATOR.createFromParcel(parcel)
        } finally {
            parcel.recycle()
        }
    }
}
