package dev.runtimeguard.runtime_guard.checks

import android.annotation.SuppressLint
import android.content.Context
import android.os.Build
import android.provider.Settings
import dev.runtimeguard.runtime_guard.DeviceIdKind
import dev.runtimeguard.runtime_guard.DeviceIdMessage

/**
 * Reads the identifier that the system gives to this app on this device.
 *
 * Since Android 8 the value is different for each signing key, each user
 * of the device and each device. It stays the same when the app is
 * removed and installed again. A factory reset or a new signing key gives
 * a new value.
 *
 * Limits: an app cannot keep a value of its own across an uninstall, so
 * the value that the app gives is never used here. A second user, a work
 * profile and an app that runs inside another app get a different value.
 * A device with root access can change the value.
 */
internal object DeviceIdReader {
    /** Before Android 8 all apps of one user get the same value. */
    private const val SHARED_SIGNAL = "shared_by_all_apps"

    /** The app gave an identifier that is not the identifier of the answer. */
    private const val DIFFERS_SIGNAL = "existing_id_differs"

    fun read(context: Context, existingId: String?): DeviceIdMessage = try {
        classify(androidId(context), Build.VERSION.SDK_INT, existingId)
    } catch (error: Throwable) {
        DeviceIdMessage(DeviceIdKind.UNKNOWN, null, listOf("error:${error.javaClass.simpleName}"))
    }

    fun classify(androidId: String?, sdk: Int, existingId: String? = null): DeviceIdMessage {
        val value = androidId?.trim().orEmpty()
        if (value.isEmpty()) return DeviceIdMessage(DeviceIdKind.UNKNOWN, null, listOf("android_id_unavailable"))
        val signals = buildList {
            if (sdk < Build.VERSION_CODES.O) add(SHARED_SIGNAL)
            if (!existingId.isNullOrBlank() && existingId.trim() != value) add(DIFFERS_SIGNAL)
        }
        return DeviceIdMessage(DeviceIdKind.ANDROID_ID, value, signals)
    }

    // The identifier is the purpose of this call. It is different for each app signing key.
    @SuppressLint("HardwareIds")
    private fun androidId(context: Context): String? =
        Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
}
