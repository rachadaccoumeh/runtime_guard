package dev.runtimeguard.runtime_guard.checks

import android.app.KeyguardManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.CheckState
import dev.runtimeguard.runtime_guard.Threat

/** The device has no PIN, pattern, password or biometric screen lock. */
internal object ScreenLockCheck {
    fun check(context: Context): CheckResultMessage {
        val keyguard = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
            ?: return result(Threat.PASSCODE, CheckState.UNKNOWN, "keyguard_unavailable")
        return classify(
            isDeviceSecure = keyguard.isDeviceSecure,
            hasSecureLockScreen = context.packageManager.hasSystemFeature(PackageManager.FEATURE_SECURE_LOCK_SCREEN),
            sdk = Build.VERSION.SDK_INT,
        )
    }

    /**
     * Many TVs have no secure lock screen, so the user cannot set one.
     * Android 7 to 9 do not know the feature, so there a missing feature
     * proves nothing.
     */
    internal fun classify(isDeviceSecure: Boolean, hasSecureLockScreen: Boolean, sdk: Int): CheckResultMessage = when {
        isDeviceSecure -> result(Threat.PASSCODE, CheckState.CLEAN)
        sdk >= Build.VERSION_CODES.Q && !hasSecureLockScreen ->
            result(Threat.PASSCODE, CheckState.NOT_SUPPORTED, "no_secure_lock_screen_feature")
        else -> result(Threat.PASSCODE, CheckState.DETECTED, "no_screen_lock")
    }
}
