package dev.runtimeguard.runtime_guard.checks

import android.app.KeyguardManager
import android.content.Context
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.CheckState
import dev.runtimeguard.runtime_guard.Threat

/** The device has no PIN, pattern, password or biometric screen lock. */
internal object ScreenLockCheck {
    fun check(context: Context): CheckResultMessage {
        val keyguard = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
            ?: return result(Threat.PASSCODE, CheckState.UNKNOWN, "keyguard_unavailable")
        return verdict(Threat.PASSCODE, if (keyguard.isDeviceSecure) emptyList() else listOf("no_screen_lock"))
    }
}
