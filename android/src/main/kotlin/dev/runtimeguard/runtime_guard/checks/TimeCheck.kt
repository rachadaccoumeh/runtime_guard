package dev.runtimeguard.runtime_guard.checks

import android.content.Context
import android.os.SystemClock
import android.provider.Settings
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.CheckState
import dev.runtimeguard.runtime_guard.NativeConfigMessage
import dev.runtimeguard.runtime_guard.Threat
import kotlin.math.abs

/**
 * Compares the device clock with a trusted time that the app supplies
 * from its server. The anchor uses a clock that the user cannot set and
 * that also counts the time in sleep.
 *
 * Limit: the anchor is lost when the process ends. Without an anchor the
 * result is "unknown".
 */
internal object TimeCheck {
    @Volatile private var anchorServerMilliseconds = 0L
    @Volatile private var anchorElapsedMilliseconds = 0L

    fun setTrustedTime(serverEpochMilliseconds: Long) {
        anchorServerMilliseconds = serverEpochMilliseconds
        anchorElapsedMilliseconds = SystemClock.elapsedRealtime()
    }

    fun check(context: Context, config: NativeConfigMessage): CheckResultMessage {
        val skew = skewMilliseconds()
        val signals = buildList {
            if (skew != null && abs(skew) > config.timeToleranceSeconds * 1000) add("clock_skew")
            if (!isAutomaticTimeOn(context)) add("automatic_time_off")
        }
        return when {
            signals.isNotEmpty() -> result(Threat.TIME_SPOOFING, CheckState.DETECTED, *signals.toTypedArray())
            skew == null -> result(Threat.TIME_SPOOFING, CheckState.UNKNOWN, "no_trusted_time")
            else -> result(Threat.TIME_SPOOFING, CheckState.CLEAN)
        }
    }

    private fun skewMilliseconds(): Long? {
        if (anchorElapsedMilliseconds == 0L) return null
        val trustedNow = anchorServerMilliseconds + (SystemClock.elapsedRealtime() - anchorElapsedMilliseconds)
        return System.currentTimeMillis() - trustedNow
    }

    private fun isAutomaticTimeOn(context: Context): Boolean =
        Settings.Global.getInt(context.contentResolver, Settings.Global.AUTO_TIME, 1) == 1
}
