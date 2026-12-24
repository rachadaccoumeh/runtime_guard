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
 * result is "unknown". The reason "automatic_time_off" is added to any
 * result when the user turned off automatic time.
 */
internal object TimeCheck {
    /**
     * The trusted time and the elapsed time of the same moment. One object,
     * so a check that runs during a change never mixes an old and a new value.
     */
    internal class Anchor(private val serverMilliseconds: Long, private val elapsedMilliseconds: Long) {
        fun skewMilliseconds(deviceNow: Long, elapsedNow: Long): Long =
            deviceNow - (serverMilliseconds + (elapsedNow - elapsedMilliseconds))
    }

    @Volatile private var anchor: Anchor? = null

    fun setTrustedTime(serverEpochMilliseconds: Long) {
        anchor = Anchor(serverEpochMilliseconds, SystemClock.elapsedRealtime())
    }

    fun check(context: Context, config: NativeConfigMessage): CheckResultMessage {
        val skew = anchor?.skewMilliseconds(System.currentTimeMillis(), SystemClock.elapsedRealtime())
        // "Automatic time off" alone is not a wrong clock: it explains a
        // result, but it never decides it.
        val setting = if (isAutomaticTimeOn(context)) emptyArray<String>() else arrayOf("automatic_time_off")
        return when {
            skew == null -> result(Threat.TIME_SPOOFING, CheckState.UNKNOWN, "no_trusted_time", *setting)
            abs(skew) > config.timeToleranceSeconds * 1000 ->
                result(Threat.TIME_SPOOFING, CheckState.DETECTED, "clock_skew", *setting)
            else -> result(Threat.TIME_SPOOFING, CheckState.CLEAN, *setting)
        }
    }

    private fun isAutomaticTimeOn(context: Context): Boolean =
        Settings.Global.getInt(context.contentResolver, Settings.Global.AUTO_TIME, 1) == 1
}
