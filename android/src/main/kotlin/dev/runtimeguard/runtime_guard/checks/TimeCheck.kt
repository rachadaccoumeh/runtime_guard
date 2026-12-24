package dev.runtimeguard.runtime_guard.checks

import android.content.Context
import android.os.Build
import android.os.SystemClock
import android.os.UserManager
import android.provider.Settings
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.NativeConfigMessage
import dev.runtimeguard.runtime_guard.Threat
import java.io.File
import java.io.IOException

/**
 * Compares the device clock with a trusted time that the app supplies
 * from its server (see [ClockRule]). The trusted time is saved with a
 * clock that the user cannot set and that also counts the time in sleep.
 *
 * Limit: after a restart of the device only a lower limit of the real time
 * is known, so a clock that is ahead gives "unknown". The reason
 * "automatic_time_off" is added to any result when the user turned off
 * automatic time.
 */
internal object TimeCheck {
    private const val RECORD_FILE = "runtime_guard_clock.record"
    private const val BOOT_ID_FILE = "/proc/sys/kernel/random/boot_id"

    // One for the process: all Flutter engines share the record.
    private val store = ClockRecordStore(SystemClock::elapsedRealtime, System::currentTimeMillis)

    fun setTrustedTime(serverEpochMilliseconds: Long) = store.setTrustedTime(serverEpochMilliseconds)

    /** Writes the trusted time. It never throws: each check tries again. */
    fun saveTrustedTime(context: Context) {
        runCatching { store.save(device(context)) }
    }

    fun check(context: Context, config: NativeConfigMessage): CheckResultMessage {
        val answer = store.check(device(context), config.timeToleranceSeconds * 1000, Build.TIME)
        // "Automatic time off" alone is not a wrong clock: it explains a
        // result, but it never decides it.
        val setting = if (isAutomaticTimeOn(context)) null else "automatic_time_off"
        return CheckResultMessage(Threat.TIME_SPOOFING, answer.state, listOfNotNull(answer.reason, setting))
    }

    private fun device(context: Context) = ClockDevice(
        file = { recordFile(context) },
        bootId = { readLinesOrNull(BOOT_ID_FILE)?.firstOrNull()?.trim().orEmpty() },
        deviceId = { runCatching { DeviceIdReader.androidId(context) }.getOrNull().orEmpty() },
    )

    private fun recordFile(context: Context): File {
        // Before the first unlock, a file of the app looks like a file that is not there.
        if (!context.getSystemService(UserManager::class.java).isUserUnlocked) {
            throw IOException("The storage of the app is locked.")
        }
        return File(context.noBackupFilesDir, RECORD_FILE)
    }

    private fun isAutomaticTimeOn(context: Context): Boolean =
        Settings.Global.getInt(context.contentResolver, Settings.Global.AUTO_TIME, 1) == 1
}
