package dev.runtimeguard.runtime_guard.checks

import android.content.Context
import android.os.Build
import android.provider.Settings
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.Threat

/** Developer options, USB debugging and wireless debugging. */
internal object DeveloperSettingsCheck {
    /** Not a public constant. The key is readable by its name. */
    private const val WIRELESS_DEBUGGING_KEY = "adb_wifi_enabled"

    /**
     * Android 17. From this version the system can give the value 0 to
     * all apps for these settings, whatever the real value is. So a 0 is
     * no answer there.
     */
    private const val FIRST_VERSION_THAT_HIDES_VALUES = 37

    fun checkAdb(context: Context): CheckResultMessage {
        val usb = isOn(context, Settings.Global.ADB_ENABLED)
        val wireless = isOn(context, WIRELESS_DEBUGGING_KEY)
        return verdict(
            Threat.ADB_ENABLED,
            signals = buildList {
                if (usb == true) add("usb_debugging")
                if (wireless == true) add("wireless_debugging")
            },
            unreadable = buildList {
                if (usb == null) add("usb_debugging_unreadable")
                if (wireless == null) add("wireless_debugging_unreadable")
            },
        )
    }

    fun checkDeveloperMode(context: Context): CheckResultMessage {
        val developerOptions = isOn(context, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED)
        return verdict(
            Threat.DEV_MODE,
            signals = if (developerOptions == true) listOf("developer_options") else emptyList(),
            unreadable = if (developerOptions == null) listOf("developer_options_unreadable") else emptyList(),
        )
    }

    /** Returns null when the system does not let the app read the setting. */
    private fun isOn(context: Context, key: String): Boolean? = answer(
        value = runCatching { Settings.Global.getInt(context.contentResolver, key, 0) }.getOrNull(),
        androidVersion = Build.VERSION.SDK_INT,
        isNegativeOn = key == Settings.Global.DEVELOPMENT_SETTINGS_ENABLED,
    )

    /**
     * The meaning of a setting [value], in the same way as the system reads
     * it: a shell can write other values than 0 and 1. A negative value is
     * "on" for the developer options and "off" for debugging. Null means that the value is no answer.
     */
    internal fun answer(value: Int?, androidVersion: Int, isNegativeOn: Boolean = false): Boolean? = when {
        value == null -> null
        value > 0 || (isNegativeOn && value < 0) -> true
        androidVersion >= FIRST_VERSION_THAT_HIDES_VALUES -> null
        else -> false
    }
}
