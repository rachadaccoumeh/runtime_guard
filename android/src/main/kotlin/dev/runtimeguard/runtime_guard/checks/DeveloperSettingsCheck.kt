package dev.runtimeguard.runtime_guard.checks

import android.content.Context
import android.provider.Settings
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.Threat

/** Developer options, USB debugging and wireless debugging. */
internal object DeveloperSettingsCheck {
    /** Not a public constant. The key is readable by its name. */
    private const val WIRELESS_DEBUGGING_KEY = "adb_wifi_enabled"

    fun checkAdb(context: Context): CheckResultMessage = verdict(
        Threat.ADB_ENABLED,
        buildList {
            if (isOn(context, Settings.Global.ADB_ENABLED)) add("usb_debugging")
            if (isOn(context, WIRELESS_DEBUGGING_KEY)) add("wireless_debugging")
        },
    )

    fun checkDeveloperMode(context: Context): CheckResultMessage = verdict(
        Threat.DEV_MODE,
        if (isOn(context, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED)) listOf("developer_options") else emptyList(),
    )

    private fun isOn(context: Context, key: String): Boolean =
        runCatching { Settings.Global.getInt(context.contentResolver, key, 0) == 1 }.getOrDefault(false)
}
