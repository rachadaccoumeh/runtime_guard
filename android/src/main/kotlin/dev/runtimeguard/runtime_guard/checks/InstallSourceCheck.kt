package dev.runtimeguard.runtime_guard.checks

import android.content.Context
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.CheckState
import dev.runtimeguard.runtime_guard.NativeConfigMessage
import dev.runtimeguard.runtime_guard.Threat

/**
 * Finds the app that installed this app.
 *
 * Limit: no installer is also the result for an install with adb and for
 * a system app, so a development install reports "detected".
 */
internal object InstallSourceCheck {
    fun check(context: Context, config: NativeConfigMessage): CheckResultMessage {
        val installer = InstallSourceReader.facts(context.packageManager, context.packageName).installer
        val allowed = config.androidAllowedInstallers + InstallSourceReader.GOOGLE_PLAY
        return when (installer) {
            null -> result(Threat.UNOFFICIAL_STORE, CheckState.DETECTED, "installer_unknown")
            in allowed -> result(Threat.UNOFFICIAL_STORE, CheckState.CLEAN)
            else -> result(Threat.UNOFFICIAL_STORE, CheckState.DETECTED, "installer:$installer")
        }
    }
}
