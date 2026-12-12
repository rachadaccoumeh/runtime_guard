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
 * a system app, so a development install reports "detected". Since
 * Android 11, a written installer name with no real installer is also
 * "detected": a tool can write any name, for example Google Play.
 */
internal object InstallSourceCheck {
    fun check(context: Context, config: NativeConfigMessage): CheckResultMessage =
        decide(InstallSourceReader.facts(context.packageManager, context.packageName), config.androidAllowedInstallers)

    internal fun decide(facts: InstallSourceReader.Facts, allowedInstallers: List<String>): CheckResultMessage {
        if (facts.isWrittenNameOnly) {
            return result(Threat.UNOFFICIAL_STORE, CheckState.DETECTED, "installer_of_record_only")
        }
        val installer = facts.installer
        val allowed = allowedInstallers + InstallSourceReader.GOOGLE_PLAY
        return when (installer) {
            null -> result(Threat.UNOFFICIAL_STORE, CheckState.DETECTED, "installer_unknown")
            in allowed -> result(Threat.UNOFFICIAL_STORE, CheckState.CLEAN)
            else -> result(Threat.UNOFFICIAL_STORE, CheckState.DETECTED, "installer:$installer")
        }
    }
}
