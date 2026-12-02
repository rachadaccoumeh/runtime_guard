package dev.runtimeguard.runtime_guard.checks

import android.content.Context
import android.os.Build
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
    private const val GOOGLE_PLAY = "com.android.vending"

    fun check(context: Context, config: NativeConfigMessage): CheckResultMessage {
        val installer = installerPackage(context)
        val allowed = config.androidAllowedInstallers + GOOGLE_PLAY
        return when (installer) {
            null -> result(Threat.UNOFFICIAL_STORE, CheckState.DETECTED, "installer_unknown")
            in allowed -> result(Threat.UNOFFICIAL_STORE, CheckState.CLEAN)
            else -> result(Threat.UNOFFICIAL_STORE, CheckState.DETECTED, "installer:$installer")
        }
    }

    private fun installerPackage(context: Context): String? {
        val packageManager = context.packageManager
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val source = packageManager.getInstallSourceInfo(context.packageName)
            // The initiating package cannot be changed after the install.
            source.initiatingPackageName ?: source.installingPackageName
        } else {
            @Suppress("DEPRECATION")
            packageManager.getInstallerPackageName(context.packageName)
        }
    }
}
