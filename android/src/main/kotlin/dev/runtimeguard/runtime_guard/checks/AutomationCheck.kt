package dev.runtimeguard.runtime_guard.checks

import android.app.ActivityManager
import android.content.Context
import android.os.Build
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.Threat

/**
 * Signals of a UI automation tool.
 *
 * Limit: a renamed automation app is not found.
 */
internal object AutomationCheck {
    private val AUTOMATION_PACKAGES = listOf(
        "io.appium.uiautomator2.server",
        "io.appium.uiautomator2.server.test",
        "io.appium.settings",
    )

    fun check(context: Context): CheckResultMessage = verdict(
        Threat.AUTOMATION,
        buildList {
            if (ActivityManager.isUserAMonkey()) add("monkey")
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && ActivityManager.isRunningInUserTestHarness()) {
                add("test_harness")
            }
            AUTOMATION_PACKAGES
                .filter { context.packageManager.isInstalled(it) }
                .forEach { add("package:$it") }
        },
    )
}
