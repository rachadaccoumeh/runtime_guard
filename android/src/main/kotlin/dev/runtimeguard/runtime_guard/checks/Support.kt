package dev.runtimeguard.runtime_guard.checks

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.CheckState
import dev.runtimeguard.runtime_guard.NativeConfigMessage
import dev.runtimeguard.runtime_guard.Threat

/** One check: reads the device state and returns a result for one threat. */
internal typealias ThreatCheck = (Context, NativeConfigMessage) -> CheckResultMessage

internal fun result(threat: Threat, state: CheckState, vararg reasons: String) =
    CheckResultMessage(threat, state, reasons.toList())

/** Detected when at least one signal exists, clean when none exists. */
internal fun verdict(threat: Threat, signals: List<String>) =
    CheckResultMessage(threat, if (signals.isEmpty()) CheckState.CLEAN else CheckState.DETECTED, signals)

/**
 * Reads a system property. An empty string means "no value": a missing key
 * and a failed read are the same, and neither counts as a signal.
 */
internal fun systemProperty(key: String): String = try {
    Class.forName("android.os.SystemProperties")
        .getMethod("get", String::class.java)
        .invoke(null, key) as? String ?: ""
} catch (_: Throwable) {
    ""
}

/** Reads all lines of a file, or returns null when the file cannot be read. */
internal fun readLinesOrNull(path: String): List<String>? =
    runCatching { java.io.File(path).readLines() }.getOrNull()

/**
 * The result for a check that reads several sources: detected when a
 * signal exists, unknown when no signal exists and a source could not be
 * read, clean when all sources were read and gave no signal.
 */
internal fun verdict(threat: Threat, signals: List<String>, unreadable: List<String>) = when {
    signals.isNotEmpty() -> CheckResultMessage(threat, CheckState.DETECTED, signals)
    unreadable.isNotEmpty() -> CheckResultMessage(threat, CheckState.UNKNOWN, unreadable)
    else -> CheckResultMessage(threat, CheckState.CLEAN, emptyList())
}

/** True when the package is installed and visible (see the manifest queries block). */
internal fun PackageManager.isInstalled(packageName: String): Boolean = try {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(0))
    } else {
        @Suppress("DEPRECATION")
        getPackageInfo(packageName, 0)
    }
    true
} catch (_: PackageManager.NameNotFoundException) {
    false
}
