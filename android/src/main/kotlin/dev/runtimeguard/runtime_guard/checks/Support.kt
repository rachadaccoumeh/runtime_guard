package dev.runtimeguard.runtime_guard.checks

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.UserManager
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.CheckState
import dev.runtimeguard.runtime_guard.NativeConfigMessage
import dev.runtimeguard.runtime_guard.Threat
import java.io.File
import java.io.IOException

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
    runCatching { File(path).readLines() }.getOrNull()

/**
 * Writes through a temporary file, so a stopped process leaves no partial
 * file. The sync does the same for a device that loses its power.
 */
internal fun File.replaceText(text: String) {
    val temporary = File(parentFile, "$name.tmp")
    temporary.outputStream().use {
        it.write(text.toByteArray())
        it.fd.sync()
    }
    if (!temporary.renameTo(this)) {
        temporary.delete()
        throw IOException("The file $name cannot be written.")
    }
}

/**
 * Marks a source that was not read in a detected result. The Dart side
 * removes these entries. It needs them when the app ignores each signal:
 * the result is then unknown, not clean.
 */
internal const val UNREAD_PREFIX = "unread:"

/**
 * The result for a check that reads several sources: detected when a
 * signal exists, unknown when no signal exists and a source could not be
 * read, clean when all sources were read and gave no signal.
 */
internal fun verdict(threat: Threat, signals: List<String>, unreadable: List<String>) = when {
    signals.isNotEmpty() ->
        CheckResultMessage(threat, CheckState.DETECTED, signals + unreadable.map { UNREAD_PREFIX + it })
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

/**
 * True only when the package is not installed and the system would show
 * it. For an app that it hides, the system gives the same answer as for
 * an app that is not there.
 */
internal fun Context.isSurelyNotInstalled(packageName: String): Boolean = runCatching {
    val seesAllApps = seesAllApps(
        sdk = Build.VERSION.SDK_INT,
        targetSdk = applicationInfo.targetSdkVersion,
        hasQueryPermission =
            checkSelfPermission(Manifest.permission.QUERY_ALL_PACKAGES) == PackageManager.PERMISSION_GRANTED,
        profiles = getSystemService(UserManager::class.java).userProfiles.size,
    )
    seesAllApps && !packageManager.isInstalled(packageName)
}.getOrDefault(false)

/**
 * Android 11 and later hide apps from an app that targets them. An app of
 * another profile, for example a work profile, is hidden on each version.
 */
internal fun seesAllApps(sdk: Int, targetSdk: Int, hasQueryPermission: Boolean, profiles: Int): Boolean =
    profiles == 1 && (sdk < Build.VERSION_CODES.R || targetSdk < Build.VERSION_CODES.R || hasQueryPermission)
