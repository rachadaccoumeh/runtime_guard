package dev.runtimeguard.runtime_guard.checks

import android.content.Context
import android.os.Build
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.CheckState
import dev.runtimeguard.runtime_guard.Threat
import java.io.File

/**
 * Root signals. A strong signal alone gives "detected". A weak signal is
 * reported only together with a strong one.
 *
 * Limit: root tools that hide from the app (for example a deny list) can
 * leave no signal. A server-side attestation is the reliable check.
 */
internal object RootCheck {
    private val SU_DIRECTORIES = listOf(
        "/data/local/", "/data/local/bin/", "/data/local/xbin/", "/sbin/", "/su/bin/",
        "/system/bin/", "/system/bin/.ext/", "/system/bin/failsafe/", "/system/sd/xbin/",
        "/system/usr/we-need-root/", "/system/xbin/", "/system_ext/bin/", "/cache/", "/data/", "/dev/",
    )

    private val ROOT_MANAGER_PACKAGES = listOf(
        "com.topjohnwu.magisk",
        "eu.chainfire.supersu",
        "com.koushikdutta.superuser",
        "com.kingroot.kinguser",
        "me.weishu.kernelsu",
        "com.rifsxd.ksunext",
        "com.sukisu.nova",
        // The name of the same manager before its version 3.0.0.
        "com.sukisu.ultra",
        "me.bmax.apatch",
    )

    private val MOUNT_TABLES = listOf("/proc/self/mounts", "/proc/self/mountinfo")

    fun check(context: Context): CheckResultMessage {
        val mounts = MountTraces.read().orEmpty()
        val strong = buildList {
            if (hasSuBinary()) add("su_binary")
            if (hasRootMount()) add("root_mount")
            if (mounts.any(MountTraces::isModuleMount)) add("module_mount")
            if (mounts.any(MountTraces::isSystemServicesMount)) add("system_services_replaced")
            if (systemProperty("ro.debuggable") == "1") add("ro_debuggable")
            if (systemProperty("ro.secure") == "0") add("ro_secure_off")
            ROOT_MANAGER_PACKAGES
                .filter { context.packageManager.isInstalled(it) }
                .forEach { add("package:$it") }
        }
        if (strong.isEmpty()) {
            // The mount tables are the only trace of some root tools.
            return if (mountTables().isEmpty()) {
                result(Threat.PRIVILEGED_ACCESS, CheckState.UNKNOWN, "mount_tables_unreadable")
            } else {
                result(Threat.PRIVILEGED_ACCESS, CheckState.CLEAN)
            }
        }
        val weak = if (Build.TAGS?.contains("test-keys") == true) listOf("test_keys") else emptyList()
        return result(Threat.PRIVILEGED_ACCESS, CheckState.DETECTED, *(strong + weak).toTypedArray())
    }

    private fun hasSuBinary(): Boolean {
        val pathDirectories = System.getenv("PATH")
            ?.split(":")
            ?.filter { it.isNotEmpty() }
            ?.map { if (it.endsWith("/")) it else "$it/" }
            .orEmpty()
        return (SU_DIRECTORIES + pathDirectories).any { File(it + "su").exists() }
    }

    /** The app cannot read /data/adb, so the mount tables are the visible trace. */
    private fun hasRootMount(): Boolean = mountTables().any { lines -> lines.any(::isRootMountLine) }

    /** The mount tables that can be read. */
    private fun mountTables(): List<List<String>> = MOUNT_TABLES.mapNotNull(::readLinesOrNull)

    internal fun isRootMountLine(line: String): Boolean =
        line.contains("magisk", ignoreCase = true) ||
            (line.contains("/debug_ramdisk") && line.contains("tmpfs"))
}
