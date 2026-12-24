package dev.runtimeguard.runtime_guard.checks

import android.content.Context
import android.os.Build
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.Threat
import java.io.File

/**
 * Root signals. Each signal gives "detected". The Dart side decides if a
 * weak signal alone (for example test keys) counts as a threat.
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
        // Other builds of the same tools with a name of their own.
        "com.resukisu.resukisu",
        "io.github.a13e300.mksu",
        "io.github.vvb2060.magisk",
        "me.yuki.folk",
    )

    private val MOUNT_TABLES = listOf("/proc/self/mounts", "/proc/self/mountinfo")

    fun check(context: Context): CheckResultMessage {
        val mounts = MountTraces.read().orEmpty()
        val signals = buildList {
            if (hasBinary("su")) add("su_binary")
            if (hasBinary("magisk")) add("magisk_binary")
            if (hasRootMount() || mounts.any(MountTraces::isRootToolMount)) add("root_mount")
            if (mounts.any(MountTraces::isModuleMount)) add("module_mount")
            if (mounts.any(MountTraces::isSystemServicesMount)) add("system_services_replaced")
            if (mounts.any(MountTraces::isCertificateMount)) add("system_certificates_replaced")
            if (systemProperty("ro.debuggable") == "1") add("ro_debuggable")
            if (systemProperty("ro.secure") == "0") add("ro_secure_off")
            ROOT_MANAGER_PACKAGES
                .filter { context.packageManager.isInstalled(it) }
                .forEach { add("package:$it") }
            if (Build.TAGS?.contains("test-keys") == true) add("test_keys")
        }
        // The mount tables are the only trace of some root tools.
        val unreadable = if (mountTables().isEmpty()) listOf("mount_tables_unreadable") else emptyList()
        return verdict(Threat.PRIVILEGED_ACCESS, signals, unreadable)
    }

    private fun hasBinary(name: String): Boolean {
        val pathDirectories = System.getenv("PATH")
            ?.split(":")
            ?.filter { it.isNotEmpty() }
            ?.map { if (it.endsWith("/")) it else "$it/" }
            .orEmpty()
        return (SU_DIRECTORIES + pathDirectories).any { File(it + name).exists() }
    }

    /** The app cannot read /data/adb, so the mount tables are the visible trace. */
    private fun hasRootMount(): Boolean = mountTables().any { lines -> lines.any(::isRootMountLine) }

    /** The mount tables that can be read. */
    private fun mountTables(): List<List<String>> = MOUNT_TABLES.mapNotNull(::readLinesOrNull)

    internal fun isRootMountLine(line: String): Boolean =
        line.contains("magisk", ignoreCase = true) ||
            (line.contains("/debug_ramdisk") && line.contains("tmpfs"))
}
