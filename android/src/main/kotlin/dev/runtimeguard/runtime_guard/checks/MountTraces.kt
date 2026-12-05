package dev.runtimeguard.runtime_guard.checks

/**
 * Traces of a root tool or a hook framework in the mount table of this
 * process.
 *
 * A root tool keeps its modules in a folder of the data partition that an
 * app cannot read. A module replaces a system file with a mount, and the
 * mount table names the source of each mount. The table
 * `/proc/self/mounts` shows only the block device, so `mountinfo` is the
 * table to read.
 *
 * Limit: a root tool that hides its mounts from apps leaves no line here.
 */
internal object MountTraces {
    private const val TABLE = "/proc/self/mountinfo"

    /** The module folder of Magisk, KernelSU and APatch, as the table shows it. */
    private const val MODULE_FOLDER = "/adb/modules/"

    /**
     * The compiler of the runtime. A hook framework puts its own program
     * over it, so that the compiler does not remove the calls that the
     * framework replaces.
     */
    private const val RUNTIME_COMPILER_PREFIX = "/apex/com.android.art/bin/dex2oat"

    /** The code of the system services. A system patch for false locations replaces this file. */
    private const val SYSTEM_SERVICES_FILE = "/system/framework/services.jar"

    /** The 2 fields of a mount that the rules read. */
    internal data class Mount(val source: String, val mountPoint: String)

    /** The mounts that this process sees, or null when the table cannot be read. */
    fun read(): List<Mount>? = readLinesOrNull(TABLE)?.mapNotNull(::parse)

    /**
     * Reads one line: id, parent id, device, source folder, mount point,
     * options, then more fields after a field with only a hyphen.
     */
    internal fun parse(line: String): Mount? {
        val fields = line.trim().split(' ')
        if (fields.size < 10 || "-" !in fields) return null
        return Mount(source = fields[3], mountPoint = fields[4])
    }

    /** A mount that comes from the module folder of a root tool. */
    internal fun isModuleMount(mount: Mount): Boolean = mount.source.startsWith(MODULE_FOLDER)

    /** A mount over the compiler of the runtime. The system mounts the folder above it, never this file. */
    internal fun isRuntimeCompilerMount(mount: Mount): Boolean =
        mount.mountPoint.startsWith(RUNTIME_COMPILER_PREFIX)

    /** A mount over the file with the system services. */
    internal fun isSystemServicesMount(mount: Mount): Boolean = mount.mountPoint == SYSTEM_SERVICES_FILE
}
