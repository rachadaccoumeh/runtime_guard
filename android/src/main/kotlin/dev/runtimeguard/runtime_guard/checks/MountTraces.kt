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
     * framework replaces. The first place is for Android 11 and later, the
     * second one for Android 10.
     */
    private val RUNTIME_COMPILER_PREFIXES =
        listOf("/apex/com.android.art/bin/dex2oat", "/apex/com.android.runtime/bin/dex2oat")

    /** The code of the system services. A system patch for false locations replaces this file. */
    private const val SYSTEM_SERVICES_FILE = "/system/framework/services.jar"

    /**
     * The folders with the certificate authorities of the system. The
     * second one is for Android 14 and later. The module above it,
     * `/apex/com.android.conscrypt`, is a normal mount of the system.
     */
    private val CERTIFICATE_FOLDERS = listOf("/system/etc/security/cacerts", "/apex/com.android.conscrypt/cacerts")

    /** The module folder as a full path, as the options of an overlay mount show it. */
    private const val MODULE_FOLDER_PATH = "/data/adb/modules"

    /** KernelSU and its module tools must give this device name to each of their mounts. */
    private const val KERNELSU_DEVICE = "KSU"

    /**
     * The fields of a mount that the rules read. [device] and [options]
     * are the fields after the hyphen: the device name and the options of
     * the file system.
     */
    internal data class Mount(
        val source: String,
        val mountPoint: String,
        val device: String = "",
        val options: String = "",
    )

    /** The mounts that this process sees, or null when the table cannot be read. */
    fun read(): List<Mount>? = readLinesOrNull(TABLE)?.mapNotNull(::parse)

    /**
     * Reads one line: id, parent id, device, source folder, mount point,
     * options, then more fields after a field with only a hyphen.
     */
    internal fun parse(line: String): Mount? {
        val fields = line.trim().split(' ')
        val hyphen = fields.indexOf("-")
        if (fields.size < 10 || hyphen < 0) return null
        return Mount(
            source = fields[3],
            mountPoint = fields[4],
            device = fields.getOrElse(hyphen + 2) { "" },
            options = fields.getOrElse(hyphen + 3) { "" },
        )
    }

    /** A mount that comes from the module folder of a root tool, as a file or as a layer of an overlay. */
    internal fun isModuleMount(mount: Mount): Boolean =
        mount.source.startsWith(MODULE_FOLDER) ||
            mount.options.split(',').any { it.startsWith("lowerdir=") && MODULE_FOLDER_PATH in it }

    /** A mount with the device name of KernelSU. */
    internal fun isRootToolMount(mount: Mount): Boolean = mount.device == KERNELSU_DEVICE

    /** A mount over the compiler of the runtime. The system mounts the folder above it, never this file. */
    internal fun isRuntimeCompilerMount(mount: Mount): Boolean =
        RUNTIME_COMPILER_PREFIXES.any(mount.mountPoint::startsWith)

    /** A mount over the file with the system services. */
    internal fun isSystemServicesMount(mount: Mount): Boolean = mount.mountPoint == SYSTEM_SERVICES_FILE

    /** A mount over a folder with the certificates of the system, or over a file in it. */
    internal fun isCertificateMount(mount: Mount): Boolean =
        CERTIFICATE_FOLDERS.any { "${mount.mountPoint}/".startsWith("$it/") }
}
