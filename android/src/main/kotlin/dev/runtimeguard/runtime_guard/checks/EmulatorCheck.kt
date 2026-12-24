package dev.runtimeguard.runtime_guard.checks

import android.content.Context
import android.os.Build
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.CheckState
import dev.runtimeguard.runtime_guard.Threat
import java.io.File

/**
 * Emulator detection with a score. A strong signal is enough alone. Weak
 * signals count only together, because single build fields give false
 * positives on real devices.
 */
internal object EmulatorCheck {
    private const val STRONG = 3
    private const val WEAK = 1
    private const val THRESHOLD = 3

    /** The last one is Cuttlefish, the virtual device that Google uses to test Android. */
    private val EMULATOR_HARDWARE = listOf("ranchu", "goldfish", "cutf_cvm")
    private const val VIRTUAL_BOX_HARDWARE_PREFIX = "vbox86"

    private val EMULATOR_DEVICE_FILES = listOf(
        "/dev/socket/qemud", "/dev/qemu_pipe", "/dev/goldfish_pipe",
        "/sys/qemu_trace", "/dev/socket/genyd", "/dev/socket/baseband_genyd",
    )

    /**
     * Drivers, kernel modules, programs, start files and shared folders of
     * a desktop app player. Such a player can show the build values of a
     * real phone, so the build values are no help. Exact names only: real
     * phones have sensor drivers with names that start the same way.
     *
     * The first group is from a test on the player. The second group is
     * from public sources only (see the README) and is not tested on a
     * player: a player version that has no such file gives no signal.
     */
    private val APP_PLAYER_FILES = listOf(
        "/dev/bst_ime", "/dev/bstvmsg", "/dev/bstgmd", "/dev/bstpgaipc",
        "/sys/module/bstvmsg", "/sys/module/bstgmd", "/sys/module/bstpgaipc",
        "/system/bin/bstshutdown", "/system/bin/bstime",
        "/data/.bluestacks.prop", "/boot/bstsetup.env",
        "/mnt/macos/BstSharedFolder", "/mnt/windows/BstSharedFolder",
    ) + listOf(
        "/system/bin/ldinit",
        "/fstab.nox", "/init.nox.rc", "/ueventd.nox.rc",
    )

    /** The graphics driver of an emulator. A real phone names its chip maker's driver. */
    private const val GRAPHICS_PROPERTY = "ro.hardware.egl"
    private const val EMULATED_GRAPHICS = "emulation"

    /**
     * Properties that only the system image of a desktop app player has.
     * The first one is from a test on the player. The others are from a
     * public source only and are not tested on a player.
     */
    private val APP_PLAYER_PROPERTIES = listOf(
        "ro.bst.ime_listener_port",
        "nemud.player_version", "init.svc.nemuinit",
    )

    /**
     * Properties of a phone that runs in a data center and of the
     * container system that such services build on. From the public
     * documents of one service and of the container system; not tested.
     */
    private val CLOUD_PHONE_PROPERTIES = listOf(
        "ro.sys.cloud.android_id", "ro.sys.cloud.boot_id", "persist.sys.cloud.gps.lat",
        "ro.boot.redroid_net_ndns", "ro.boot.redroid_width", "ro.boot.redroid_gpu_mode",
    )

    /** The system feature that Google Play Games on a computer declares. */
    private const val COMPUTER_PLAYER_FEATURE = "com.google.android.play.feature.HPE_EXPERIENCE"

    private val EMULATOR_PACKAGES = listOf(
        "com.bignox.app",
        "com.google.android.launcher.layouts.genymotion",
    )

    private val WEAK_BUILD_WORDS = listOf(
        "sdk_gphone", "google_sdk", "emulator", "android sdk built for",
        "vbox86p", "nox", "droid4x", "tiantianvm", "andy",
    )

    /** The build values that the score reads, so that tests can supply them. */
    internal data class BuildValues(
        val hardware: String,
        val manufacturer: String,
        val product: String,
        val model: String,
        val fingerprint: String,
        val device: String,
        val brand: String,
        val tags: String,
    )

    fun check(context: Context): CheckResultMessage {
        val signals = buildSignals(currentBuildValues()).toMutableMap()
        signals += fileSignals { path -> runCatching { File(path).exists() }.getOrDefault(false) }
        signals += propertySignals(::systemProperty)
        EMULATOR_PACKAGES
            .filter { context.packageManager.isInstalled(it) }
            .forEach { signals["package:$it"] = STRONG }
        if (context.packageManager.hasSystemFeature(COMPUTER_PLAYER_FEATURE)) signals["computer_player_feature"] = STRONG
        return if (isEmulatorScore(signals)) {
            result(Threat.SIMULATOR, CheckState.DETECTED, *signals.keys.toTypedArray())
        } else {
            result(Threat.SIMULATOR, CheckState.CLEAN)
        }
    }

    private fun currentBuildValues() = BuildValues(
        hardware = Build.HARDWARE.orEmpty(),
        manufacturer = Build.MANUFACTURER.orEmpty(),
        product = Build.PRODUCT.orEmpty(),
        model = Build.MODEL.orEmpty(),
        fingerprint = Build.FINGERPRINT.orEmpty(),
        device = Build.DEVICE.orEmpty(),
        brand = Build.BRAND.orEmpty(),
        tags = Build.TAGS.orEmpty(),
    )

    /** Returns each matched file signal with its weight. [exists] tells if a path exists. */
    internal fun fileSignals(exists: (String) -> Boolean): Map<String, Int> = buildMap {
        if (EMULATOR_DEVICE_FILES.any(exists)) put("emulator_device_file", STRONG)
        APP_PLAYER_FILES.firstOrNull(exists)?.let { put("app_player_file:$it", STRONG) }
    }

    /** Returns each matched property signal with its weight. [read] gives "" for a property that is not set. */
    internal fun propertySignals(read: (String) -> String): Map<String, Int> = buildMap {
        if (read("ro.kernel.qemu") == "1") put("qemu_property", STRONG)
        if (read(GRAPHICS_PROPERTY) == EMULATED_GRAPHICS) put("emulated_graphics", STRONG)
        APP_PLAYER_PROPERTIES.firstOrNull { read(it).isNotEmpty() }?.let { put("app_player_property:$it", STRONG) }
        CLOUD_PHONE_PROPERTIES.firstOrNull { read(it).isNotEmpty() }?.let { put("cloud_phone_property:$it", STRONG) }
    }

    /** Returns each matched build signal with its weight. */
    internal fun buildSignals(build: BuildValues): Map<String, Int> = buildMap {
        val hardware = build.hardware.lowercase()
        if (hardware in EMULATOR_HARDWARE || hardware.startsWith(VIRTUAL_BOX_HARDWARE_PREFIX)) {
            put("hardware:$hardware", STRONG)
        }
        if (build.manufacturer.lowercase().contains("genymotion")) put("manufacturer:genymotion", STRONG)
        val text = listOf(build.product, build.model, build.fingerprint, build.device)
            .joinToString("|")
            .lowercase()
        WEAK_BUILD_WORDS.filter { containsWord(text, it) }.forEach { put("build:$it", WEAK) }
        if (build.brand.startsWith("generic") && build.device.startsWith("generic")) put("generic_brand", WEAK)
        if (build.fingerprint.startsWith("generic")) put("generic_fingerprint", WEAK)
        if (build.tags.contains("test-keys")) put("test_keys", WEAK)
    }

    /**
     * True when [word] is in [text] and no letter is next to it, so that
     * "nox" does not match "equinox" and "andy" does not match "handy".
     */
    internal fun containsWord(text: String, word: String): Boolean =
        Regex("(?<![a-z])" + Regex.escape(word) + "(?![a-z])").containsMatchIn(text)

    internal fun isEmulatorScore(signals: Map<String, Int>): Boolean = signals.values.sum() >= THRESHOLD
}
