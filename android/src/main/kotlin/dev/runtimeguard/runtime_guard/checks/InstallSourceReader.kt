package dev.runtimeguard.runtime_guard.checks

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.os.Build
import dev.runtimeguard.runtime_guard.InstallSourceKind
import dev.runtimeguard.runtime_guard.InstallSourceMessage

/**
 * Reads how an app came to the device.
 *
 * The system keeps the values of the last install or update, so an
 * update from a different source changes the answer.
 *
 * Limits: a tool can set the installer of record. Before Android 11 the
 * system gives only that name. Since Android 11 a name that the system
 * does not confirm has the signal "installer_of_record_only". The package
 * source is a statement of the installer: the system does not verify it.
 * The system gives no value for the test track of a store.
 */
internal object InstallSourceReader {
    const val GOOGLE_PLAY = "com.android.vending"

    /** The installer name of an install with `adb` on the newest systems. Older systems give no name. */
    private const val SHELL = "com.android.shell"

    /** Store apps of device makers and of one more large store. */
    private val KNOWN_STORES = setOf(
        "com.sec.android.app.samsungapps",
        "com.huawei.appmarket",
        "com.hihonor.appmarket",
        "com.xiaomi.mipicks",
        "com.heytap.market",
        "com.oppo.market",
        "com.vivo.appstore",
        "com.amazon.venezia",
    )

    /** The system screens that install a package file for the user. */
    private val FILE_INSTALLERS = setOf(
        "com.google.android.packageinstaller",
        "com.android.packageinstaller",
        "com.samsung.android.packageinstaller",
        "com.miui.packageinstaller",
    )

    private val SOURCE_NAMES = mapOf(
        PackageInstaller.PACKAGE_SOURCE_UNSPECIFIED to "unspecified",
        PackageInstaller.PACKAGE_SOURCE_OTHER to "other",
        PackageInstaller.PACKAGE_SOURCE_STORE to "store",
        PackageInstaller.PACKAGE_SOURCE_LOCAL_FILE to "local_file",
        PackageInstaller.PACKAGE_SOURCE_DOWNLOADED_FILE to "downloaded_file",
    )

    private val FILE_SOURCES = setOf(
        PackageInstaller.PACKAGE_SOURCE_LOCAL_FILE,
        PackageInstaller.PACKAGE_SOURCE_DOWNLOADED_FILE,
    )

    /** What the system knows about the install of one app. */
    data class Facts(
        /**
         * The package that did the install. No tool can change it. Null
         * before Android 11, and for an install that no package did: an
         * install with `adb` or an app that came with the system.
         */
        val initiating: String?,
        /** The installer of record. A tool can change it. */
        val ofRecord: String?,
        /** The source that the installer declared. Null before Android 13. */
        val packageSource: Int? = null,
        /** The only package that can update the app with no question to the user. Null before Android 14. */
        val updateOwner: String? = null,
        /** False before Android 11: the system then keeps only the installer of record. */
        val knowsInitiator: Boolean = true,
    ) {
        /** The best name that the system gives for the installer. */
        val installer: String? get() = initiating ?: ofRecord

        /**
         * Since Android 11, only a written installer name: a tool wrote it
         * (`adb install -i`), or the app was installed before the system
         * update to Android 11 and not installed again since.
         */
        val isWrittenNameOnly: Boolean get() = knowsInitiator && initiating == null && ofRecord != null
    }

    /** The install source of this app. A failed read gives "unknown". */
    fun read(context: Context): InstallSourceMessage = try {
        val isSystemApp = (context.applicationInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
        classify(facts(context.packageManager, context.packageName), isSystemApp)
    } catch (error: Throwable) {
        InstallSourceMessage(InstallSourceKind.UNKNOWN, null, listOf("error:${error.javaClass.simpleName}"))
    }

    fun facts(packages: PackageManager, packageName: String): Facts {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            @Suppress("DEPRECATION")
            return Facts(
                initiating = null,
                ofRecord = packages.getInstallerPackageName(packageName),
                knowsInitiator = false,
            )
        }
        val source = packages.getInstallSourceInfo(packageName)
        return Facts(
            initiating = source.initiatingPackageName,
            ofRecord = source.installingPackageName,
            packageSource = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) source.packageSource else null,
            updateOwner =
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) source.updateOwnerPackageName else null,
        )
    }

    fun classify(facts: Facts, isSystemApp: Boolean = false): InstallSourceMessage {
        val installer = facts.installer
        val signals = buildList {
            if (installer == null) add("no_installer")
            if (facts.initiating == null && facts.ofRecord != null) add("installer_of_record_only")
            if (facts.initiating != null && facts.ofRecord != null && facts.ofRecord != facts.initiating) {
                add("installer_of_record:${facts.ofRecord}")
            }
            SOURCE_NAMES[facts.packageSource]?.let { add("package_source:$it") }
            facts.updateOwner?.let { add("update_owner:$it") }
        }
        // Since Android 11, no installer name at all means that no package did the install.
        val isToolInstall = installer == SHELL || (installer == null && facts.knowsInitiator && !isSystemApp)
        val kind = when {
            isToolInstall -> InstallSourceKind.DEVELOPMENT
            // A written name is no proof of a store.
            facts.isWrittenNameOnly -> InstallSourceKind.UNKNOWN
            else -> kind(installer, facts.packageSource)
        }
        return InstallSourceMessage(kind, installer, signals)
    }

    private fun kind(installer: String?, packageSource: Int?): InstallSourceKind = when {
        installer == null -> InstallSourceKind.UNKNOWN
        installer == GOOGLE_PLAY -> InstallSourceKind.GOOGLE_PLAY
        installer in KNOWN_STORES -> InstallSourceKind.OTHER_STORE
        installer in FILE_INSTALLERS || packageSource in FILE_SOURCES -> InstallSourceKind.PACKAGE_FILE
        packageSource == PackageInstaller.PACKAGE_SOURCE_STORE -> InstallSourceKind.OTHER_STORE
        else -> InstallSourceKind.OTHER_INSTALLER
    }
}
