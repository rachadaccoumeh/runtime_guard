package dev.runtimeguard.runtime_guard.checks

import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build

/** The visible apps. [isComplete] is false when the system did not give each of them. */
internal class AppList<T>(val apps: List<T>, val isComplete: Boolean) {
    companion object {
        /**
         * Reads the visible apps, or gives null when the system gives no list.
         *
         * Below Android 14 the system can cut a long list with no error. So
         * the names are read one more time with a small call, and each
         * missing app is read alone. Limit: the small list can also be cut.
         */
        fun read(packages: PackageManager, flags: Int): AppList<PackageInfo>? {
            val apps = runCatching { packages.installedPackages(flags) }.getOrNull() ?: return null
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return AppList(apps, isComplete = true)
            val names = runCatching { packages.installedPackages(0).map { it.packageName } }.getOrNull()
            return complete(apps, names, { it.packageName }) { name ->
                try {
                    packages.getPackageInfo(name, flags)
                } catch (_: PackageManager.NameNotFoundException) {
                    null
                }
            }
        }

        /**
         * Adds the apps of [allNames] that [apps] does not have.
         *
         * @param allNames null when it cannot be read
         * @param readOne reads one app. Null means that the app was removed
         *   between the calls, and an exception means no answer.
         */
        fun <T> complete(
            apps: List<T>,
            allNames: List<String>?,
            nameOf: (T) -> String,
            readOne: (String) -> T?,
        ): AppList<T> {
            if (allNames == null) return AppList(apps, isComplete = false)
            val missing = allNames.toSet() - apps.map(nameOf).toSet()
            val answers = missing.map { name -> runCatching { readOne(name) } }
            return AppList(apps + answers.mapNotNull { it.getOrNull() }, answers.all { it.isSuccess })
        }

        private fun PackageManager.installedPackages(flags: Int): List<PackageInfo> =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
            } else {
                @Suppress("DEPRECATION")
                getInstalledPackages(flags)
            }
    }
}
