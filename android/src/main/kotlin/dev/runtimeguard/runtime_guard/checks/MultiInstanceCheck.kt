package dev.runtimeguard.runtime_guard.checks

import android.content.Context
import android.os.Build
import android.os.Process
import android.os.UserManager
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.Threat

/**
 * The app runs as a second copy: inside an app-cloning host, in a clone
 * profile or in the private space.
 *
 * - A cloning host runs the app in its own process, with its own user
 *   id, and moves the app data and the app code below its own folder.
 * - A clone profile and the private space are separate system users with a
 *   fresh install. The system has no public way to separate the two.
 *
 * A work profile and a secondary user are normal and give no signal.
 *
 * Limit: a host that keeps the normal folder layout and gives false
 * answers for the file reads of this check is not found.
 */
internal object MultiInstanceCheck {
    private val privateDataRoots = listOf("/data/data/", "/data/user/", "/data/user_de/")

    /** The engine library and the app file: each app that uses this package loads them. */
    private val appCodeFileNames = listOf("/libflutter.so", "/base.apk")

    fun check(context: Context): CheckResultMessage {
        val packageName = context.packageName
        val signals = buildList {
            if (!isOwnDataPath(context.dataDir.path, packageName)) add("data_folder_outside_app")
            if (isInsidePrivateData(context.applicationInfo.sourceDir)) add("app_file_inside_other_app")
            if (loadedFilePaths().any(::isAppCodeInsidePrivateData)) add("app_code_inside_other_app")
            if (isUserIdOfOtherApp(context)) add("user_id_of_other_app")
            if (isCloneOrPrivateProfile(context)) add("clone_or_private_profile")
        }
        return verdict(Threat.MULTI_INSTANCE, signals)
    }

    /**
     * True for the folder layouts that the system gives to an app:
     * internal storage, with or without a user number, and adopted storage.
     */
    fun isOwnDataPath(path: String, packageName: String): Boolean {
        val name = Regex.escape(packageName)
        val internal = Regex("^/data/(data|user/\\d+|user_de/\\d+)/$name/?$")
        val adopted = Regex("^/mnt/expand/[^/]+/(user|user_de)/\\d+/$name/?$")
        return internal.matches(path) || adopted.matches(path)
    }

    /** True when the app file is in the private data area of an app. */
    fun isInsidePrivateData(appFilePath: String?): Boolean =
        appFilePath != null && privateDataRoots.any(appFilePath::startsWith)

    /**
     * True for app code that this process loaded from the private data
     * area of an app. The system loads app code from the install area.
     * A cloning host keeps its copy of the app in its own data area.
     */
    fun isAppCodeInsidePrivateData(loadedFilePath: String): Boolean =
        appCodeFileNames.any(loadedFilePath::endsWith) && isInsidePrivateData(loadedFilePath)

    /** The files that this process has loaded, from the memory map. An unreadable map gives no signal. */
    private fun loadedFilePaths(): List<String> =
        readLinesOrNull("/proc/self/maps").orEmpty().mapNotNull { MemoryScan.parseMapping(it)?.path }.distinct()

    /** In a cloning host, the user id of this process is the one of the host. */
    private fun isUserIdOfOtherApp(context: Context): Boolean = runCatching {
        val owners = context.packageManager.getPackagesForUid(Process.myUid()) ?: return false
        context.packageName !in owners
    }.getOrDefault(false)

    private fun isCloneOrPrivateProfile(context: Context): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return false
        val users = context.getSystemService(Context.USER_SERVICE) as? UserManager ?: return false
        return users.isProfile && !users.isManagedProfile
    }
}
