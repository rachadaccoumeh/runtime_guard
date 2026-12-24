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
 * Limit: a host that keeps the normal folder layout, gives false
 * answers for the reads of this check and hides its own objects is not
 * found.
 */
internal object MultiInstanceCheck {
    private val privateDataRoots = listOf("/data/data/", "/data/user/", "/data/user_de/")

    /** The engine library and the app file: each app that uses this package loads them. */
    private val appCodeFileNames = listOf("/libflutter.so", "/base.apk")

    /** A common open-source cloning host sets these for the apps that it runs. */
    private val HOST_ENVIRONMENT_VARIABLES = setOf("V_SO_PATH", "V_API_LEVEL", "V_PREVIEW_API_LEVEL")

    fun check(context: Context): CheckResultMessage {
        val packageName = context.packageName
        val loadedFiles = loadedFilePaths()
        val userIdOwners = userIdOwners(context)
        val screenStarter = screenStarterClass()
        val signals = buildList {
            if (!isOwnDataPath(context.dataDir.path, packageName)) add("data_folder_outside_app")
            if (isInsidePrivateData(context.applicationInfo.sourceDir)) add("app_file_inside_other_app")
            if (loadedFiles?.any { isAppCodeInsidePrivateData(it, packageName) } == true) add("app_code_inside_other_app")
            if (userIdOwners != null && packageName !in userIdOwners) add("user_id_of_other_app")
            if (isCloneOrPrivateProfile(context)) add("clone_or_private_profile")
            if (screenStarter != null && isFromOtherCode(screenStarter.classLoader, context.classLoader)) {
                add("host_screen_starter:${screenStarter.name}")
            }
            if (hasHostVariable(System.getenv().keys)) add("host_environment_variable")
        }
        return verdict(Threat.MULTI_INSTANCE, signals, unreadableSources(loadedFiles, userIdOwners, screenStarter))
    }

    /** A source that gives no answer is not a clean answer. */
    fun unreadableSources(
        loadedFiles: List<String>?,
        userIdOwners: List<String>?,
        screenStarter: Class<*>?,
    ): List<String> = listOfNotNull(
        "loaded_files_unreadable".takeIf { loadedFiles == null },
        "user_id_owners_unreadable".takeIf { userIdOwners == null },
        "screen_starter_unreadable".takeIf { screenStarter == null },
    )

    /**
     * The class of the object that starts the screens of this process, or
     * null when the system does not let the app read it. The system makes
     * the object from its own class. A cloning host puts an object of its
     * own class there, because it starts the screens of the app inside
     * the process of the host.
     */
    private fun screenStarterClass(): Class<*>? = runCatching {
        val activityThread = Class.forName("android.app.ActivityThread")
        val current = activityThread.getMethod("currentActivityThread").invoke(null)
        activityThread.getDeclaredField("mInstrumentation").apply { isAccessible = true }.get(current)?.javaClass
    }.getOrNull()

    /**
     * True for a class that is not from the system and not from this app.
     * The loader of the app has the loader of the system as a parent, so
     * one walk covers both. An app that puts its own class in this place
     * gives no signal.
     */
    fun isFromOtherCode(classLoader: ClassLoader?, appLoader: ClassLoader?): Boolean =
        classLoader != null && generateSequence(appLoader) { it.parent }.none { it === classLoader }

    fun hasHostVariable(variableNames: Set<String>): Boolean = variableNames.any(HOST_ENVIRONMENT_VARIABLES::contains)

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
     *
     * Below Android 17, Flutter copies its engine library to one folder of
     * the app itself when the system fails to load it. That is no sign.
     */
    fun isAppCodeInsidePrivateData(loadedFilePath: String, packageName: String): Boolean =
        appCodeFileNames.any(loadedFilePath::endsWith) && isInsidePrivateData(loadedFilePath) &&
            !Regex("^/data/(data|user/\\d+)/${Regex.escape(packageName)}/app_lib/libflutter\\.so$").matches(loadedFilePath)

    /** The files that this process has loaded, from the memory map. Null when the map cannot be read. */
    private fun loadedFilePaths(): List<String>? =
        readLinesOrNull("/proc/self/maps")?.mapNotNull { MemoryScan.parseMapping(it)?.path }?.distinct()

    /**
     * The apps that own the user id of this process, or null when the
     * system gives no answer. In a cloning host, the user id is the one
     * of the host, so this app is not in the list.
     */
    private fun userIdOwners(context: Context): List<String>? =
        runCatching { context.packageManager.getPackagesForUid(Process.myUid())?.toList() }.getOrNull()

    private fun isCloneOrPrivateProfile(context: Context): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return false
        val users = context.getSystemService(Context.USER_SERVICE) as? UserManager ?: return false
        return users.isProfile && !users.isManagedProfile
    }
}
