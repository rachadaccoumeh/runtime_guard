package dev.runtimeguard.runtime_guard.checks

import android.content.Context
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.Threat
import java.io.File

/**
 * Signals of an instrumentation framework inside this process.
 *
 * Sources: thread names, the memory map (library names and executable
 * memory with no name), open pipes, the content of the process memory,
 * the mount table, the library list of the system loader, and the code of
 * system libraries ([SystemCode]).
 *
 * Limit: these checks run in managed code, which a hook can change. They
 * find a default setup, not a prepared attacker.
 */
internal object HookCheck {
    private val THREAD_NAME_PREFIXES = listOf("gum-js-loop", "pool-frida", "frida-")
    private val LIBRARY_NAME_PARTS = listOf("frida-agent", "frida-gadget")

    /** Starts of the file names of Zygisk, Riru, LSPosed and Xposed libraries. */
    private val FRAMEWORK_LIBRARY_PREFIXES = listOf("libzygisk", "zygisk", "libriru", "liblspd", "libxposed")
    private const val INJECTOR_PIPE_NAME = "linjector"

    /** The class through which the modules of the Xposed family replace methods. */
    private const val XPOSED_BRIDGE_CLASS = "de.robv.android.xposed.XposedBridge"

    /** How the memory map shows a memory file that its maker gave an empty name. */
    private const val UNNAMED_MEMORY_FILE = "/memfd: (deleted)"

    fun check(context: Context): CheckResultMessage {
        val threadNames = File("/proc/self/task").listFiles()?.map { task ->
            runCatching { File(task, "comm").readText().trim() }.getOrDefault("")
        }
        val memoryMap = readLinesOrNull("/proc/self/maps")
        // After the memory map: a library that loads between the 2 reads is then in the list of the loader.
        val loader = LoaderView.parse(NativeLoader.view())
        val mappings = memoryMap.orEmpty().mapNotNull(MemoryScan::parseMapping)
        val descriptors = File("/proc/self/fd").listFiles()?.map { descriptor ->
            runCatching { descriptor.canonicalPath }.getOrDefault("")
        }
        val appFolder = context.applicationInfo.sourceDir?.let { File(it).parent }
        val memory = memoryMap?.let { MemoryScan.scan(it, appFolder) }
        val mounts = MountTraces.read()
        return verdict(
            Threat.HOOKS,
            signals = buildList {
                if (memory == MemoryScan.Outcome.FOUND) add("frida_memory_marker")
                if (memory == MemoryScan.Outcome.FOUND_IN_APP_FILE) add("frida_marker_in_app_file")
                if (threadNames.orEmpty().any(::isInstrumentationThreadName)) add("frida_thread")
                if (memoryMap.orEmpty().any(::isInstrumentationMapping)) add("frida_library")
                if (memoryMap.orEmpty().any(::isFrameworkMapping)) add("hook_framework_library")
                if (memoryMap.orEmpty().any(::isUnnamedExecutableMemory)) add("unnamed_executable_memory")
                if (loader != null) addAll(LoaderView.signals(loader, mappings, NativeMemory::read))
                if (NativeMemory.isLoaded) {
                    SystemCode.changedLibraries(mappings, NativeMemory::read).forEach { add("system_code_changed:$it") }
                }
                if (descriptors.orEmpty().any { it.contains(INJECTOR_PIPE_NAME) }) add("frida_pipe")
                if (mounts.orEmpty().any(MountTraces::isRuntimeCompilerMount)) add("runtime_compiler_replaced")
                if (isClassLoadable(XPOSED_BRIDGE_CLASS)) add("xposed_bridge_class")
            },
            unreadable = buildList {
                if (threadNames == null) add("threads_unreadable")
                if (memoryMap == null) add("memory_map_unreadable")
                if (descriptors == null) add("descriptors_unreadable")
                if (mounts == null) add("mount_table_unreadable")
                // Without it, the memory scan of a release app and the loader signs do not run.
                if (!NativeMemory.isLoaded) add("native_library_not_loaded")
            },
        )
    }

    /**
     * True when the system loader of this process knows the class. A
     * framework that puts its classes in each app process puts them there.
     * A framework that keeps them in a loader of its own is not found.
     */
    private fun isClassLoadable(name: String): Boolean =
        runCatching { Class.forName(name, false, ClassLoader.getSystemClassLoader()) }.isSuccess

    internal fun isInstrumentationThreadName(name: String): Boolean =
        THREAD_NAME_PREFIXES.any(name::startsWith)

    internal fun isInstrumentationMapping(line: String): Boolean =
        LIBRARY_NAME_PARTS.any(line::contains)

    /** True when the file of a memory map line is a library of a hook framework. Only the file name counts. */
    internal fun isFrameworkMapping(line: String): Boolean {
        if ('/' !in line) return false
        val fileName = line.substringAfterLast('/')
        return FRAMEWORK_LIBRARY_PREFIXES.any(fileName::startsWith)
    }

    /**
     * True for executable memory from a memory file with an empty name.
     * The runtime gives a name to each memory file of its own compiled
     * code. Some hook engines, for example the one of Vector 2.2, keep the code
     * that redirects a method in a memory file with an empty name. The sign
     * does not depend on a class name or a file name of the tool.
     *
     * Limits: on a Samsung device and below Android 10 that engine uses
     * memory that normal code also uses, so there is no sign. LSPosed 2.2.3
     * did not make such memory in a test. A tool that
     * changes what this process reads from its memory map hides the sign.
     */
    internal fun isUnnamedExecutableMemory(line: String): Boolean {
        val mapping = MemoryScan.parseMapping(line) ?: return false
        return 'x' in mapping.permissions && mapping.path == UNNAMED_MEMORY_FILE
    }
}
