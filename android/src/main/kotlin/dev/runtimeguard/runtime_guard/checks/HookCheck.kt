package dev.runtimeguard.runtime_guard.checks

import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.Threat
import java.io.File

/**
 * Signals of an instrumentation framework inside this process.
 *
 * Limit: these checks run in managed code, which a hook can change. They
 * find a default setup, not a prepared attacker.
 */
internal object HookCheck {
    private val THREAD_NAME_PREFIXES = listOf("gum-js-loop", "pool-frida")
    private val LIBRARY_NAME_PARTS = listOf("frida-agent", "frida-gadget")
    private const val INJECTOR_PIPE_NAME = "linjector"

    fun check(): CheckResultMessage = verdict(
        Threat.HOOKS,
        buildList {
            if (hasInstrumentationThread()) add("frida_thread")
            if (hasInstrumentationLibrary()) add("frida_library")
            if (hasInjectorPipe()) add("frida_pipe")
        },
    )

    private fun hasInstrumentationThread(): Boolean =
        File("/proc/self/task").listFiles().orEmpty().any { task ->
            val name = runCatching { File(task, "comm").readText().trim() }.getOrDefault("")
            isInstrumentationThreadName(name)
        }

    internal fun isInstrumentationThreadName(name: String): Boolean =
        THREAD_NAME_PREFIXES.any(name::startsWith)

    private fun hasInstrumentationLibrary(): Boolean = runCatching {
        File("/proc/self/maps").useLines { lines -> lines.any(::isInstrumentationMapping) }
    }.getOrDefault(false)

    internal fun isInstrumentationMapping(line: String): Boolean =
        LIBRARY_NAME_PARTS.any(line::contains)

    private fun hasInjectorPipe(): Boolean =
        File("/proc/self/fd").listFiles().orEmpty().any { descriptor ->
            runCatching { descriptor.canonicalPath.contains(INJECTOR_PIPE_NAME) }.getOrDefault(false)
        }
}
