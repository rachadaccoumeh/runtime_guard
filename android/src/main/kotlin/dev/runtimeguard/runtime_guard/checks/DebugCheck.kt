package dev.runtimeguard.runtime_guard.checks

import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Debug
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.Threat

/** Debugger signals. Each one sees a different debugger type, so all are read. */
internal object DebugCheck {
    fun check(context: Context): CheckResultMessage {
        val tracer = readLinesOrNull("/proc/self/status")?.firstNotNullOfOrNull(::tracerPid)
        return verdict(
            Threat.DEBUG,
            signals = buildList {
                if (Debug.isDebuggerConnected() || Debug.waitingForDebugger()) add("jdwp")
                if ((context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0) add("debuggable_flag")
                if (tracer != null && tracer != 0) add("tracer_pid")
            },
            // Without the tracer value, a native debugger cannot be excluded.
            unreadable = if (tracer == null) listOf("process_status_unreadable") else emptyList(),
        )
    }

    /** Returns the tracer process id of a "TracerPid:" line, or null for another line. */
    internal fun tracerPid(statusLine: String): Int? =
        if (statusLine.startsWith("TracerPid:")) statusLine.substringAfter(":").trim().toIntOrNull() else null
}
