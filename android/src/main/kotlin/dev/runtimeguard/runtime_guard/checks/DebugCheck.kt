package dev.runtimeguard.runtime_guard.checks

import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Debug
import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.Threat
import java.io.File

/** Debugger signals. Each one sees a different debugger type, so all are read. */
internal object DebugCheck {
    fun check(context: Context): CheckResultMessage = verdict(
        Threat.DEBUG,
        buildList {
            if (Debug.isDebuggerConnected() || Debug.waitingForDebugger()) add("jdwp")
            if ((context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0) add("debuggable_flag")
            val tracer = runCatching {
                File("/proc/self/status").useLines { lines -> lines.firstNotNullOfOrNull(::tracerPid) }
            }.getOrNull()
            if (tracer != null && tracer != 0) add("tracer_pid")
        },
    )

    /** Returns the tracer process id of a "TracerPid:" line, or null for another line. */
    internal fun tracerPid(statusLine: String): Int? =
        if (statusLine.startsWith("TracerPid:")) statusLine.substringAfter(":").trim().toIntOrNull() else null
}
