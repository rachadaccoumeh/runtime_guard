package dev.runtimeguard.runtime_guard.checks

import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.NativeConfigMessage
import dev.runtimeguard.runtime_guard.Threat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Runs the checks on a limited number of threads, one check of a threat at
 * a time. Nothing can stop a check that hangs in a system call, so it must
 * not take the threads of the app, and new scans must not add more of it.
 *
 * It is one for the process: all Flutter engines share it.
 */
internal object CheckRunner {
    /** More than the 4 calls that can hang together on the lock of the keystore. */
    private const val MAX_THREADS = 8

    /**
     * A part of [Dispatchers.IO] has threads of its own. A part of
     * [Dispatchers.Default] would use the threads of the app.
     */
    val dispatcher = Dispatchers.IO.limitedParallelism(MAX_THREADS)

    private val scope = CoroutineScope(SupervisorJob() + dispatcher)
    private val running = Threat.entries.associateWith { Mutex() }
    private val waiting = mutableMapOf<Pair<Threat, NativeConfigMessage>, Deferred<CheckResultMessage>>()

    /**
     * Starts [check], after the check of the same threat that runs now.
     * Equal requests that wait share one run. A request never gets the
     * answer of a check that started before it: that answer can be old.
     */
    fun start(
        threat: Threat,
        config: NativeConfigMessage,
        check: () -> CheckResultMessage,
    ): Deferred<CheckResultMessage> = synchronized(waiting) {
        val request = threat to config
        waiting.getOrPut(request) {
            scope.async {
                running.getValue(threat).withLock {
                    synchronized(waiting) { waiting.remove(request) }
                    check()
                }
            }
        }
    }
}
