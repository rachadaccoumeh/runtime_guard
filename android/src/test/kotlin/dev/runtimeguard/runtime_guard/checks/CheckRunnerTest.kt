package dev.runtimeguard.runtime_guard.checks

import dev.runtimeguard.runtime_guard.CheckResultMessage
import dev.runtimeguard.runtime_guard.CheckState
import dev.runtimeguard.runtime_guard.NativeConfigMessage
import dev.runtimeguard.runtime_guard.Threat
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotSame
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asExecutor
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

class CheckRunnerTest {
    private fun config(packageName: String = "com.example.app") = NativeConfigMessage(
        androidSigningCertificateHashes = emptyList(),
        androidPackageNames = listOf(packageName),
        androidAllowedInstallers = emptyList(),
        androidBlockedPackageNames = emptyList(),
        androidWatchedPackageNames = emptyList(),
        androidBlockedSigningCertificateHashes = emptyList(),
        androidRiskyPermissionSets = emptyList(),
        androidTrustedAppSources = emptyList(),
        androidAcceptedApps = emptyList(),
        androidTrustedBootKeys = emptyList(),
        iosBundleIds = emptyList(),
        iosTeamIds = emptyList(),
        iosAllowedMarketplaces = emptyList(),
        iosAccessoryLocationIsThreat = false,
        iosDenyDebugger = false,
        timeToleranceSeconds = 1,
    )

    private fun clean(threat: Threat) = result(threat, CheckState.CLEAN)

    @Test
    fun `new scans add one waiting run to a check that hangs, not one for each scan`() = runBlocking {
        val hasStarted = CountDownLatch(1)
        val hang = CountDownLatch(1)
        val runs = AtomicInteger()
        fun scan() = CheckRunner.start(Threat.BOOTLOADER, config()) {
            runs.incrementAndGet()
            hasStarted.countDown()
            hang.await()
            clean(Threat.BOOTLOADER)
        }

        val first = scan()
        hasStarted.await()
        val later = List(20) { scan() }

        // The answer of the first run can be older than the later requests.
        assertNotSame(first, later.first())
        later.forEach { assertSame(later.first(), it) }
        assertEquals(1, runs.get())
        // A check of another threat still runs.
        withTimeout(5000) { CheckRunner.start(Threat.PASSCODE, config()) { clean(Threat.PASSCODE) }.await() }

        hang.countDown()
        withTimeout(5000) { later.forEach { it.await() } }
        assertEquals(2, runs.get())
    }

    @Test
    fun `a request with a different configuration gets its own answer, also while it waits`() = runBlocking {
        val hasStarted = CountDownLatch(1)
        val hang = CountDownLatch(1)
        fun scan(name: String, check: () -> Unit = {}) = CheckRunner.start(Threat.APP_INTEGRITY, config(name)) {
            check()
            CheckResultMessage(Threat.APP_INTEGRITY, CheckState.DETECTED, listOf(name))
        }

        scan("first") {
            hasStarted.countDown()
            hang.await()
        }
        hasStarted.await()
        val answers = listOf("a", "b").map { scan(it) }
        hang.countDown()

        withTimeout(5000) { assertEquals(listOf(listOf("a"), listOf("b")), answers.map { it.await().reasons }) }
    }

    @Test
    fun `checks that hang do not take the threads of the app`() = runBlocking {
        val hang = CountDownLatch(1)
        // More checks than the app has threads.
        val scans = List(Runtime.getRuntime().availableProcessors() + 1) { index ->
            CheckRunner.start(Threat.entries[index % Threat.entries.size], config("app$index")) {
                hang.await()
                clean(Threat.DEBUG)
            }
        }

        val appWork = CountDownLatch(1)
        Dispatchers.Default.asExecutor().execute(appWork::countDown)
        val hasRun = appWork.await(5, TimeUnit.SECONDS)
        hang.countDown()

        withTimeout(5000) { scans.awaitAll() }
        assertTrue(hasRun)
    }
}
