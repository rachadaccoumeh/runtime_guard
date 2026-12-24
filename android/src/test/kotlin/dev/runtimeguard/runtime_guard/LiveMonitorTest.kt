package dev.runtimeguard.runtime_guard

import android.media.AudioManager
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Tests for the parts of the live listeners that do not need a device. */
class LiveMonitorTest {
    @Test
    fun `a call with redirected sound is a call, a screened call and a normal mode are not`() {
        val calls = listOf(
            AudioManager.MODE_IN_CALL,
            AudioManager.MODE_IN_COMMUNICATION,
            AudioManager.MODE_RINGTONE,
            AudioManager.MODE_CALL_REDIRECT,
            AudioManager.MODE_COMMUNICATION_REDIRECT,
        )

        for (mode in calls) assertTrue(LiveMonitor.isCallMode(mode), "mode $mode")
        assertFalse(LiveMonitor.isCallMode(AudioManager.MODE_NORMAL))
        assertFalse(LiveMonitor.isCallMode(AudioManager.MODE_CALL_SCREENING))
    }

    @Test
    fun `a listener that the system refuses is unknown and does not stop the next one`() {
        val emitted = mutableListOf<String>()
        val emit = { threat: Threat, state: CheckState, reason: String -> emitted += "$threat $state $reason" }

        val refused = LiveMonitor.guarded(Threat.SCREENSHOT, emit) { throw SecurityException() }
        val accepted = LiveMonitor.guarded(Threat.SCREEN_RECORDING, emit) {}

        assertFalse(refused)
        assertTrue(accepted)
        assertEquals(listOf("SCREENSHOT UNKNOWN error:SecurityException"), emitted)
    }
}
