package dev.runtimeguard.runtime_guard

import kotlin.test.Test
import kotlin.test.assertEquals

class WantedProtectionsTest {
    private fun WantedProtections.restored(failing: WindowProtection? = null) = buildList {
        restore {
            if (it == failing) throw SecurityException()
            add(it)
        }
    }

    @Test
    fun `only the protections that are on are set again on a new window`() {
        val wanted = WantedProtections()
        wanted.set(WindowProtection.SCREEN_CAPTURE, true)
        wanted.set(WindowProtection.OVERLAY_WINDOWS, true)
        wanted.set(WindowProtection.OVERLAY_WINDOWS, false)
        wanted.set(WindowProtection.SCREEN_CONTROL, true)

        assertEquals(listOf(WindowProtection.SCREEN_CAPTURE, WindowProtection.SCREEN_CONTROL), wanted.restored())
        assertEquals(true, WindowProtection.SCREEN_CAPTURE in wanted)
        assertEquals(false, WindowProtection.OVERLAY_WINDOWS in wanted)

        wanted.clear()
        assertEquals(emptyList(), wanted.restored())
    }

    @Test
    fun `a protection that the system refuses does not stop the others`() {
        val wanted = WantedProtections()
        wanted.set(WindowProtection.OVERLAY_WINDOWS, true)
        wanted.set(WindowProtection.SCREEN_CAPTURE, true)

        assertEquals(
            listOf(WindowProtection.SCREEN_CAPTURE),
            wanted.restored(failing = WindowProtection.OVERLAY_WINDOWS),
        )
    }
}
