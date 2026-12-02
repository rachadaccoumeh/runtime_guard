package dev.runtimeguard.runtime_guard.checks

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Tests for the parts of the checks that do not need a device. */
class CheckLogicTest {
    private val realPhone = EmulatorCheck.BuildValues(
        hardware = "qcom",
        manufacturer = "samsung",
        product = "dm1qxxx",
        model = "SM-S911B",
        fingerprint = "samsung/dm1qxxx/dm1q:14/UP1A.231005.007/S911BXXS3BXBD:user/release-keys",
        device = "dm1q",
        brand = "samsung",
        tags = "release-keys",
    )

    @Test
    fun `a real phone has no emulator signal`() {
        assertTrue(EmulatorCheck.buildSignals(realPhone).isEmpty())
    }

    @Test
    fun `emulator hardware alone is enough`() {
        val signals = EmulatorCheck.buildSignals(realPhone.copy(hardware = "ranchu"))

        assertTrue(EmulatorCheck.isEmulatorScore(signals))
    }

    @Test
    fun `one weak build word alone is not enough`() {
        val signals = EmulatorCheck.buildSignals(realPhone.copy(tags = "test-keys"))

        assertEquals(setOf("test_keys"), signals.keys)
        assertFalse(EmulatorCheck.isEmulatorScore(signals))
    }

    @Test
    fun `three weak build signals together are enough`() {
        val signals = EmulatorCheck.buildSignals(
            realPhone.copy(
                product = "sdk_gphone64_arm64",
                model = "Android SDK built for arm64",
                tags = "test-keys",
            ),
        )

        assertTrue(EmulatorCheck.isEmulatorScore(signals))
    }

    @Test
    fun `tracer process id is read from its status line only`() {
        assertEquals(0, DebugCheck.tracerPid("TracerPid:\t0"))
        assertEquals(4321, DebugCheck.tracerPid("TracerPid:\t4321"))
        assertNull(DebugCheck.tracerPid("Pid:\t4321"))
    }

    @Test
    fun `root mount lines are found`() {
        assertTrue(RootCheck.isRootMountLine("magisk /system/bin tmpfs ro 0 0"))
        assertTrue(RootCheck.isRootMountLine("tmpfs /debug_ramdisk tmpfs rw,seclabel 0 0"))
        assertFalse(RootCheck.isRootMountLine("/dev/block/dm-5 /system ext4 ro,seclabel 0 0"))
    }

    @Test
    fun `instrumentation thread names do not match common library threads`() {
        assertTrue(HookCheck.isInstrumentationThreadName("gum-js-loop"))
        assertTrue(HookCheck.isInstrumentationThreadName("pool-frida"))
        assertFalse(HookCheck.isInstrumentationThreadName("gmain"))
        assertFalse(HookCheck.isInstrumentationThreadName("gdbus"))
    }

    @Test
    fun `instrumentation libraries are found in a memory map line`() {
        assertTrue(HookCheck.isInstrumentationMapping("7f00-7f10 r-xp 0 00:00 0 /data/local/tmp/frida-agent-64.so"))
        assertFalse(HookCheck.isInstrumentationMapping("7f00-7f10 r-xp 0 00:00 0 /system/lib64/libc.so"))
    }

    @Test
    fun `certificate hashes are compared without separators and case`() {
        assertEquals("ab12cd", IntegrityCheck.normalizeHash("AB:12:CD"))
        assertEquals("ab12cd", IntegrityCheck.normalizeHash("ab 12 cd"))
    }
}
