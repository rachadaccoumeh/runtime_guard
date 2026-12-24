package dev.runtimeguard.runtime_guard.checks

import dev.runtimeguard.runtime_guard.CheckState
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

private const val SECOND = 1_000L
private const val MINUTE = 60 * SECOND
private const val HOUR = 60 * MINUTE
private const val DAY = 24 * HOUR
private const val TOLERANCE = 5 * MINUTE

/** The trusted time of the cases. */
private const val T = 1_800_000_000_000L
private const val BUILD = T - 100 * DAY

class ClockRuleTest {
    /** The trusted time came 10 hours after the start of the device, the last check 2 hours later. */
    private val record = ClockRecord(
        trusted = T,
        error = MINUTE,
        trustedTick = 10 * HOUR,
        lastTick = 12 * HOUR,
        isExact = true,
        boot = "boot",
        device = "device",
        salt = "salt",
    )

    private fun assess(
        tick: Long,
        wall: Long,
        boot: String = "boot",
        device: String = "device",
        isSameProcess: Boolean = false,
        saved: ClockRecord? = record,
        buildTime: Long = BUILD,
    ) = ClockRule.assess(saved, ClockReading(tick, wall, boot, device, isSameProcess), TOLERANCE, buildTime)

    private fun ClockAnswer.gives(state: CheckState, reason: String?) = assertEquals(state to reason, this.state to this.reason)

    @Test
    fun `in the same run a right clock is clean and a wrong one is a skew, also after an app restart`() {
        val right = assess(13 * HOUR, T + 3 * HOUR)
        right.gives(CheckState.CLEAN, null)
        assertEquals(record.copy(lastTick = 13 * HOUR), right.record)

        val behind = assess(13 * HOUR, T + 2 * HOUR)
        behind.gives(CheckState.DETECTED, "clock_skew")
        assertEquals(record.copy(lastTick = 13 * HOUR), behind.record, "the wrong clock is not saved")
        assess(13 * HOUR, T + 27 * HOUR).gives(CheckState.DETECTED, "clock_skew")
        // A very old clock gives the strong reason, not only the weak one of the system date.
        assess(13 * HOUR, 0).gives(CheckState.DETECTED, "clock_skew")
    }

    @Test
    fun `the limit is the tolerance plus the error of the trusted time and of the tick`() {
        val tick = 20 * HOUR
        val limit = TOLERANCE + MINUTE + 10 * HOUR / 10_000

        assess(tick, T + 10 * HOUR + limit).gives(CheckState.CLEAN, null)
        assess(tick, T + 10 * HOUR + limit + 1).gives(CheckState.DETECTED, "clock_skew")
        assess(tick, T + 10 * HOUR - limit).gives(CheckState.CLEAN, null)
        assess(tick, T + 10 * HOUR - limit - 1).gives(CheckState.DETECTED, "clock_skew")
    }

    @Test
    fun `after a restart of the device only a clock below the lower limit is found`() {
        val quarter = HOUR / 4
        val behind = assess(quarter, T + HOUR, boot = "other")
        behind.gives(CheckState.DETECTED, "clock_behind")
        val floor = T + 2 * HOUR - MINUTE - 2 * HOUR / 10_000
        assertEquals(
            record.copy(
                trusted = floor, error = 0, trustedTick = 0, lastTick = quarter, isExact = false, boot = "other",
            ),
            behind.record,
        )

        assess(quarter, T + 5 * HOUR / 2, boot = "other").gives(CheckState.UNKNOWN, "not_verified_since_reboot")
        assess(quarter, T + 30 * DAY, boot = "other").gives(CheckState.UNKNOWN, "not_verified_since_reboot")
        // A lower tick proves the restart, also when the boot identifier cannot be read.
        assess(quarter, T + HOUR, boot = "").gives(CheckState.DETECTED, "clock_behind")

        // The next checks of the new run go on with the lower limit.
        val next = assess(HOUR, T + 30 * DAY, boot = "other", saved = behind.record)
        next.gives(CheckState.UNKNOWN, "not_verified_since_reboot")
        assertEquals(HOUR, next.record?.lastTick)
        assess(HOUR, T + 2 * HOUR, boot = "other", saved = behind.record).gives(CheckState.DETECTED, "clock_behind")
    }

    @Test
    fun `a new boot identifier with a tick that goes on is no proof of a restart`() {
        val answer = assess(15 * HOUR, T + 5 * HOUR, boot = "other")

        answer.gives(CheckState.UNKNOWN, "not_verified_since_reboot")
        assertEquals(record.copy(lastTick = 15 * HOUR, isExact = false, boot = "other"), answer.record)
        assess(15 * HOUR, T + 4 * HOUR, boot = "other").gives(CheckState.DETECTED, "clock_behind")
    }

    @Test
    fun `with no boot identifier only the process that got the trusted time has an exact answer`() {
        assess(13 * HOUR, T + 3 * HOUR, boot = "", isSameProcess = true).gives(CheckState.CLEAN, null)
        assess(13 * HOUR, T + 2 * HOUR, boot = "", isSameProcess = true).gives(CheckState.DETECTED, "clock_skew")

        assess(13 * HOUR, T + 3 * HOUR, boot = "").gives(CheckState.UNKNOWN, "same_boot_not_proved")
        assess(13 * HOUR, T + 2 * HOUR, boot = "").gives(CheckState.DETECTED, "clock_behind")
        assess(13 * HOUR, T + 30 * DAY, boot = "").gives(CheckState.UNKNOWN, "not_verified_since_reboot")
        // Two records with no identifier are not a proof of the same run.
        assess(13 * HOUR, T + 3 * HOUR, boot = "", saved = record.copy(boot = ""))
            .gives(CheckState.UNKNOWN, "same_boot_not_proved")
        // An exact record never gets an identifier that was not read together with the trusted time.
        assertEquals("", assess(13 * HOUR, T + 3 * HOUR, saved = record.copy(boot = "")).record?.boot)
    }

    @Test
    fun `an exact record with no proof of the same run gets a new last tick only near the line`() {
        assertEquals(13 * HOUR, assess(13 * HOUR, T + 3 * HOUR, boot = "").record?.lastTick)
        assertEquals(record, assess(13 * HOUR, T + 30 * DAY, boot = "").record)

        // The trusted time came 2 minutes after a start, so a quick restart looks the same.
        val early = record.copy(trustedTick = 2 * MINUTE, lastTick = 2 * MINUTE)
        assertEquals(early, assess(3 * MINUTE, T + MINUTE, boot = "", saved = early).record)
        // The error of the trusted time counts two times, as in the Swift rule.
        val limit = 2 * (TOLERANCE + MINUTE)
        for ((trustedTick, lastTick) in listOf(limit to limit, limit + SECOND to limit + MINUTE)) {
            val saved = record.copy(trustedTick = trustedTick, lastTick = trustedTick)
            assertEquals(lastTick, assess(limit + MINUTE, T + MINUTE, boot = "", saved = saved).record?.lastTick)
        }
    }

    @Test
    fun `the tick of another device or of a copied virtual machine is not added`() {
        val floor = T + 2 * HOUR - MINUTE - 2 * HOUR / 10_000
        for (device in listOf("other", "")) {
            val copied = assess(100 * HOUR, T + 3 * HOUR, device = device)
            copied.gives(CheckState.UNKNOWN, "not_verified_since_reboot")
            assertEquals(
                record.copy(
                    trusted = floor, error = 0, trustedTick = 100 * HOUR, lastTick = 100 * HOUR,
                    isExact = false, device = device,
                ),
                copied.record,
            )
        }

        val snapshot = assess(11 * HOUR, T + 3 * HOUR)
        snapshot.gives(CheckState.UNKNOWN, "not_verified_since_reboot")
        assertEquals(11 * HOUR, snapshot.record?.trustedTick)
        // The process that got the trusted time is on the same device, also when its identifier cannot be read.
        assess(13 * HOUR, T + 3 * HOUR, device = "", isSameProcess = true).gives(CheckState.CLEAN, null)
    }

    @Test
    fun `a tick that is a little lower is two reads in the wrong order, not a restart`() {
        val answer = assess(12 * HOUR - 5 * SECOND, T + 2 * HOUR)

        answer.gives(CheckState.CLEAN, null)
        assertEquals(record, answer.record)
    }

    @Test
    fun `with no trusted time only a clock before the system date is found`() {
        val limit = BUILD - DAY - TOLERANCE
        assess(HOUR, T + 365 * DAY, saved = null).gives(CheckState.UNKNOWN, "no_trusted_time")
        assess(HOUR, limit, saved = null).gives(CheckState.UNKNOWN, "no_trusted_time")

        val before = assess(HOUR, limit - 1, saved = null)
        before.gives(CheckState.DETECTED, "clock_before_build")
        assertNull(before.record)
    }

    @Test
    fun `a system date after the trusted time is wrong and does not count`() {
        val wrong = T + 300 * DAY

        assess(HOUR, T + 5 * HOUR, boot = "other", buildTime = wrong)
            .gives(CheckState.UNKNOWN, "not_verified_since_reboot")
        assess(13 * HOUR, T + 3 * HOUR, buildTime = wrong).gives(CheckState.CLEAN, null)
        // A clock before a right system date is also before the lower limit.
        assess(HOUR, BUILD - 2 * DAY, boot = "other", buildTime = T).gives(CheckState.DETECTED, "clock_behind")
    }

    @Test
    fun `random histories of an honest user give no threat and no lower limit above the real time`() {
        val random = Random(20261224)
        repeat(40_000) { history -> HonestDevice(random, hasBootId = history % 3 != 0).run() }
    }

    /**
     * A device with a right clock: up to one minute wrong, and a tick with an
     * error of up to 80 parts in a million.
     */
    private class HonestDevice(private val random: Random, private val hasBootId: Boolean) {
        private var real = T
        private var tick = random.nextLong(DAY)
        private val speed = 1 + random.nextInt(-80, 81) / 1_000_000.0
        private var boot = 0
        private var device = 0
        private var saved: ClockRecord? = null
        private var isSameProcess = false

        // Some changed systems have a date in the future. It counts only until the first trusted time.
        private val buildTime = if (random.nextInt(10) == 0) T + random.nextLong(400 * DAY) else BUILD

        fun run() {
            if (buildTime > T) receiveTrustedTime()
            repeat(20) {
                when (random.nextInt(12)) {
                    0, 1 -> pass(random.nextLong(3 * DAY))
                    2 -> pass(random.nextLong(10 * MINUTE))
                    3 -> isSameProcess = false
                    4 -> restart(random.nextLong(90 * DAY))
                    5 -> restart(random.nextLong(MINUTE))
                    6 -> receiveTrustedTime()
                    // A container starts again, and the tick goes on.
                    7 -> { boot++; isSameProcess = false }
                    8 -> if (random.nextInt(4) == 0) { device++; restart(0); tick = random.nextLong(100 * DAY) }
                    else -> check()
                }
            }
            check()
        }

        private fun pass(milliseconds: Long) {
            real += milliseconds
            tick += (milliseconds * speed).toLong()
        }

        private fun restart(off: Long) {
            real += off
            tick = random.nextLong(5 * SECOND, 2 * MINUTE)
            real += tick
            boot++
            isSameProcess = false
        }

        private fun receiveTrustedTime() {
            saved = ClockRecord(
                trusted = real - random.nextLong(MINUTE),
                error = MINUTE,
                trustedTick = tick,
                lastTick = tick,
                isExact = true,
                boot = bootId(),
                device = "$device",
                salt = "salt",
            )
            isSameProcess = true
        }

        private fun bootId() = if (hasBootId) "$boot" else ""

        private fun check() {
            // Another thread can save a later tick between the two reads of this one.
            val late = random.nextLong(4 * SECOND)
            val now = ClockReading(
                tick = tick - late,
                wall = real - late + random.nextLong(-MINUTE, MINUTE),
                boot = bootId(),
                device = "$device",
                isSameProcess = isSameProcess && saved?.isExact == true,
            )
            val answer = ClockRule.assess(saved, now, TOLERANCE, buildTime)

            assertNotEquals(CheckState.DETECTED, answer.state, "${answer.reason} $saved")
            answer.record?.let { assertTrue(it.floor(now.tick) <= real - late, "$it is above $real") }
            // Some checks cannot save.
            if (random.nextInt(10) != 0) saved = answer.record
        }
    }

    @Test
    fun `a clock change in the same run is always found when the boot identifier can be read`() {
        val random = Random(20261224)
        repeat(1_000) {
            val tick = 12 * HOUR + random.nextLong(100 * DAY)
            val change = random.nextLong(20 * MINUTE, 400 * DAY) * if (random.nextBoolean()) 1 else -1
            val answer = assess(tick, T + tick - 10 * HOUR + change)
            answer.gives(CheckState.DETECTED, "clock_skew")
            assertFalse(answer.record!!.floor(tick) > T + tick - 10 * HOUR)
        }
    }
}
