package dev.runtimeguard.runtime_guard.checks

import dev.runtimeguard.runtime_guard.CheckState

/**
 * The saved trusted time. All times are in milliseconds. A tick is the time
 * since the start of the device, with sleep: the user cannot set it.
 *
 * The device clock is never in the record. A record with the highest clock
 * value would alarm an honest user whose clock was ahead one time.
 *
 * @property trusted the trusted time, or a time that the real time is not below
 * @property error the largest error of [trusted]
 * @property trustedTick the tick at [trusted]
 * @property lastTick the last tick that was saved
 * @property isExact true for a trusted time of one known run of the device, false for a lower limit only
 * @property boot salted hash of the boot identifier, empty when it could not be read
 * @property device salted hash of the device identifier, empty when it could not be read
 */
internal data class ClockRecord(
    val trusted: Long,
    val error: Long,
    val trustedTick: Long,
    val lastTick: Long,
    val isExact: Boolean,
    val boot: String,
    val device: String,
    val salt: String,
) {
    /** The real time is not below this value at [tick] of the same run of the device. */
    fun floor(tick: Long): Long = trusted - error + (tick - trustedTick) - drift(tick)

    /** The largest error of the tick itself: 100 parts in a million. */
    fun drift(tick: Long): Long = (tick - trustedTick) / 10_000
}

/**
 * The values of one moment.
 *
 * @property boot hash of the boot identifier with the salt of the record, empty when it cannot be read
 * @property device hash of the device identifier with the salt of the record, empty when it cannot be read
 * @property isSameProcess true when this process got the trusted time of the record. A process does not
 *   live through a restart of the device, so this proves the same run.
 */
internal class ClockReading(
    val tick: Long,
    val wall: Long,
    val boot: String,
    val device: String,
    val isSameProcess: Boolean,
)

/** The answer of the rule. [record] is the record to save, null when there is none. */
internal class ClockAnswer(val state: CheckState, val reason: String?, val record: ClockRecord? = null)

/** Compares the device clock with the saved trusted time. It calls no platform code. */
internal object ClockRule {
    /** Two reads can come in the wrong order, so a tick that is a little lower proves nothing. */
    private const val TICK_MARGIN = 5_000L
    private const val DAY = 86_400_000L

    /**
     * @param tolerance the permitted difference
     * @param buildTime the date of the system. It counts only with no record: a clock before it is
     *   also before each later trusted time. A trusted time before it shows that the date is wrong, as
     *   a changed system can have it, or that the system got an update later.
     */
    fun assess(saved: ClockRecord?, now: ClockReading, tolerance: Long, buildTime: Long): ClockAnswer {
        if (saved == null) {
            return if (now.wall < buildTime - DAY - tolerance) {
                ClockAnswer(CheckState.DETECTED, "clock_before_build")
            } else {
                ClockAnswer(CheckState.UNKNOWN, "no_trusted_time")
            }
        }

        val record = prepare(saved, now)
        val isSameBoot = now.isSameProcess || (record.boot.isNotEmpty() && record.boot == now.boot)
        val error = record.error + record.drift(now.tick)
        val isBehind = now.wall < record.floor(now.tick) - tolerance
        val isAhead = now.wall > record.trusted + (now.tick - record.trustedTick) + tolerance + error
        val moved = record.copy(lastTick = maxOf(record.lastTick, now.tick))
        // An exact record with no proof of the same run stays as it is.
        val next = if (isSameBoot || !record.isExact) moved else record
        return when {
            record.isExact && isSameBoot ->
                if (isBehind || isAhead) {
                    ClockAnswer(CheckState.DETECTED, "clock_skew", next)
                } else {
                    ClockAnswer(CheckState.CLEAN, null, next)
                }
            isBehind -> ClockAnswer(CheckState.DETECTED, "clock_behind", next)
            // A new run can look like this one when the trusted time came soon after a start.
            record.isExact && !isAhead -> ClockAnswer(
                CheckState.UNKNOWN,
                "same_boot_not_proved",
                if (record.trustedTick > 2 * (tolerance + error)) moved else record,
            )
            else -> ClockAnswer(CheckState.UNKNOWN, "not_verified_since_reboot", next)
        }
    }

    /** Makes the record a lower limit when the device or its run is not surely the same. */
    private fun prepare(record: ClockRecord, now: ClockReading): ClockRecord {
        val isOtherDevice = !now.isSameProcess && (now.device.isEmpty() || now.device != record.device)
        val isTickLower = now.tick < record.lastTick - TICK_MARGIN
        val isBootKnown = record.boot.isNotEmpty() && now.boot.isNotEmpty()
        val lowerLimit = record.copy(
            trusted = record.floor(record.lastTick),
            error = 0,
            lastTick = now.tick,
            isExact = false,
            boot = now.boot,
            device = now.device,
        )
        return when {
            // The tick of another device, or of a copy of a virtual machine, says nothing about the saved time.
            isOtherDevice || (isTickLower && isBootKnown && record.boot == now.boot) ->
                lowerLimit.copy(trustedTick = now.tick)
            // The device started again, so the full tick is new time.
            isTickLower -> lowerLimit.copy(trustedTick = 0)
            // A container can give a new identifier while the tick goes on, so this proves no restart.
            !now.isSameProcess && isBootKnown && record.boot != now.boot ->
                record.copy(isExact = false, boot = now.boot)
            else -> record
        }
    }
}
