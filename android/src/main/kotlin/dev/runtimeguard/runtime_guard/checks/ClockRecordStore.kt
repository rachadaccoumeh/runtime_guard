package dev.runtimeguard.runtime_guard.checks

import dev.runtimeguard.runtime_guard.CheckState
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom
import kotlin.math.abs

/**
 * What the check needs from the device. The identifiers are read only when there is a trusted time.
 *
 * @property file gives the file of the record. It throws when the storage of the app is locked.
 * @property bootId gives an empty text when it cannot be read
 * @property deviceId gives an empty text when it cannot be read
 */
internal class ClockDevice(val file: () -> File, val bootId: () -> String, val deviceId: () -> String)

/**
 * Keeps the trusted time in a file, so that it is still there after a
 * restart of the app or of the device.
 *
 * An error of the storage never throws: the trusted time of this process
 * also stays in memory, and each check tries to save it again.
 *
 * More than one process of the app can use the file. A file that is not
 * complete counts as no trusted time.
 */
internal class ClockRecordStore(private val tick: () -> Long, private val wall: () -> Long) {
    /** The trusted time that this process got, and the tick of the same moment. */
    private class TrustedTime(val milliseconds: Long, val tick: Long)

    @Volatile private var latest: TrustedTime? = null

    /** The value of [latest] that is in the file. The lock of this object protects it. */
    private var saved: TrustedTime? = null

    /**
     * Does not use the file, so it can run on the main thread. The next
     * [check] sees the new time. An app can call this after each server
     * response, so a time that says the same as a very new one changes nothing.
     */
    fun setTrustedTime(milliseconds: Long) {
        val next = TrustedTime(milliseconds, tick())
        if (latest?.let { isSame(it, next) } != true) latest = next
    }

    private fun isSame(known: TrustedTime, next: TrustedTime): Boolean {
        val passed = next.tick - known.tick
        return passed in 0 until WRITE_INTERVAL &&
            abs(known.milliseconds + passed - next.milliseconds) <= SAME_TIME_DIFFERENCE
    }

    /** Writes the latest trusted time, when no check did it before. */
    @Synchronized
    fun save(device: ClockDevice) {
        val own = latest
        if (own != null && own !== saved && !isReplaced(own, device)) write(own, device, newRecord(own, device))
    }

    /**
     * True when another process saved a newer trusted time before this one was written, for example
     * because the system stopped this process. The boot identifier proves that the ticks fit together.
     */
    private fun isReplaced(own: TrustedTime, device: ClockDevice): Boolean {
        val other = runCatching { read(device.file()) }.getOrNull() ?: return false
        return other.isExact && other.trustedTick > own.tick &&
            other.boot.isNotEmpty() && other.boot == hash(other.salt, device.bootId())
    }

    @Synchronized
    fun check(device: ClockDevice, tolerance: Long, buildTime: Long): ClockAnswer {
        val own = latest
        var isReadable = true
        val loaded = if (own != null && own !== saved && !isReplaced(own, device)) {
            null
        } else {
            try {
                read(device.file())
            } catch (_: Exception) {
                isReadable = false
                null
            }
        }
        // Another process can write a newer trusted time, or an old one over ours.
        val isOwnNewer = own != null && (loaded == null || !loaded.isExact || loaded.trustedTick < own.tick)
        val record = if (own != null && isOwnNewer) newRecord(own, device) else loaded
        if (record == null && !isReadable) return ClockAnswer(CheckState.UNKNOWN, "state_not_readable")

        // The record comes first. A tick that is older than the record would look like a restart.
        val (tickNow, wallNow) = readClocks() ?: return ClockAnswer(CheckState.UNKNOWN, "clock_not_readable")
        val now = ClockReading(
            tick = tickNow,
            wall = wallNow,
            boot = record?.let { hash(it.salt, device.bootId()) }.orEmpty(),
            device = record?.let { hash(it.salt, device.deviceId()) }.orEmpty(),
            isSameProcess = own != null && record != null && record.isExact &&
                record.trusted == own.milliseconds && record.trustedTick == own.tick,
        )
        val answer = ClockRule.assess(record, now, tolerance, buildTime)
        if (isReadable && answer.record != null && isWorthWriting(answer.record, loaded)) write(own, device, answer.record)
        return answer
    }

    /** A file write has a cost for the device, so a record with only a slightly newer tick waits. */
    private fun isWorthWriting(record: ClockRecord, inFile: ClockRecord?): Boolean =
        inFile == null || record.copy(lastTick = inFile.lastTick) != inFile ||
            record.lastTick - inFile.lastTick >= WRITE_INTERVAL

    /** The system can stop the process between two reads, so the tick is read before and after the clock. */
    private fun readClocks(): Pair<Long, Long>? {
        repeat(MAX_READS) {
            val before = tick()
            val wallNow = wall()
            if (tick() - before <= MAX_READ_MILLISECONDS) return before to wallNow
        }
        return null
    }

    private fun newRecord(own: TrustedTime, device: ClockDevice): ClockRecord {
        val salt = ByteArray(SALT_BYTES).also { SecureRandom().nextBytes(it) }.toHex()
        return ClockRecord(
            trusted = own.milliseconds,
            error = TRUSTED_TIME_ERROR,
            trustedTick = own.tick,
            lastTick = own.tick,
            isExact = true,
            boot = hash(salt, device.bootId()),
            device = hash(salt, device.deviceId()),
            salt = salt,
        )
    }

    private fun write(own: TrustedTime?, device: ClockDevice, record: ClockRecord) {
        if (runCatching { device.file().replaceText(encode(record)) }.isSuccess) saved = own
    }

    internal companion object {
        /** The app does not tell how long its request took. */
        const val TRUSTED_TIME_ERROR = 60_000L
        private const val WRITE_INTERVAL = 60_000L
        private const val SAME_TIME_DIFFERENCE = 2_000L
        private const val MAX_READS = 3
        private const val MAX_READ_MILLISECONDS = 1_000L
        private const val SALT_BYTES = 16
        private const val VERSION = "1"
        private const val EMPTY = "-"

        /** The last part, so a file with a missing or a wrong end is found. */
        private const val END = "END"

        fun encode(record: ClockRecord): String = with(record) {
            listOf(
                VERSION, trusted, error, trustedTick, lastTick, isExact,
                boot.ifEmpty { EMPTY }, device.ifEmpty { EMPTY }, salt, END,
            ).joinToString(" ")
        }

        /** Null for a text that is not a full record of this version. */
        fun decode(text: String): ClockRecord? {
            val parts = text.split(" ")
            if (parts.size != 10 || parts.first() != VERSION || parts.last() != END) return null
            return ClockRecord(
                trusted = parts[1].toLongOrNull() ?: return null,
                error = parts[2].toLongOrNull() ?: return null,
                trustedTick = parts[3].toLongOrNull() ?: return null,
                lastTick = parts[4].toLongOrNull() ?: return null,
                isExact = parts[5].toBooleanStrictOrNull() ?: return null,
                boot = parts[6].takeUnless { it == EMPTY }.orEmpty(),
                device = parts[7].takeUnless { it == EMPTY }.orEmpty(),
                salt = parts[8],
            )
        }

        /** Null when there is no record or a broken one. Throws when the file cannot be read. */
        private fun read(file: File): ClockRecord? = if (file.exists()) decode(file.readText()) else null

        private fun hash(salt: String, value: String): String = if (value.isEmpty()) {
            ""
        } else {
            MessageDigest.getInstance("SHA-256").digest((salt + value).toByteArray()).toHex()
        }

        private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
    }
}
