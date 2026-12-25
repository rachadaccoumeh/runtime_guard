package dev.runtimeguard.runtime_guard.checks

import dev.runtimeguard.runtime_guard.CheckState
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.util.concurrent.atomic.AtomicLong
import kotlin.concurrent.thread
import kotlin.math.abs
import kotlin.random.Random
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

private const val MINUTE = 60_000L
private const val HOUR = 60 * MINUTE
private const val T = 1_800_000_000_000L
private const val BOOT_ID = "0f3c9a52-9b1f-4c1e-8f0a-4a5f3f6f2f11"
private const val DEVICE_ID = "9774d56d682e549c"

class ClockRecordStoreTest {
    private val folder = Files.createTempDirectory("runtime_guard").toFile()
    private val file = File(folder, "clock.record")
    private val tick = AtomicLong(10 * HOUR)
    private val wall = AtomicLong(T)
    private val device = ClockDevice({ file }, { BOOT_ID }, { DEVICE_ID })
    private val lockedDevice = ClockDevice({ throw IOException("locked") }, { BOOT_ID }, { DEVICE_ID })

    @AfterTest
    fun removeFolder() {
        folder.deleteRecursively()
    }

    /** Each store is one process of the app. */
    private fun process() = ClockRecordStore(tick::get, wall::get)

    private fun pass(milliseconds: Long) {
        tick.addAndGet(milliseconds)
        wall.addAndGet(milliseconds)
    }

    private fun ClockRecordStore.answer(on: ClockDevice = device): Pair<CheckState, String?> =
        check(on, tolerance = 300_000, buildTime = 0).let { it.state to it.reason }

    private val clean = CheckState.CLEAN to null
    private val skew = CheckState.DETECTED to "clock_skew"
    private val noTrustedTime = CheckState.UNKNOWN to "no_trusted_time"

    private fun savedRecord() = ClockRecordStore.decode(file.readText())!!

    @Test
    fun `a check directly after the trusted time sees it and saves it`() {
        val app = process()
        assertEquals(noTrustedTime, app.answer())
        app.setTrustedTime(T)
        assertEquals(clean, app.answer())
        app.setTrustedTime(T - 24 * HOUR)
        assertEquals(skew, app.answer(), "a new trusted time replaces the old one, also a lower one")
        app.setTrustedTime(T)
        assertEquals(clean, app.answer())
        assertEquals(T, savedRecord().trusted)
    }

    @Test
    fun `a trusted time after each server response does not write the file each time`() {
        val app = process()
        app.setTrustedTime(T)
        assertEquals(clean, app.answer())
        val first = file.readText()
        repeat(20) {
            pass(2_000)
            app.setTrustedTime(wall.get() + 500)
            app.save(device)
            assertEquals(clean, app.answer())
        }
        assertEquals(first, file.readText())

        pass(MINUTE)
        assertEquals(clean, app.answer())
        assertEquals(tick.get(), savedRecord().lastTick)
        app.setTrustedTime(wall.get() + 500)
        app.save(device)
        assertEquals(wall.get() + 500, savedRecord().trusted, "a time after one minute counts")
        app.setTrustedTime(wall.get() + 5_000)
        app.save(device)
        assertEquals(wall.get() + 5_000, savedRecord().trusted, "a time that is different counts at once")
    }

    @Test
    fun `the next process finds a clock change from the time when no process ran`() {
        process().apply { setTrustedTime(T); save(device) }

        pass(5 * HOUR)
        assertEquals(clean, process().answer())
        wall.addAndGet(24 * HOUR)
        assertEquals(skew, process().answer())
        wall.addAndGet(-48 * HOUR)
        assertEquals(skew, process().answer())
    }

    @Test
    fun `the tick is the one of the arrival, not of the write`() {
        val app = process()
        app.setTrustedTime(T)
        pass(2 * HOUR)
        app.save(device)

        assertEquals(10 * HOUR, savedRecord().trustedTick)
        assertEquals(clean, process().answer())
    }

    @Test
    fun `a late save does not remove the last tick of a check`() {
        val app = process()
        app.setTrustedTime(T)
        pass(HOUR)
        app.answer()
        app.save(device)

        assertEquals(11 * HOUR, savedRecord().lastTick)
    }

    @Test
    fun `a broken, a half and a newer file count as no trusted time and stay as they are`() {
        process().apply { setTrustedTime(T); save(device) }
        val full = file.readText()
        val broken = listOf("", "x", full.dropLast(1), full.take(full.length / 2), full + "D", full.replaceFirst("1 ", "2 "))

        for (text in broken) {
            file.writeText(text)
            assertEquals(noTrustedTime, process().answer(), text)
            assertEquals(text, file.readText())
        }
    }

    @Test
    fun `a file that cannot be read is unknown and is not written`() {
        assertEquals(CheckState.UNKNOWN to "state_not_readable", process().answer(lockedDevice))

        // A folder in the place of the file exists and has no text.
        file.mkdir()
        assertEquals(CheckState.UNKNOWN to "state_not_readable", process().answer())
        assertTrue(file.isDirectory)
    }

    @Test
    fun `the trusted time of this process counts when the storage fails and is saved later`() {
        val app = process()
        app.setTrustedTime(T)
        app.save(lockedDevice)
        pass(HOUR)
        assertEquals(clean, app.answer(lockedDevice))
        wall.addAndGet(HOUR)
        assertEquals(skew, app.answer(lockedDevice))
        assertFalse(file.exists())

        assertEquals(skew, app.answer())
        assertEquals(10 * HOUR, savedRecord().trustedTick)

        // Another process left a broken file, or its older record.
        file.writeText("x")
        assertEquals(skew, app.answer())
        assertEquals(T, savedRecord().trusted)
        file.writeText(ClockRecordStore.encode(savedRecord().copy(trusted = 0, trustedTick = HOUR)))
        assertEquals(skew, app.answer())
        assertEquals(T, savedRecord().trusted)
    }

    @Test
    fun `a newer trusted time of another process counts`() {
        val first = process().apply { setTrustedTime(T - 24 * HOUR); save(device) }
        assertEquals(skew, first.answer())

        pass(HOUR)
        process().apply { setTrustedTime(wall.get()); save(device) }
        assertEquals(clean, first.answer())
    }

    @Test
    fun `a trusted time that waited for its write does not replace a newer one`() {
        // The server time was wrong, and the system stopped the process before the write.
        val stopped = process().apply { setTrustedTime(T - 24 * HOUR) }
        pass(HOUR)
        process().apply { setTrustedTime(wall.get()); save(device) }

        stopped.save(device)
        assertEquals(clean, process().answer())
        assertEquals(clean, stopped.answer())
        assertEquals(clean, process().answer())
    }

    @Test
    fun `with no trusted time the identifiers are not read`() {
        val app = process()
        assertEquals(noTrustedTime, app.answer(ClockDevice({ file }, { error("boot") }, { error("device") })))
    }

    @Test
    fun `the first trusted time after a restart wins over the record from before it`() {
        val noBootId = ClockDevice({ file }, { "" }, { DEVICE_ID })
        process().apply { setTrustedTime(T); save(noBootId) }

        tick.set(HOUR)
        wall.addAndGet(HOUR)
        val app = process().apply { setTrustedTime(wall.get()) }
        assertEquals(clean, app.answer(noBootId))
        assertEquals(clean, app.answer(noBootId))
        assertEquals(CheckState.UNKNOWN to "same_boot_not_proved", process().answer(noBootId))
    }

    @Test
    fun `the file has no plain identifier and no equal hash in two records`() {
        val app = process()
        app.setTrustedTime(T)
        app.save(device)
        val first = savedRecord()
        app.setTrustedTime(T + HOUR)
        app.save(device)

        assertFalse(file.readText().contains(BOOT_ID))
        assertFalse(file.readText().contains(DEVICE_ID))
        assertEquals(64, first.boot.length)
        assertNotEquals(first.boot, savedRecord().boot)
        assertNotEquals(first.device, savedRecord().device)
        // No temporary file stays.
        assertEquals(listOf(file.name), folder.list()?.toList())
    }

    @Test
    fun `a record is the same after a write and a read, also with no identifiers`() {
        val record = ClockRecord(T, 60_000, 1, 2, isExact = false, boot = "", device = "", salt = "ab")

        assertEquals(record, ClockRecordStore.decode(ClockRecordStore.encode(record)))
        assertNull(ClockRecordStore.decode(ClockRecordStore.encode(record).replace(" 2 ", " two ")))
    }

    @Test
    fun `a process that stops between the clock reads tries again, 3 times`() {
        var stops = 1
        val app = ClockRecordStore(tick::get) { wall.get().also { if (stops-- > 0) pass(HOUR) } }
        app.setTrustedTime(T)
        assertEquals(clean, app.answer())

        stops = 3
        assertEquals(CheckState.UNKNOWN to "clock_not_readable", app.answer())
    }

    @Test
    fun `threads that set, save and check at the same time get no false answer`() {
        val app = process()
        app.setTrustedTime(T)
        val answers = java.util.Collections.synchronizedSet(mutableSetOf<Pair<CheckState, String?>>())

        List(4) { number ->
            thread {
                repeat(50) {
                    if (number == 0) app.setTrustedTime(T)
                    if (number == 1) app.save(device)
                    answers += app.answer()
                }
            }
        }.forEach { it.join() }

        assertEquals(setOf(clean), answers.toSet())
        assertEquals(T, savedRecord().trusted)
    }

    /**
     * Two processes share the file. At each read of the file or of a clock, the system can stop the
     * process, or the other process can check or get a trusted time.
     */
    @Test
    fun `random histories of two processes give no false alarm and no false clean`() {
        repeat(1_000) { seed ->
            file.delete()
            tick.set(10 * HOUR)
            wall.set(T)
            val random = Random(seed)
            val isHonest = seed % 2 == 0
            var boot = 0
            var change = 0L
            var isNested = false
            val apps = arrayOfNulls<ClockRecordStore>(2)

            fun device() = ClockDevice(
                { if (random.nextInt(20) == 0) throw IOException("locked") else file },
                { if (seed % 3 == 0) "" else "$boot" },
                { DEVICE_ID },
            )

            fun use(number: Int) {
                val app = apps[number]!!
                if (random.nextInt(3) == 0) {
                    // A stop here would make the time late. No check can see that.
                    val wasNested = isNested
                    isNested = true
                    app.setTrustedTime(wall.get() - random.nextLong(MINUTE))
                    isNested = wasNested
                    if (random.nextBoolean()) app.save(device())
                    return
                }
                val answer = app.answer(device()).first
                if (isHonest) assertNotEquals(CheckState.DETECTED, answer, "seed $seed")
                if (abs(change) > HOUR) assertNotEquals(CheckState.CLEAN, answer, "seed $seed")
            }

            fun interrupt(number: Int) {
                if (isNested) return
                isNested = true
                when (random.nextInt(20)) {
                    0 -> pass(random.nextLong(10 * HOUR))
                    1 -> use(1 - number)
                }
                isNested = false
            }

            fun startApp(number: Int) {
                apps[number] = ClockRecordStore(
                    { interrupt(number); tick.get() },
                    { interrupt(number); wall.get() + change },
                )
            }

            fun startApps() = repeat(2, ::startApp)
            startApps()
            repeat(30) {
                when (random.nextInt(10)) {
                    0, 1 -> pass(random.nextLong(72 * HOUR))
                    2 -> startApp(random.nextInt(2))
                    3 -> {
                        wall.addAndGet(random.nextLong(1_000 * HOUR))
                        tick.set(random.nextLong(3_000, 2 * MINUTE))
                        wall.addAndGet(tick.get())
                        boot++
                        startApps()
                    }
                    4 -> if (!isHonest) change = random.nextLong(-200 * HOUR, 200 * HOUR)
                    else -> use(random.nextInt(2))
                }
            }
        }
    }
}
