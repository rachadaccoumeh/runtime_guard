package dev.runtimeguard.runtime_guard.checks

import java.io.File
import java.io.RandomAccessFile
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

internal class SystemCodeTest {
    private val runtime = "/apex/com.android.art/lib64/libart.so"
    private val content = ByteArray(700_000) { (it * 31 % 251).toByte() }
    private val file = File.createTempFile("library", ".so").apply { writeBytes(content) }

    @AfterTest
    fun deleteFile() {
        file.delete()
    }

    /** The memory of a process that maps [content] at the address 0x10000. */
    private fun memory(bytes: ByteArray) = MemoryScan.Reader { address, buffer, offset, length ->
        bytes.copyInto(buffer, offset, (address - BASE).toInt(), (address - BASE).toInt() + length)
        length
    }

    private fun code(from: Int, to: Int, path: String = runtime, permissions: String = "r-xp") =
        MemoryScan.Mapping(BASE + from, BASE + to, permissions, path, from.toLong())

    private fun changed(mappings: List<MemoryScan.Mapping>, reader: MemoryScan.Reader) =
        SystemCode.changedLibraries(mappings, reader) { RandomAccessFile(file, "r") }

    @Test
    fun `code that is equal to the file is clean, in one part and in several`() {
        assertEquals(emptyList(), changed(listOf(code(4096, 700_000)), memory(content)))
        assertEquals(emptyList(), changed(listOf(code(4096, 8192), code(8192, 700_000)), memory(content)))
    }

    @Test
    fun `one changed byte is found, also in the last part`() {
        for (position in listOf(4096, 300_000, 699_999)) {
            val hooked = content.copyOf().also { it[position] = (it[position] + 1).toByte() }
            assertEquals(listOf("libart.so"), changed(listOf(code(4096, 8192), code(8192, 700_000)), memory(hooked)))
        }
    }

    @Test
    fun `other executable memory in the place of a part of the code is found`() {
        fun around(middle: MemoryScan.Mapping) =
            changed(listOf(code(4096, 8192), middle, code(12_288, 700_000)), memory(content))

        assertEquals(listOf("libart.so"), around(code(8192, 12_288, path = "")))
        assertEquals(listOf("libart.so"), around(code(8192, 12_288, path = "", permissions = "--xp")))
        assertEquals(emptyList(), around(code(8192, 12_288, path = "", permissions = "r--p")))
        // Android 10 and some phone makers map code with no read permission.
        assertEquals(emptyList(), around(code(8192, 12_288, permissions = "--xp")))
        // Not in the place of the missing part, so it can be normal code that is only near.
        assertEquals(emptyList(), around(code(8192, 10_000, path = "")))
    }

    @Test
    fun `a change is also found when the code around it is not readable`() {
        val changedPage = content.copyOf().also { it[9000] = (it[9000] + 1).toByte() }
        fun around(middle: MemoryScan.Mapping, memory: ByteArray) = changed(
            listOf(code(4096, 8192, permissions = "--xp"), middle, code(12_288, 700_000, permissions = "--xp")),
            memory(memory),
        )

        assertEquals(emptyList(), around(code(8192, 12_288), content))
        assertEquals(listOf("libart.so"), around(code(8192, 12_288), changedPage))
        assertEquals(listOf("libart.so"), around(code(8192, 12_288, path = ""), content))
    }

    @Test
    fun `memory or a file that cannot be read is no sign`() {
        assertEquals(emptyList(), changed(listOf(code(0, 700_000)), { _, _, _, _ -> -1 }))
        // The memory map goes past the end of the file.
        assertEquals(emptyList(), changed(listOf(code(600_000, 800_000)), { _, _, _, length -> length }))
        val noFile = SystemCode.changedLibraries(listOf(code(0, 700_000)), memory(content)) { error("no file") }
        assertEquals(emptyList(), noFile)
    }

    @Test
    fun `only readable code of a system library counts`() {
        assertTrue(SystemCode.isSystemCode(code(0, 4096)))
        assertTrue(SystemCode.isSystemCode(code(0, 4096, "/system/lib/libart.so")))
        assertTrue(SystemCode.isSystemCode(code(0, 4096, permissions = "rwxp")))
        assertFalse(SystemCode.isSystemCode(code(0, 4096, permissions = "r--p")))
        assertFalse(SystemCode.isSystemCode(code(0, 4096, permissions = "--xp")))
        assertFalse(SystemCode.isSystemCode(code(0, 4096, "/data/app/a/lib/arm64/libc.so")))
        assertFalse(SystemCode.isSystemCode(code(0, 4096, "/system/lib64/libutils.so")))
    }

    private companion object {
        const val BASE = 0x10000L
    }
}
