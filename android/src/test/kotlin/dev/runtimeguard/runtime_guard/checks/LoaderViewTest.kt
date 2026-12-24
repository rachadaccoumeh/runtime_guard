package dev.runtimeguard.runtime_guard.checks

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Tests for the compare of the loader list with the memory map. They need no device. */
class LoaderViewTest {
    private val elfStart = byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte())

    /** A library at 0x1000 to 0x5000 with its code at 0x2000 to 0x3000. */
    private val library = LoaderView.Library(start = 0x1000, end = 0x5000, codeStart = 0x2000, codeEnd = 0x3000)

    private fun snapshot(
        liveCount: Long = 1,
        loadCount: Long = 1,
        unloadCount: Long = 0,
        libraries: List<LoaderView.Library> = listOf(library),
        isComplete: Boolean = true,
    ) = LoaderView.Snapshot(liveCount, loadCount, unloadCount, libraries, isComplete)

    private fun mapping(start: Long, end: Long, permissions: String, path: String) =
        MemoryScan.Mapping(start, end, permissions, path)

    /** Memory that holds [content] at each address in [starts], and zero bytes at each other address. */
    private fun memory(content: ByteArray, vararg starts: Long) = MemoryScan.Reader { address, buffer, offset, length ->
        val source = if (address in starts) content else ByteArray(length)
        source.copyInto(buffer, offset, 0, length)
        length
    }

    private val unreadable = MemoryScan.Reader { _, _, _, _ -> -1 }

    @Test
    fun `the values of the native library become a snapshot`() {
        val raw = longArrayOf(3, 5, 2, 1, 0x1000, 0x5000, 0x2000, 0x3000, 0x8000, 0x9000, 0, 0)

        val parsed = LoaderView.parse(raw)

        assertEquals(
            LoaderView.Snapshot(
                liveCount = 3,
                loadCount = 5,
                unloadCount = 2,
                libraries = listOf(library, LoaderView.Library(0x8000, 0x9000, 0, 0)),
                isComplete = true,
            ),
            parsed,
        )
    }

    @Test
    fun `values with a wrong length give no snapshot`() {
        assertNull(LoaderView.parse(null))
        assertNull(LoaderView.parse(longArrayOf(1, 1, 0)))
        assertNull(LoaderView.parse(longArrayOf(1, 1, 0, 1, 0x1000, 0x5000)))
    }

    @Test
    fun `fewer libraries in the list than the counters say is a mismatch`() {
        assertTrue(LoaderView.isCountMismatch(snapshot(liveCount = 9, loadCount = 12, unloadCount = 2)))
    }

    @Test
    fun `a list that agrees with the counters or has more libraries is no mismatch`() {
        assertFalse(LoaderView.isCountMismatch(snapshot(liveCount = 10, loadCount = 12, unloadCount = 2)))
        // A load that fails after the file is read raises only the unload counter.
        assertFalse(LoaderView.isCountMismatch(snapshot(liveCount = 10, loadCount = 12, unloadCount = 3)))
    }

    @Test
    fun `a system with no counters gives no mismatch`() {
        assertFalse(LoaderView.isCountMismatch(snapshot(liveCount = 0, loadCount = -1, unloadCount = -1)))
    }

    @Test
    fun `a library with its code in a memory file is found`() {
        val mappings = listOf(mapping(0x1000, 0x5000, "r-xp", "/memfd:jit-cache (deleted)"))

        assertTrue(LoaderView.hasLibraryFromMemoryFile(snapshot(), mappings))
    }

    @Test
    fun `a library with its code in a file or in named memory is not reported`() {
        val paths = listOf(
            "/system/lib64/libc.so",
            "/data/app/~~a/com.example.app-b/base.apk",
            // A file that an update of an other app replaced while this app runs.
            "/data/app/~~c/com.google.android.webview-d/base.apk (deleted)",
            // The loader puts a library with 4 KB alignment in such memory on a device with 16 KB pages.
            "[anon:libold.so (compat loaded)]",
            "",
            "[vdso]",
        )

        for (path in paths) {
            val mappings = listOf(mapping(0x1000, 0x5000, "r-xp", path))

            assertFalse(LoaderView.hasLibraryFromMemoryFile(snapshot(), mappings), path)
        }
    }

    @Test
    fun `a library with no code or with no mapping is not reported`() {
        val noCode = snapshot(libraries = listOf(LoaderView.Library(0x1000, 0x5000, 0, 0)))
        val memoryFile = listOf(mapping(0x1000, 0x5000, "r-xp", "/memfd:x (deleted)"))

        assertFalse(LoaderView.hasLibraryFromMemoryFile(noCode, memoryFile))
        assertFalse(LoaderView.hasLibraryFromMemoryFile(snapshot(), emptyList()))
    }

    @Test
    fun `executable memory with no file that starts as a library and that the loader does not hold is found`() {
        val paths = listOf("", "/memfd:jit-cache (deleted)", "[anon:some name]")

        for (path in paths) {
            val mappings = listOf(mapping(0x9000, 0xA000, "r-xp", path))

            assertTrue(LoaderView.hasLibraryOutsideLoader(snapshot(), mappings, memory(elfStart, 0x9000)), path)
        }
    }

    @Test
    fun `a library start followed by executable memory is found`() {
        val mappings = listOf(
            mapping(0x9000, 0xA000, "r--p", ""),
            mapping(0xA000, 0xB000, "r-xp", ""),
        )

        assertTrue(LoaderView.hasLibraryOutsideLoader(snapshot(), mappings, memory(elfStart, 0x9000)))
    }

    @Test
    fun `memory that the loader holds is not reported`() {
        val mappings = listOf(mapping(0x1000, 0x5000, "r-xp", "[anon:libold.so (compat loaded)]"))

        assertFalse(LoaderView.hasLibraryOutsideLoader(snapshot(), mappings, memory(elfStart, 0x1000)))
    }

    @Test
    fun `memory of a file is not reported`() {
        val paths = listOf(
            "/apex/com.android.art/javalib/arm64/boot.oat",
            "/data/app/~~a/b/oat/arm64/base.odex",
            "[vdso]",
            // Android 11 and later can compile the system classes into memory at the start.
            "/memfd:boot.oat (deleted)",
            "/memfd:boot-framework.oat (deleted)",
        )

        for (path in paths) {
            val mappings = listOf(mapping(0x9000, 0xA000, "r-xp", path))

            assertFalse(LoaderView.hasLibraryOutsideLoader(snapshot(), mappings, memory(elfStart, 0x9000)), path)
        }
    }

    @Test
    fun `a memory file with only the end of such a name is reported`() {
        for (path in listOf("/memfd:x.oat (deleted)", "/memfd:bootx.oat (deleted)", "/memfd:boot.oat.so (deleted)")) {
            val mappings = listOf(mapping(0x9000, 0xA000, "r-xp", path))

            assertTrue(LoaderView.hasLibraryOutsideLoader(snapshot(), mappings, memory(elfStart, 0x9000)), path)
        }
    }

    @Test
    fun `executable memory that does not start as a library is not reported`() {
        val mappings = listOf(mapping(0x9000, 0xA000, "r-xp", "/memfd:jit-cache (deleted)"))

        assertFalse(LoaderView.hasLibraryOutsideLoader(snapshot(), mappings, memory(elfStart)))
        assertFalse(LoaderView.hasLibraryOutsideLoader(snapshot(), mappings, unreadable))
    }

    @Test
    fun `a library start with no executable memory after it is not reported`() {
        val mappings = listOf(
            mapping(0x9000, 0xA000, "r--p", ""),
            // Not next to the first mapping.
            mapping(0xC000, 0xD000, "r-xp", ""),
        )

        assertFalse(LoaderView.hasLibraryOutsideLoader(snapshot(), mappings, memory(elfStart, 0x9000)))
    }

    @Test
    fun `memory that cannot be read is not opened`() {
        val mappings = listOf(mapping(0x9000, 0xA000, "--xp", ""))
        var reads = 0
        val counting = MemoryScan.Reader { _, _, _, _ -> reads++; -1 }

        assertFalse(LoaderView.hasLibraryOutsideLoader(snapshot(), mappings, counting))
        assertEquals(0, reads)
    }

    @Test
    fun `a list of the loader that is not complete gives no result for memory outside it`() {
        val mappings = listOf(mapping(0x9000, 0xA000, "r-xp", ""))

        assertFalse(LoaderView.hasLibraryOutsideLoader(snapshot(isComplete = false), mappings, memory(elfStart, 0x9000)))
    }

    @Test
    fun `the signals of a clean process are empty`() {
        val mappings = listOf(
            mapping(0x1000, 0x5000, "r-xp", "/system/lib64/libc.so"),
            mapping(0x9000, 0xA000, "r-xp", "/memfd:jit-cache (deleted)"),
        )

        assertEquals(emptyList(), LoaderView.signals(snapshot(), mappings, memory(elfStart)))
    }

    @Test
    fun `each sign has its reason`() {
        val hidden = snapshot(liveCount = 1, loadCount = 3, unloadCount = 0)
        val mappings = listOf(
            mapping(0x1000, 0x5000, "r-xp", "/memfd:jit-cache (deleted)"),
            mapping(0x9000, 0xA000, "r-xp", ""),
        )

        assertEquals(
            listOf("library_count_mismatch", "library_from_memory_file", "library_outside_loader"),
            LoaderView.signals(hidden, mappings, memory(elfStart, 0x9000)),
        )
    }
}
