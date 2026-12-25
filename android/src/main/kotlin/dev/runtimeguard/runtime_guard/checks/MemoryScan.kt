package dev.runtimeguard.runtime_guard.checks

import java.io.RandomAccessFile
import java.util.concurrent.ConcurrentHashMap

/**
 * Searches the memory of this process for texts that an instrumentation
 * agent holds.
 *
 * It reads only private memory that is not writable and that no file on
 * disk backs (an injected agent is in such memory) or that a file in the
 * folder of the app backs (an agent library added to a changed copy of
 * the app is there). The libraries of the system and the shared code
 * cache of the runtime are not read. The texts are stored
 * encoded, so this package does not hold them as plain text.
 *
 * It reads through the native library of the package, which also works in
 * a release build. Without that library it opens /proc/self/mem, which only
 * a debug build can open.
 *
 * A file of the app that was read to its end with no text is not read
 * again while it stays in the same place: these files are most of the work.
 * Memory with no file is read in each scan.
 *
 * Limits: an agent that removes or changes these texts is not found.
 * A later change of the memory of such a file in the same place is not found.
 * The scan reads [MAXIMUM_TOTAL_SIZE] bytes at most, and leaves out what
 * does not fit.
 */
internal object MemoryScan {
    /** [FOUND_IN_APP_FILE]: only a file in the folder of the app has the text. The code of the app itself can hold it. */
    enum class Outcome { FOUND, FOUND_IN_APP_FILE, NOT_FOUND, UNREADABLE }

    /** Reads [length] bytes at [address] into [buffer] from [offset]. Returns the count read, or -1. */
    fun interface Reader {
        fun read(address: Long, buffer: ByteArray, offset: Int, length: Int): Int
    }

    /** One line of the memory map of the process. [offset] is the position of [start] in the file. */
    data class Mapping(
        val start: Long,
        val end: Long,
        val permissions: String,
        val path: String,
        val offset: Long = 0,
        /** The device and the number of the file, "00:00 0" for memory with no file. */
        val file: String = "",
    ) {
        val size get() = end - start
    }

    private const val MEMORY_FILE = "/proc/self/mem"
    private const val MAXIMUM_MAPPING_SIZE = 64L * 1024 * 1024
    private const val MAXIMUM_TOTAL_SIZE = 96L * 1024 * 1024
    private const val CHUNK_SIZE = 1024 * 1024
    private const val ENCODING_KEY = 0x5A
    private const val PERMISSION_COUNT = 4

    /**
     * On a device with 16 KB pages, Android 16 and later copy a library
     * that is made for 4 KB pages into memory with one of these names.
     */
    private const val COPIED_LIBRARY_PREFIX = "[anon:16k:"
    private const val COPIED_LIBRARY_SUFFIX = " (compat loaded)]"

    /** The files of the app that were read to their end with no text. */
    private val cleanFiles: MutableSet<Mapping> = ConcurrentHashMap.newKeySet()

    private enum class Search { FOUND, NOT_FOUND, NOT_COMPLETE }

    /** Made once: making a pattern for each line of a large memory map is slow. */
    private val WHITESPACE = Regex("\\s+")

    /** "frida:rpc" and "FridaScriptEngine", each byte combined with the key. */
    private val ENCODED_MARKERS = listOf(
        intArrayOf(0x3C, 0x28, 0x33, 0x3E, 0x3B, 0x60, 0x28, 0x2A, 0x39),
        intArrayOf(
            0x1C, 0x28, 0x33, 0x3E, 0x3B, 0x09, 0x39, 0x28, 0x33, 0x2A, 0x2E, 0x1F, 0x34, 0x3D, 0x33, 0x34, 0x3F,
        ),
    )

    /** [appFolder] is the folder of the installed app file, or null to skip the files of the app. */
    fun scan(memoryMap: List<String>, appFolder: String?): Outcome {
        if (NativeMemory.isLoaded) return scan(memoryMap, NativeMemory::read, appFolder, cleanFiles)
        val memory = runCatching { RandomAccessFile(MEMORY_FILE, "r") }.getOrNull() ?: return Outcome.UNREADABLE
        return memory.use {
            val reader = Reader { address, buffer, offset, length ->
                memory.seek(address)
                memory.read(buffer, offset, length)
            }
            scan(memoryMap, reader, appFolder, cleanFiles)
        }
    }

    /** @param cleanFiles the files that this scan does not read again. The scan changes it. */
    fun scan(
        memoryMap: List<String>,
        reader: Reader,
        appFolder: String? = null,
        cleanFiles: MutableSet<Mapping> = mutableSetOf(),
    ): Outcome {
        val markers = ENCODED_MARKERS.map(::decode)
        val overlap = markers.maxOf { it.size } - 1
        val buffer = ByteArray(CHUNK_SIZE + overlap)
        var remaining = MAXIMUM_TOTAL_SIZE
        // Memory with no file first: the size limit must not hide it behind the files of the app.
        val candidates = memoryMap.mapNotNull(::parseMapping).filter { isCandidate(it, appFolder) }
            .sortedBy { isAppFile(it, appFolder) }
        cleanFiles.retainAll(candidates.toSet())
        val found = candidates.firstOrNull { mapping ->
            // One large mapping that does not fit must not stop the search of the smaller ones after it.
            if (mapping.size > remaining) return@firstOrNull false
            // Also for a clean file, so that each scan searches the same files.
            remaining -= mapping.size
            if (mapping in cleanFiles) return@firstOrNull false
            // A mapping can go away during the scan. Its read then fails, which is normal.
            val search = runCatching { search(reader, mapping, buffer, overlap, markers) }.getOrDefault(Search.NOT_COMPLETE)
            if (search == Search.NOT_FOUND && isInFolder(mapping, appFolder)) cleanFiles += mapping
            search == Search.FOUND
        }
        return when {
            found == null -> Outcome.NOT_FOUND
            isAppFile(found, appFolder) -> Outcome.FOUND_IN_APP_FILE
            else -> Outcome.FOUND
        }
    }

    /** Parses "start-end permissions offset device inode path". */
    fun parseMapping(line: String): Mapping? {
        val parts = line.trim().split(WHITESPACE, limit = 6)
        if (parts.size < 5) return null
        val range = parts[0].split('-')
        val start = range.getOrNull(0)?.toLongOrNull(16) ?: return null
        val end = range.getOrNull(1)?.toLongOrNull(16) ?: return null
        val offset = parts[2].toLongOrNull(16) ?: return null
        return Mapping(start, end, parts[1], parts.getOrElse(5) { "" }, offset, "${parts[3]} ${parts[4]}")
    }

    /** Private, readable, not writable, and backed by no file or by a file in [appFolder]. */
    fun isCandidate(mapping: Mapping, appFolder: String? = null): Boolean {
        val isReadOnly = mapping.permissions.length == PERMISSION_COUNT &&
            mapping.permissions[0] == 'r' && mapping.permissions[1] != 'w' && mapping.permissions[3] == 'p'
        val hasNoFile = mapping.path.isEmpty() || mapping.path.startsWith("/memfd:") || mapping.path.endsWith("(deleted)")
        return isReadOnly && (hasNoFile || isAppFile(mapping, appFolder)) && mapping.size in 1..MAXIMUM_MAPPING_SIZE
    }

    /** A file in the folder of the app, or the copy that the system made of a library. */
    private fun isAppFile(mapping: Mapping, appFolder: String?): Boolean =
        isInFolder(mapping, appFolder) || mapping.path.startsWith(COPIED_LIBRARY_PREFIX) ||
            mapping.path.endsWith(COPIED_LIBRARY_SUFFIX)

    private fun isInFolder(mapping: Mapping, appFolder: String?): Boolean =
        appFolder != null && mapping.path.startsWith("$appFolder/")

    /** True when [data], up to [length], holds one of the [markers]. */
    fun containsAny(data: ByteArray, length: Int, markers: List<ByteArray>): Boolean =
        markers.any { marker -> indexOf(data, length, marker) >= 0 }

    /** Plain loops: this runs over each byte of the scanned memory. */
    private fun indexOf(data: ByteArray, length: Int, marker: ByteArray): Int {
        val first = marker[0]
        for (start in 0..length - marker.size) {
            if (data[start] != first) continue
            var matched = 1
            while (matched < marker.size && data[start + matched] == marker[matched]) matched++
            if (matched == marker.size) return start
        }
        return -1
    }

    fun decode(encoded: IntArray): ByteArray = ByteArray(encoded.size) { (encoded[it] xor ENCODING_KEY).toByte() }

    private fun search(
        reader: Reader,
        mapping: Mapping,
        buffer: ByteArray,
        overlap: Int,
        markers: List<ByteArray>,
    ): Search {
        var position = mapping.start
        var kept = 0
        while (position < mapping.end) {
            val wanted = minOf(CHUNK_SIZE.toLong(), mapping.end - position).toInt()
            val read = reader.read(position, buffer, kept, wanted)
            if (read <= 0) return Search.NOT_COMPLETE
            val length = kept + read
            if (containsAny(buffer, length, markers)) return Search.FOUND
            // Keep the end of this chunk: a text can cross two chunks.
            kept = minOf(overlap, length)
            buffer.copyInto(buffer, 0, length - kept, length)
            position += read
        }
        return Search.NOT_FOUND
    }
}
