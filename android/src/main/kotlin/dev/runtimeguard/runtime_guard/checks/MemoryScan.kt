package dev.runtimeguard.runtime_guard.checks

import java.io.RandomAccessFile

/**
 * Searches the memory of this process for texts that an instrumentation
 * agent holds.
 *
 * It reads only private memory that no file on disk backs and that is
 * not writable: an injected agent is in such memory. The libraries of
 * the app and the shared code cache of the runtime are not. A clean app
 * has almost no such memory, so the scan is fast. The texts are stored
 * encoded, so this package does not hold them as plain text.
 *
 * It reads through the native library of the package, which also works in
 * a release build. Without that library it opens /proc/self/mem, which only
 * a debug build can open.
 *
 * Limits: an agent that removes or changes these texts is not found.
 * The scan stops after [MAXIMUM_TOTAL_SIZE] bytes.
 */
internal object MemoryScan {
    enum class Outcome { FOUND, NOT_FOUND, UNREADABLE }

    /** Reads [length] bytes at [address] into [buffer] from [offset]. Returns the count read, or -1. */
    fun interface Reader {
        fun read(address: Long, buffer: ByteArray, offset: Int, length: Int): Int
    }

    /** One line of the memory map of the process. */
    data class Mapping(val start: Long, val end: Long, val permissions: String, val path: String) {
        val size get() = end - start
    }

    private const val MEMORY_FILE = "/proc/self/mem"
    private const val MAXIMUM_MAPPING_SIZE = 64L * 1024 * 1024
    private const val MAXIMUM_TOTAL_SIZE = 96L * 1024 * 1024
    private const val CHUNK_SIZE = 1024 * 1024
    private const val ENCODING_KEY = 0x5A
    private const val PERMISSION_COUNT = 4

    /** "frida:rpc" and "FridaScriptEngine", each byte combined with the key. */
    private val ENCODED_MARKERS = listOf(
        intArrayOf(0x3C, 0x28, 0x33, 0x3E, 0x3B, 0x60, 0x28, 0x2A, 0x39),
        intArrayOf(
            0x1C, 0x28, 0x33, 0x3E, 0x3B, 0x09, 0x39, 0x28, 0x33, 0x2A, 0x2E, 0x1F, 0x34, 0x3D, 0x33, 0x34, 0x3F,
        ),
    )

    fun scan(memoryMap: List<String>): Outcome {
        if (NativeMemory.isLoaded) return scan(memoryMap, NativeMemory::read)
        val memory = runCatching { RandomAccessFile(MEMORY_FILE, "r") }.getOrNull() ?: return Outcome.UNREADABLE
        return memory.use {
            scan(memoryMap) { address, buffer, offset, length ->
                memory.seek(address)
                memory.read(buffer, offset, length)
            }
        }
    }

    fun scan(memoryMap: List<String>, reader: Reader): Outcome {
        val markers = ENCODED_MARKERS.map(::decode)
        val overlap = markers.maxOf { it.size } - 1
        val buffer = ByteArray(CHUNK_SIZE + overlap)
        var remaining = MAXIMUM_TOTAL_SIZE
        val isFound = memoryMap.mapNotNull(::parseMapping).filter(::isCandidate).any { mapping ->
            remaining -= mapping.size
            // A mapping can go away during the scan. Its read then fails, which is normal.
            remaining >= 0 && runCatching { contains(reader, mapping, buffer, overlap, markers) }.getOrDefault(false)
        }
        return if (isFound) Outcome.FOUND else Outcome.NOT_FOUND
    }

    /** Parses "start-end permissions offset device inode path". */
    fun parseMapping(line: String): Mapping? {
        val parts = line.trim().split(Regex("\\s+"), limit = 6)
        if (parts.size < 5) return null
        val range = parts[0].split('-')
        val start = range.getOrNull(0)?.toLongOrNull(16) ?: return null
        val end = range.getOrNull(1)?.toLongOrNull(16) ?: return null
        return Mapping(start, end, parts[1], parts.getOrElse(5) { "" })
    }

    /** Private, readable, not writable, and not backed by a file on disk. */
    fun isCandidate(mapping: Mapping): Boolean {
        val isReadOnly = mapping.permissions.length == PERMISSION_COUNT &&
            mapping.permissions[0] == 'r' && mapping.permissions[1] != 'w' && mapping.permissions[3] == 'p'
        val hasNoFile = mapping.path.isEmpty() || mapping.path.startsWith("/memfd:") || mapping.path.endsWith("(deleted)")
        return isReadOnly && hasNoFile && mapping.size in 1..MAXIMUM_MAPPING_SIZE
    }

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

    private fun contains(
        reader: Reader,
        mapping: Mapping,
        buffer: ByteArray,
        overlap: Int,
        markers: List<ByteArray>,
    ): Boolean {
        var position = mapping.start
        var kept = 0
        while (position < mapping.end) {
            val wanted = minOf(CHUNK_SIZE.toLong(), mapping.end - position).toInt()
            val read = reader.read(position, buffer, kept, wanted)
            if (read <= 0) return false
            val length = kept + read
            if (containsAny(buffer, length, markers)) return true
            // Keep the end of this chunk: a text can cross two chunks.
            kept = minOf(overlap, length)
            buffer.copyInto(buffer, 0, length - kept, length)
            position += read
        }
        return false
    }
}
