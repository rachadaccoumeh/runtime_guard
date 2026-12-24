package dev.runtimeguard.runtime_guard.checks

/**
 * Compares what the system loader says about the libraries of this process
 * with the memory map. The signs do not depend on the name of a tool.
 *
 * Source of the loader data: the public call `dl_iterate_phdr`, through the
 * native library of the package ([NativeLoader]).
 *
 * Limits: a tool that loads its code with a loader of its own and removes
 * the start of the library from memory is not found. A tool that changes
 * what this process reads from its memory map hides the last 2 signs. An
 * app that loads its own code from memory (some app packers do) also
 * reports them.
 */
internal object LoaderView {
    /** A library that the loader holds, from [start] to [end]. A library with no code has 0 for both code values. */
    data class Library(val start: Long, val end: Long, val codeStart: Long, val codeEnd: Long)

    /**
     * [liveCount] libraries are in the list of the loader. [loadCount] and
     * [unloadCount] are its own counters, or -1 below Android 11, which
     * has none. [isComplete] is false when [libraries] does not hold the
     * full list.
     */
    data class Snapshot(
        val liveCount: Long,
        val loadCount: Long,
        val unloadCount: Long,
        val libraries: List<Library>,
        val isComplete: Boolean,
    )

    private const val HEADER_LENGTH = 4
    private const val ROW_LENGTH = 4
    private const val MEMORY_FILE_PREFIX = "/memfd:"
    private const val NAMED_MEMORY_PREFIX = "[anon:"

    /**
     * Android 11 and later can compile the system classes into memory files
     * at the start, when the files on disk do not fit after an update of the
     * runtime. The runtime then loads them with its own loader. The names are
     * `boot.oat` and `boot-<part>.oat`. A tool can use such a name too.
     */
    private val COMPILED_SYSTEM_CLASSES = Regex("""/memfd:(?:.*/)?boot(?:-[^/]*)?\.oat \(deleted\)""")

    /** The first bytes of each library file. */
    private val LIBRARY_START = byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte())

    /** Reads the values of [NativeLoader.view]: 4 header values, then 4 values for each library. */
    fun parse(raw: LongArray?): Snapshot? {
        if (raw == null || raw.size < HEADER_LENGTH || (raw.size - HEADER_LENGTH) % ROW_LENGTH != 0) return null
        val libraries = (HEADER_LENGTH until raw.size step ROW_LENGTH).map { row ->
            Library(raw[row], raw[row + 1], raw[row + 2], raw[row + 3])
        }
        return Snapshot(raw[0], raw[1], raw[2], libraries, isComplete = raw[3] != 0L)
    }

    /** The reasons for `hooks`. [mappings] must be read before the [snapshot] is made. */
    fun signals(snapshot: Snapshot, mappings: List<MemoryScan.Mapping>, reader: MemoryScan.Reader): List<String> =
        buildList {
            if (isCountMismatch(snapshot)) add("library_count_mismatch")
            if (hasLibraryFromMemoryFile(snapshot, mappings)) add("library_from_memory_file")
            if (hasLibraryOutsideLoader(snapshot, mappings, reader)) add("library_outside_loader")
        }

    /**
     * True when the list of the loader has fewer libraries than its own
     * counters say. The loader counts each library that it links and each
     * library that it unloads. A library that is removed from the list by
     * hand, with no unload, makes the list too short.
     *
     * A list that is longer than the counters say is normal: a load that
     * fails after the file is read raises only the unload counter.
     */
    fun isCountMismatch(snapshot: Snapshot): Boolean =
        snapshot.loadCount >= 0 && snapshot.liveCount < snapshot.loadCount - snapshot.unloadCount

    /**
     * True when the code of a library that the loader holds is in a memory
     * file. The system loads each library from a file on disk. An injector
     * that uses the system loader gives it a memory file, so no file of the
     * tool is on disk. The name of the memory file does not count: such
     * tools give it the name of a memory file of the runtime.
     *
     * Memory with no file at all is not a sign: on a device with 16 KB
     * pages, the loader copies a library with 4 KB alignment into such
     * memory.
     */
    fun hasLibraryFromMemoryFile(snapshot: Snapshot, mappings: List<MemoryScan.Mapping>): Boolean =
        snapshot.libraries.any { library ->
            library.codeEnd > library.codeStart &&
                mappings.firstOrNull { library.codeStart >= it.start && library.codeStart < it.end }
                    ?.path?.startsWith(MEMORY_FILE_PREFIX) == true
        }

    /**
     * True when memory with no file starts as a library file starts, is
     * executable or has executable memory directly after it, and is not
     * part of a library that the loader holds. A loader that is not the
     * system loader made it.
     */
    fun hasLibraryOutsideLoader(
        snapshot: Snapshot,
        mappings: List<MemoryScan.Mapping>,
        reader: MemoryScan.Reader,
    ): Boolean {
        // Without the full list, a library of the system loader can look unknown.
        if (!snapshot.isComplete) return false
        val start = ByteArray(LIBRARY_START.size)
        return mappings.withIndex().any { (index, mapping) ->
            hasNoFile(mapping) && mapping.permissions.startsWith('r') &&
                (isExecutable(mapping) || isExecutableDirectlyAfter(mapping, mappings.getOrNull(index + 1))) &&
                snapshot.libraries.none { mapping.start < it.end && mapping.end > it.start } &&
                reader.read(mapping.start, start, 0, start.size) == start.size && start.contentEquals(LIBRARY_START)
        }
    }

    private fun hasNoFile(mapping: MemoryScan.Mapping): Boolean =
        mapping.path.isEmpty() || mapping.path.startsWith(NAMED_MEMORY_PREFIX) ||
            (mapping.path.startsWith(MEMORY_FILE_PREFIX) && !COMPILED_SYSTEM_CLASSES.matches(mapping.path))

    private fun isExecutable(mapping: MemoryScan.Mapping): Boolean = 'x' in mapping.permissions

    private fun isExecutableDirectlyAfter(mapping: MemoryScan.Mapping, next: MemoryScan.Mapping?): Boolean =
        next != null && next.start == mapping.end && hasNoFile(next) && isExecutable(next)
}
