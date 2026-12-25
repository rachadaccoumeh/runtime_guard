package dev.runtimeguard.runtime_guard.checks

import java.io.RandomAccessFile

/**
 * Compares the code of system libraries in the memory of this process with
 * the library file on disk. The system never writes to this code, so both
 * are equal in a clean process. A hook engine that replaces methods or
 * functions writes its jumps into it. The sign does not depend on the name
 * of a tool. Other executable memory between two parts of the code of one
 * file is also a sign: an engine can put its changed page there.
 *
 * Limits: a hook that changes only data, for example a table of function
 * addresses, is not found. Android 10 can map this code with no read
 * permission: then only a part that an engine made readable, to change it,
 * is compared. A tool that gives this process a false
 * memory map or false file content hides the sign. An app that has its own
 * hook engine, for example for performance measurements, also reports it.
 */
internal object SystemCode {
    /** The runtime, which hooks of Java and Kotlin methods change, and the base library of native code. */
    private val LIBRARY_NAMES = setOf("libart.so", "libc.so")

    /** The folders of the system. An app cannot write to them. */
    private val SYSTEM_FOLDERS = listOf("/apex/", "/system/")
    private const val CHUNK_SIZE = 256 * 1024

    /**
     * The names of the libraries whose code is not the code of the file.
     * A test gives [openFile].
     */
    fun changedLibraries(
        mappings: List<MemoryScan.Mapping>,
        reader: MemoryScan.Reader,
        openFile: (String) -> RandomAccessFile = { RandomAccessFile(it, "r") },
    ): List<String> = (changedFiles(mappings, reader, openFile) + filesWithForeignCode(mappings))
        .map(::fileName).distinct()

    /** The files whose code in the memory is not the code on the disk. */
    private fun changedFiles(
        mappings: List<MemoryScan.Mapping>,
        reader: MemoryScan.Reader,
        openFile: (String) -> RandomAccessFile,
    ): Set<String> = mappings.filter(::isSystemCode).groupBy { it.path }
        .filter { (path, parts) ->
            // A file that cannot be read gives no answer, and no answer is not a sign.
            runCatching { openFile(path).use { file -> parts.any { isChanged(it, reader, file) } } }.getOrDefault(false)
        }
        .keys

    /**
     * The files with executable memory of another source between two parts
     * of their code, in the place of the missing part. A hole, a part that is
     * not executable, or a part of the same file that is not readable is no
     * sign: a system can have them. The parts around it can be not readable,
     * as on Android 10.
     */
    private fun filesWithForeignCode(mappings: List<MemoryScan.Mapping>): List<String> =
        mappings.sortedBy { it.start }.windowed(3).mapNotNull { (before, middle, after) ->
            before.path.takeIf {
                isExecutableSystemFile(before) && isExecutableSystemFile(after) && after.path == before.path &&
                    middle.path != before.path && middle.permissions.getOrNull(2) == 'x' &&
                    before.end == middle.start && middle.end == after.start &&
                    after.offset - before.offset == after.start - before.start
            }
        }

    /** A hook engine can leave the changed code writable, so only "readable" and "executable" count. */
    internal fun isSystemCode(mapping: MemoryScan.Mapping): Boolean =
        mapping.permissions.startsWith('r') && isExecutableSystemFile(mapping)

    private fun isExecutableSystemFile(mapping: MemoryScan.Mapping): Boolean =
        mapping.permissions.getOrNull(2) == 'x' &&
            SYSTEM_FOLDERS.any(mapping.path::startsWith) && fileName(mapping.path) in LIBRARY_NAMES

    private fun fileName(path: String): String = path.substringAfterLast('/')

    private fun isChanged(mapping: MemoryScan.Mapping, reader: MemoryScan.Reader, file: RandomAccessFile): Boolean {
        val inMemory = ByteArray(minOf(CHUNK_SIZE.toLong(), mapping.size).toInt())
        val onDisk = ByteArray(inMemory.size)
        var done = 0L
        file.seek(mapping.offset)
        while (done < mapping.size) {
            val length = minOf(inMemory.size.toLong(), mapping.size - done).toInt()
            // Memory that cannot be read, or that went away, gives no answer.
            if (reader.read(mapping.start + done, inMemory, 0, length) != length) return false
            file.readFully(onDisk, 0, length)
            if (!inMemory.contentEquals(onDisk)) return true
            done += length
        }
        return false
    }
}
