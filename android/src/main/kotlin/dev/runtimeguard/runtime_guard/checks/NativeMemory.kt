package dev.runtimeguard.runtime_guard.checks

/** Reads memory of this process through the small native library of the package. */
internal object NativeMemory {
    /** False in unit tests on the computer and when the app has no build for this CPU. */
    val isLoaded: Boolean = runCatching { System.loadLibrary("runtime_guard") }.isSuccess

    /** Copies [length] bytes at [address] into [buffer]. Returns the count read, or -1. */
    @JvmStatic
    external fun read(address: Long, buffer: ByteArray, offset: Int, length: Int): Int
}
