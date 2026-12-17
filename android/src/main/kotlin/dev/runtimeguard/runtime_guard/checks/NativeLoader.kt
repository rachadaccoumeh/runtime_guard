package dev.runtimeguard.runtime_guard.checks

/** Reads the library list of the system loader through the small native library of the package. */
internal object NativeLoader {
    /** The values for [LoaderView.parse], or null without the native library. */
    fun view(): LongArray? = if (NativeMemory.isLoaded) runCatching { read() }.getOrNull() else null

    @JvmStatic
    private external fun read(): LongArray?
}
