package dev.runtimeguard.runtime_guard.checks

/**
 * Reads the elements of one level of DER-encoded data, in order.
 * Data that is not correct makes [next] throw.
 */
internal class DerReader(private val data: ByteArray) {
    /** One element: its tag and its content bytes. */
    class Element(val isContextTag: Boolean, val tagNumber: Int, val content: ByteArray)

    private var position = 0

    fun all(): List<Element> = buildList { while (position < data.size) add(next()) }

    fun next(): Element {
        val first = unsignedByte()
        var tagNumber = first and LOW_TAG_MASK
        if (tagNumber == LOW_TAG_MASK) {
            // A tag number of 31 or more uses the next bytes, 7 bits each.
            tagNumber = 0
            do {
                val part = unsignedByte()
                tagNumber = (tagNumber shl 7) or (part and 0x7F)
            } while (part and 0x80 != 0)
        }
        var length = unsignedByte()
        if (length and 0x80 != 0) {
            val byteCount = length and 0x7F
            require(byteCount in 1..3) { "Unsupported length" }
            length = 0
            repeat(byteCount) { length = (length shl 8) or unsignedByte() }
        }
        require(length <= data.size - position) { "Length is past the end" }
        val content = data.copyOfRange(position, position + length)
        position += length
        return Element(isContextTag = (first shr 6) == CONTEXT_TAG_CLASS, tagNumber = tagNumber, content = content)
    }

    private fun unsignedByte(): Int = data[position++].toInt() and 0xFF

    private companion object {
        const val LOW_TAG_MASK = 0x1F
        const val CONTEXT_TAG_CLASS = 2
    }
}
