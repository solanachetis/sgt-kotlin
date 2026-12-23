package io.github.solanachetis.sgt.core

/**
 * Immutable 32-byte Solana PublicKey.
 */
class PublicKey(bytes: ByteArray) {
    val bytes: ByteArray = bytes.copyOf()

    init {
        require(this.bytes.size == SIZE) {
            "Solana PublicKey must be exactly $SIZE bytes, got ${this.bytes.size}"
        }
    }

    constructor(base58: String) : this(Base58.decode(base58))

    fun toBase58(): String = Base58.encode(bytes)

    override fun toString(): String = toBase58()

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PublicKey) return false
        return bytes.contentEquals(other.bytes)
    }

    override fun hashCode(): Int = bytes.contentHashCode()

    companion object {
        const val SIZE = 32

        fun fromBase58OrNull(base58: String): PublicKey? = runCatching { PublicKey(base58) }.getOrNull()
    }
}
