package io.github.solanachetis.sgt

import io.github.solanachetis.sgt.core.Base58
import io.github.solanachetis.sgt.core.PublicKey
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class Base58AndPublicKeyTest {

    @Test
    fun `base58 roundtrip preserves leading zeros and bytes`() {
        val raw = ByteArray(32) { i -> if (i < 3) 0 else (i * 7).toByte() }
        val encoded = Base58.encode(raw)
        assertTrue(encoded.startsWith("111"))
        assertArrayEquals(raw, Base58.decode(encoded))
    }

    @Test
    fun `official SGT constants parse as valid 32-byte PublicKeys`() {
        val keys = listOf(
            SgtConstants.TOKEN_2022_PROGRAM_ID,
            SgtConstants.SGT_MINT_AUTHORITY,
            SgtConstants.SGT_GROUP_ADDRESS,
            SgtConstants.SGT_METADATA_ADDRESS
        )
        for (k in keys) {
            val pubkey = PublicKey(k)
            assertEquals(32, pubkey.bytes.size)
            assertEquals(k, pubkey.toBase58())
        }
    }
}
