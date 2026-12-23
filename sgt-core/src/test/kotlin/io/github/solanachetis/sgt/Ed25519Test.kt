package io.github.solanachetis.sgt

import io.github.solanachetis.sgt.core.Ed25519
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class Ed25519Test {

    private fun hexToBytes(hex: String): ByteArray {
        require(hex.length % 2 == 0)
        return ByteArray(hex.length / 2) { i ->
            hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    @Test
    fun `RFC 8032 Section 7_1 Test Vector 1 (empty message)`() {
        val publicKey = hexToBytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        val message = ByteArray(0)
        val signature = hexToBytes(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )

        assertTrue(Ed25519.isOnCurve(publicKey))
        assertTrue(Ed25519.verify(publicKey, message, signature))

        val tamperedSig = signature.copyOf().apply { this[0] = (this[0].toInt() xor 0x01).toByte() }
        assertFalse(Ed25519.verify(publicKey, message, tamperedSig))
        assertFalse(Ed25519.verify(publicKey, byteArrayOf(0x01), signature))
    }

    @Test
    fun `RFC 8032 Section 7_1 Test Vector 2 (1-byte message 0x72)`() {
        val publicKey = hexToBytes("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        val message = hexToBytes("72")
        val signature = hexToBytes(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" +
                "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        )

        assertTrue(Ed25519.isOnCurve(publicKey))
        assertTrue(Ed25519.verify(publicKey, message, signature))
    }

    @Test
    fun `rejects non-canonical signature with S greater than or equal to L`() {
        val publicKey = hexToBytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        val signature = hexToBytes(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        )
        assertFalse(Ed25519.verify(publicKey, ByteArray(0), signature))
    }
}
