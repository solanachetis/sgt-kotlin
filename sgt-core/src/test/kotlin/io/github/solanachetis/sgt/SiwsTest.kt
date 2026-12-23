package io.github.solanachetis.sgt

import io.github.solanachetis.sgt.core.Base58
import io.github.solanachetis.sgt.siws.SiwsMessage
import io.github.solanachetis.sgt.siws.SiwsVerificationResult
import io.github.solanachetis.sgt.siws.SiwsVerifier
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.time.Instant

class SiwsTest {

    private fun generateEd25519Keypair(): Pair<ByteArray, java.security.PrivateKey> {
        val kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val rawPub = kp.public.encoded.copyOfRange(kp.public.encoded.size - 32, kp.public.encoded.size)
        return rawPub to kp.private
    }

    private fun signEd25519(privateKey: java.security.PrivateKey, data: ByteArray): ByteArray {
        val sig = Signature.getInstance("Ed25519")
        sig.initSign(privateKey)
        sig.update(data)
        return sig.sign()
    }

    @Test
    fun `SIWS message formats, parses, and verifies real Ed25519 signature`() {
        val (pubBytes, privKey) = generateEd25519Keypair()
        val address = Base58.encode(pubBytes)
        val now = Instant.parse("2026-12-23T14:00:00Z")

        val challenge = SiwsMessage.createChallenge(
            domain = "app.example.org",
            address = address,
            nonce = "nonce-987654",
            statement = "Sign in to verify your Solana Seeker.",
            uri = "https://app.example.org",
            ttlSeconds = 300,
            now = now
        )

        val rawText = challenge.toMessageString()
        val parsed = SiwsMessage.parse(rawText)
        assertNotNull(parsed)
        assertEquals(challenge.domain, parsed!!.domain)
        assertEquals(challenge.address, parsed.address)
        assertEquals(challenge.nonce, parsed.nonce)
        assertEquals(challenge.statement, parsed.statement)

        val signature = signEd25519(privKey, rawText.toByteArray(Charsets.UTF_8))
        val result = SiwsVerifier.verify(
            rawMessage = rawText,
            signatureBase58 = Base58.encode(signature),
            expectedDomain = "app.example.org",
            expectedNonce = "nonce-987654",
            now = now.plusSeconds(60)
        )
        assertTrue(result is SiwsVerificationResult.Valid)

        val expiredResult = SiwsVerifier.verify(
            rawMessage = rawText,
            signatureBase58 = Base58.encode(signature),
            expectedDomain = "app.example.org",
            expectedNonce = "nonce-987654",
            now = now.plusSeconds(600)
        )
        assertTrue(expiredResult is SiwsVerificationResult.Invalid)
    }
}
