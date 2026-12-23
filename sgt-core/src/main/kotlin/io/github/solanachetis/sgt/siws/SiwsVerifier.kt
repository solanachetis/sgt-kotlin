package io.github.solanachetis.sgt.siws

import io.github.solanachetis.sgt.core.Base58
import io.github.solanachetis.sgt.core.Ed25519
import io.github.solanachetis.sgt.core.PublicKey
import java.time.Instant

sealed class SiwsVerificationResult {
    data class Valid(
        val message: SiwsMessage,
        val publicKey: PublicKey
    ) : SiwsVerificationResult()

    data class Invalid(
        val reason: String
    ) : SiwsVerificationResult()

    val isValid: Boolean get() = this is Valid
}

/**
 * Cryptographic and semantic verifier for Sign-In With Solana (SIWS) payloads.
 *
 * The expected domain and nonce are mandatory: without them, a signature made for another
 * site, or one that was already used, would be accepted.
 */
object SiwsVerifier {

    fun verify(
        rawMessage: String,
        signatureBase58: String,
        expectedDomain: String,
        expectedNonce: String,
        now: Instant = Instant.now()
    ): SiwsVerificationResult {
        val signatureBytes = runCatching { Base58.decode(signatureBase58) }.getOrNull()
            ?: return SiwsVerificationResult.Invalid("Invalid Base58 signature")
        return verify(rawMessage, signatureBytes, expectedDomain, expectedNonce, now)
    }

    fun verify(
        rawMessage: String,
        signatureBytes: ByteArray,
        expectedDomain: String,
        expectedNonce: String,
        now: Instant = Instant.now()
    ): SiwsVerificationResult {
        if (expectedDomain.isBlank()) {
            return SiwsVerificationResult.Invalid("Expected domain must not be blank")
        }
        if (expectedNonce.isBlank()) {
            return SiwsVerificationResult.Invalid("Expected nonce must not be blank")
        }

        val parsed = SiwsMessage.parse(rawMessage)
            ?: return SiwsVerificationResult.Invalid("Malformed SIWS message")

        if (parsed.domain != expectedDomain) {
            return SiwsVerificationResult.Invalid("Domain mismatch: expected '$expectedDomain', got '${parsed.domain}'")
        }

        if (parsed.nonce != expectedNonce) {
            return SiwsVerificationResult.Invalid("Nonce mismatch")
        }

        parsed.notBefore?.let { notBeforeStr ->
            val notBefore = runCatching { Instant.parse(notBeforeStr) }.getOrNull()
                ?: return SiwsVerificationResult.Invalid("Invalid Not Before timestamp: $notBeforeStr")
            if (now.isBefore(notBefore)) {
                return SiwsVerificationResult.Invalid("SIWS message is not valid yet (Not Before: $notBeforeStr)")
            }
        }

        parsed.expirationTime?.let { expStr ->
            val expiration = runCatching { Instant.parse(expStr) }.getOrNull()
                ?: return SiwsVerificationResult.Invalid("Invalid Expiration Time timestamp: $expStr")
            if (now.isAfter(expiration)) {
                return SiwsVerificationResult.Invalid("SIWS message has expired (Expiration Time: $expStr)")
            }
        }

        val pubKey = PublicKey.fromBase58OrNull(parsed.address)
            ?: return SiwsVerificationResult.Invalid("Invalid Solana public key in SIWS message")

        val isSignatureValid = Ed25519.verify(
            publicKey = pubKey.bytes,
            message = rawMessage.toByteArray(Charsets.UTF_8),
            signature = signatureBytes
        )
        if (!isSignatureValid) {
            return SiwsVerificationResult.Invalid("Ed25519 signature verification failed")
        }

        return SiwsVerificationResult.Valid(message = parsed, publicKey = pubKey)
    }
}
