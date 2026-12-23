package io.github.solanachetis.sgt

import io.ktor.client.*
import io.ktor.client.engine.cio.*
import io.github.solanachetis.sgt.core.PublicKey
import io.github.solanachetis.sgt.core.RpcTransport
import io.github.solanachetis.sgt.core.SolanaRpcClient
import io.github.solanachetis.sgt.siws.SiwsMessage
import io.github.solanachetis.sgt.siws.SiwsVerificationResult
import io.github.solanachetis.sgt.siws.SiwsVerifier
import io.github.solanachetis.sgt.token.SgtVerificationResult
import io.github.solanachetis.sgt.token.SgtVerifier
import io.github.solanachetis.sgt.token.TokenMetadataExtension
import java.io.Closeable
import java.time.Instant

/**
 * Result of combined Seeker authentication (SIWS cryptographic proof + on-chain SGT verification).
 */
sealed class SeekerAuthResult {
    data class Authenticated(
        val wallet: PublicKey,
        val message: SiwsMessage,
        val sgtMint: PublicKey,
        val memberNumber: Long?,
        val isNonTransferable: Boolean = false,
        val metadata: TokenMetadataExtension? = null
    ) : SeekerAuthResult()

    data class Rejected(
        val reason: String
    ) : SeekerAuthResult()

    val isAuthenticated: Boolean get() = this is Authenticated
}

/**
 * Unified Kotlin entry point for verifying Solana Seeker Genesis Tokens (SGT) and SIWS challenges.
 */
class SgtAuthClient(
    val rpcClient: SolanaRpcClient,
    val sgt: SgtVerifier = SgtVerifier(rpcClient)
) : Closeable {

    val siws: SiwsVerifier = SiwsVerifier

    /**
     * Authoritative two-step Seeker verification:
     * 1. Verifies the SIWS Ed25519 signature, domain, nonce, and timestamps.
     * 2. Verifies on-chain that the signed wallet holds a genuine Seeker Genesis Token (SGT).
     *
     * [expectedNonce] must be the single-use nonce your backend issued for this sign-in attempt.
     *
     * Note: RPC or network failures throw [io.github.solanachetis.sgt.core.SolanaRpcException]
     * so callers can distinguish transient RPC errors from unverified wallets.
     */
    suspend fun verifySeekerSignIn(
        rawSiwsMessage: String,
        signatureBase58: String,
        expectedDomain: String,
        expectedNonce: String,
        useDasApi: Boolean = false,
        now: Instant = Instant.now()
    ): SeekerAuthResult {
        val siwsResult = SiwsVerifier.verify(
            rawMessage = rawSiwsMessage,
            signatureBase58 = signatureBase58,
            expectedDomain = expectedDomain,
            expectedNonce = expectedNonce,
            now = now
        )

        if (siwsResult is SiwsVerificationResult.Invalid) {
            return SeekerAuthResult.Rejected("SIWS failed: ${siwsResult.reason}")
        }

        val validSiws = siwsResult as SiwsVerificationResult.Valid
        val sgtResult = if (useDasApi) {
            sgt.verifyViaDas(validSiws.publicKey)
        } else {
            sgt.verify(validSiws.publicKey)
        }

        return when (sgtResult) {
            is SgtVerificationResult.Verified -> SeekerAuthResult.Authenticated(
                wallet = validSiws.publicKey,
                message = validSiws.message,
                sgtMint = sgtResult.sgtMint,
                memberNumber = sgtResult.memberNumber,
                isNonTransferable = sgtResult.isNonTransferable,
                metadata = sgtResult.metadata
            )
            is SgtVerificationResult.NotVerified -> SeekerAuthResult.Rejected(
                "SGT verification failed: ${sgtResult.reason}"
            )
        }
    }

    override fun close() {
        rpcClient.close()
    }

    companion object {
        fun mainnet(
            rpcUrl: String = SgtConstants.MAINNET_RPC_URL,
            httpClient: HttpClient = HttpClient(CIO),
            ownsClient: Boolean = true
        ): SgtAuthClient {
            val rpc = SolanaRpcClient(rpcUrl = rpcUrl, httpClient = httpClient, ownsClient = ownsClient)
            return SgtAuthClient(rpcClient = rpc)
        }

        fun mainnet(
            rpcUrl: String = SgtConstants.MAINNET_RPC_URL,
            transport: RpcTransport
        ): SgtAuthClient {
            val rpc = SolanaRpcClient(rpcUrl = rpcUrl, transport = transport)
            return SgtAuthClient(rpcClient = rpc)
        }
    }
}
