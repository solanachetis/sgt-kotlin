package io.github.solanachetis.sgt.android

import io.github.solanachetis.sgt.core.PublicKey
import io.github.solanachetis.sgt.siws.SiwsMessage
import io.github.solanachetis.sgt.token.SgtVerificationResult
import kotlinx.serialization.Serializable
import java.time.Instant

/**
 * Input parameters for initiating a Sign-In With Solana (SIWS) session via Mobile Wallet Adapter / Seed Vault.
 *
 * [nonce] must be a fresh single-use value issued by your backend. Messages expire after
 * [DEFAULT_TTL_SECONDS] unless [expirationTime] is set explicitly.
 */
data class SeekerSignInRequest(
    val domain: String,
    val statement: String = "Sign in to verify your Solana Seeker.",
    val nonce: String,
    val uri: String? = null,
    val version: String? = "1",
    val chainId: String? = "mainnet",
    val issuedAt: String? = Instant.now().toString(),
    val expirationTime: String? = Instant.now().plusSeconds(DEFAULT_TTL_SECONDS).toString(),
    val notBefore: String? = null,
    val requestId: String? = null,
    val resources: List<String> = emptyList(),
    val address: String? = null
) {
    init {
        require(domain.isNotBlank()) { "SIWS domain must not be blank" }
        require(nonce.isNotBlank() && nonce.length >= 8) { "SIWS nonce must be at least 8 characters long" }
    }

    companion object {
        const val DEFAULT_TTL_SECONDS = 600L
    }
}

/**
 * Serializable payload ready to POST to your backend server for authoritative
 * SIWS + SGT verification via `SgtAuthClient.verifySeekerSignIn(...)`.
 */
@Serializable
data class BackendVerificationPayload(
    val walletAddress: String,
    val rawSiwsMessage: String,
    val signatureBase58: String
)

/**
 * Persisted Solana Seeker wallet session cached across app launches.
 */
@Serializable
data class SeekerSession(
    val walletAddress: String,
    val authToken: String,
    val accountLabel: String? = null,
    val walletUriBase: String? = null,
    val isVerifiedSeeker: Boolean = false,
    val sgtMint: String? = null
) {
    val displayName: String
        get() = accountLabel?.takeIf { it.isNotBlank() }
            ?: if (walletAddress.length > 10) {
                "${walletAddress.take(4)}...${walletAddress.takeLast(4)}"
            } else {
                walletAddress
            }
}

/**
 * Explicit outcome of an on-chain SGT check, separating transient RPC/network errors
 * from definitive "wallet does not hold an SGT" results.
 */
sealed class SgtCheckOutcome {
    data class Verified(val result: SgtVerificationResult.Verified) : SgtCheckOutcome()
    data class NotVerified(val result: SgtVerificationResult.NotVerified) : SgtCheckOutcome()
    data object Skipped : SgtCheckOutcome()
    data class NetworkError(val reason: String, val cause: Throwable? = null) : SgtCheckOutcome()

    val isVerified: Boolean get() = this is Verified
}

/**
 * Outcome of [SeekerAuthClient.signInWithSeeker].
 */
sealed class SeekerSignInOutcome {
    data class Success(
        val wallet: PublicKey,
        val authToken: String,
        val rawSiwsMessage: String,
        val signatureBase58: String,
        val parsedSiwsMessage: SiwsMessage?,
        val backendPayload: BackendVerificationPayload,
        val sgtCheck: SgtCheckOutcome = SgtCheckOutcome.Skipped
    ) : SeekerSignInOutcome() {
        val isVerifiedSeeker: Boolean get() = sgtCheck.isVerified
    }

    data class NoWalletFound(val message: String) : SeekerSignInOutcome()
    data class Cancelled(val reason: String) : SeekerSignInOutcome()
    data class Failure(val reason: String, val cause: Throwable? = null) : SeekerSignInOutcome()
}

/**
 * Reactive UI state exposed via `StateFlow` for Jetpack Compose / ViewModel integration.
 */
sealed class SeekerAuthState {
    data object Disconnected : SeekerAuthState()
    data object Connecting : SeekerAuthState()
    data class Connected(val session: SeekerSession) : SeekerAuthState()
    data class Error(val reason: String) : SeekerAuthState()
}
