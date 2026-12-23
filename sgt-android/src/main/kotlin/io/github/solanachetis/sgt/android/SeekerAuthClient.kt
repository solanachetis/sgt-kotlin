package io.github.solanachetis.sgt.android

import android.content.Context
import android.net.Uri
import com.solana.mobilewalletadapter.clientlib.ActivityResultSender
import com.solana.mobilewalletadapter.clientlib.Blockchain
import com.solana.mobilewalletadapter.clientlib.Solana
import io.github.solanachetis.sgt.SgtAuthClient
import io.github.solanachetis.sgt.SgtConstants
import io.github.solanachetis.sgt.core.Base58
import io.github.solanachetis.sgt.core.PublicKey
import io.github.solanachetis.sgt.siws.SiwsMessage
import io.github.solanachetis.sgt.siws.SiwsVerificationResult
import io.github.solanachetis.sgt.siws.SiwsVerifier
import io.github.solanachetis.sgt.token.SgtVerificationResult
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withTimeout
import java.io.Closeable
import java.time.Instant

/**
 * High-level Android client for Solana Seeker SIWS authentication and SGT verification.
 */
class SeekerAuthClient(
    private val gateway: MwaAdapterGateway,
    val core: SgtAuthClient,
    private val sessionStore: SeekerSessionStore = InMemorySeekerSessionStore()
) : Closeable {

    private val _state = MutableStateFlow<SeekerAuthState>(
        sessionStore.load()?.let { SeekerAuthState.Connected(it) } ?: SeekerAuthState.Disconnected
    )

    val state: StateFlow<SeekerAuthState> = _state.asStateFlow()

    constructor(
        context: Context,
        identityUri: Uri,
        iconUri: Uri,
        identityName: String,
        rpcUrl: String = SgtConstants.MAINNET_RPC_URL,
        blockchain: Blockchain = Solana.Mainnet
    ) : this(
        gateway = RealMwaAdapterGateway(
            identityUri = identityUri,
            iconUri = iconUri,
            identityName = identityName,
            blockchain = blockchain
        ),
        core = SgtAuthClient.mainnet(rpcUrl = rpcUrl),
        sessionStore = SharedPreferencesSeekerSessionStore(context)
    )

    suspend fun signInWithSeeker(
        sender: ActivityResultSender,
        request: SeekerSignInRequest,
        verifySignatureLocally: Boolean = true,
        verifySgtOnChain: Boolean = true,
        useDasApi: Boolean = false,
        timeoutMs: Long = DEFAULT_TIMEOUT_MS,
        now: Instant = Instant.now()
    ): SeekerSignInOutcome = signInWithSeekerInternal(
        sender = sender,
        request = request,
        verifySignatureLocally = verifySignatureLocally,
        verifySgtOnChain = verifySgtOnChain,
        useDasApi = useDasApi,
        timeoutMs = timeoutMs,
        now = now
    )

    internal suspend fun signInWithSeekerInternal(
        sender: ActivityResultSender?,
        request: SeekerSignInRequest,
        verifySignatureLocally: Boolean = true,
        verifySgtOnChain: Boolean = true,
        useDasApi: Boolean = false,
        timeoutMs: Long = DEFAULT_TIMEOUT_MS,
        now: Instant = Instant.now()
    ): SeekerSignInOutcome {
        val previousSession = sessionStore.load()
        _state.value = SeekerAuthState.Connecting

        return try {
            performSignIn(
                previousSession = previousSession,
                sender = sender,
                request = request,
                verifySignatureLocally = verifySignatureLocally,
                verifySgtOnChain = verifySgtOnChain,
                useDasApi = useDasApi,
                timeoutMs = timeoutMs,
                now = now
            )
        } catch (e: Throwable) {
            // Includes cancellation (e.g. the screen was closed): never stay stuck on Connecting.
            restoreOrDisconnect(previousSession)
            throw e
        }
    }

    private suspend fun performSignIn(
        previousSession: SeekerSession?,
        sender: ActivityResultSender?,
        request: SeekerSignInRequest,
        verifySignatureLocally: Boolean,
        verifySgtOnChain: Boolean,
        useDasApi: Boolean,
        timeoutMs: Long,
        now: Instant
    ): SeekerSignInOutcome {
        val mwaResponse = try {
            withTimeout(timeoutMs) {
                gateway.signIn(
                    sender = sender,
                    request = request,
                    cachedAuthToken = previousSession?.authToken
                )
            }
        } catch (_: TimeoutCancellationException) {
            currentCoroutineContext().ensureActive()
            restoreOrDisconnect(previousSession)
            return SeekerSignInOutcome.Cancelled("Wallet sign-in timed out after ${timeoutMs}ms")
        }

        return when (mwaResponse) {
            is MwaSignInResponse.NoWalletFound -> {
                restoreOrDisconnect(previousSession)
                SeekerSignInOutcome.NoWalletFound(mwaResponse.message)
            }
            is MwaSignInResponse.Cancelled -> {
                restoreOrDisconnect(previousSession)
                SeekerSignInOutcome.Cancelled(mwaResponse.reason)
            }
            is MwaSignInResponse.Failed -> {
                _state.value = SeekerAuthState.Error(mwaResponse.reason)
                SeekerSignInOutcome.Failure(mwaResponse.reason, mwaResponse.cause)
            }
            is MwaSignInResponse.SignedIn -> {
                handleSignedInResponse(
                    response = mwaResponse,
                    request = request,
                    verifySignatureLocally = verifySignatureLocally,
                    verifySgtOnChain = verifySgtOnChain,
                    useDasApi = useDasApi,
                    now = now
                )
            }
        }
    }

    private suspend fun handleSignedInResponse(
        response: MwaSignInResponse.SignedIn,
        request: SeekerSignInRequest,
        verifySignatureLocally: Boolean,
        verifySgtOnChain: Boolean,
        useDasApi: Boolean,
        now: Instant
    ): SeekerSignInOutcome {
        val wallet = runCatching { PublicKey(response.publicKeyBytes) }.getOrNull()
            ?: run {
                val msg = "Wallet returned invalid 32-byte public key"
                _state.value = SeekerAuthState.Error(msg)
                return SeekerSignInOutcome.Failure(msg)
            }

        val rawMessage = String(response.signedMessageBytes, Charsets.UTF_8)
        val signatureBase58 = Base58.encode(response.signatureBytes)
        val parsedMessage: SiwsMessage?

        if (verifySignatureLocally) {
            val check = SiwsVerifier.verify(
                rawMessage = rawMessage,
                signatureBytes = response.signatureBytes,
                expectedDomain = request.domain,
                expectedNonce = request.nonce,
                now = now
            )
            when (check) {
                is SiwsVerificationResult.Invalid -> {
                    val msg = "Local SIWS verification failed: ${check.reason}"
                    _state.value = SeekerAuthState.Error(msg)
                    return SeekerSignInOutcome.Failure(msg)
                }
                is SiwsVerificationResult.Valid -> {
                    if (check.publicKey != wallet) {
                        val msg = "SIWS address mismatch between wallet response and signed message"
                        _state.value = SeekerAuthState.Error(msg)
                        return SeekerSignInOutcome.Failure(msg)
                    }
                    parsedMessage = check.message
                }
            }
        } else {
            parsedMessage = SiwsMessage.parse(rawMessage)
        }

        val sgtCheck = if (verifySgtOnChain) {
            runSgtCheck(wallet, useDasApi)
        } else {
            SgtCheckOutcome.Skipped
        }

        val sgtMint = (sgtCheck as? SgtCheckOutcome.Verified)?.result?.sgtMint?.toBase58()
        val session = SeekerSession(
            walletAddress = wallet.toBase58(),
            authToken = response.authToken,
            accountLabel = response.accountLabel,
            walletUriBase = response.walletUriBase,
            isVerifiedSeeker = sgtCheck.isVerified,
            sgtMint = sgtMint
        )
        sessionStore.save(session)
        _state.value = SeekerAuthState.Connected(session)

        return SeekerSignInOutcome.Success(
            wallet = wallet,
            authToken = response.authToken,
            rawSiwsMessage = rawMessage,
            signatureBase58 = signatureBase58,
            parsedSiwsMessage = parsedMessage,
            backendPayload = BackendVerificationPayload(
                walletAddress = wallet.toBase58(),
                rawSiwsMessage = rawMessage,
                signatureBase58 = signatureBase58
            ),
            sgtCheck = sgtCheck
        )
    }

    /**
     * Re-checks SGT status for the cached session without prompting the wallet.
     * Preserves the existing cached session if a transient [SgtCheckOutcome.NetworkError] occurs.
     */
    suspend fun refreshSgtStatus(useDasApi: Boolean = false): SgtCheckOutcome {
        val current = sessionStore.load() ?: return SgtCheckOutcome.Skipped
        val wallet = PublicKey.fromBase58OrNull(current.walletAddress)
            ?: return SgtCheckOutcome.NetworkError("Stored wallet address is invalid")

        val outcome = runSgtCheck(wallet, useDasApi)
        when (outcome) {
            is SgtCheckOutcome.Verified -> {
                val updated = current.copy(
                    isVerifiedSeeker = true,
                    sgtMint = outcome.result.sgtMint.toBase58()
                )
                sessionStore.save(updated)
                _state.value = SeekerAuthState.Connected(updated)
            }
            is SgtCheckOutcome.NotVerified -> {
                val updated = current.copy(isVerifiedSeeker = false, sgtMint = null)
                sessionStore.save(updated)
                _state.value = SeekerAuthState.Connected(updated)
            }
            is SgtCheckOutcome.NetworkError, SgtCheckOutcome.Skipped -> {
                // Keep cached session intact so offline blips do not downgrade a verified user
            }
        }
        return outcome
    }

    private suspend fun runSgtCheck(wallet: PublicKey, useDasApi: Boolean): SgtCheckOutcome {
        return try {
            val result = if (useDasApi) core.sgt.verifyViaDas(wallet) else core.sgt.verify(wallet)
            when (result) {
                is SgtVerificationResult.Verified -> SgtCheckOutcome.Verified(result)
                is SgtVerificationResult.NotVerified -> SgtCheckOutcome.NotVerified(result)
            }
        } catch (e: CancellationException) {
            currentCoroutineContext().ensureActive()
            SgtCheckOutcome.NetworkError(e.message ?: "SGT check cancelled", e)
        } catch (e: Exception) {
            SgtCheckOutcome.NetworkError(e.message ?: "RPC error during SGT check", e)
        }
    }

    suspend fun disconnect(sender: ActivityResultSender? = null) {
        val existing = sessionStore.load()
        if (sender != null && existing != null && existing.authToken.isNotBlank()) {
            gateway.disconnect(sender, existing.authToken)
        }
        sessionStore.clear()
        _state.value = SeekerAuthState.Disconnected
    }

    private fun restoreOrDisconnect(previous: SeekerSession?) {
        _state.value = previous?.let { SeekerAuthState.Connected(it) } ?: SeekerAuthState.Disconnected
    }

    override fun close() {
        core.close()
    }

    companion object {
        const val DEFAULT_TIMEOUT_MS = 45_000L
    }
}
