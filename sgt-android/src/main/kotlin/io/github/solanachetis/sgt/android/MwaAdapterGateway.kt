package io.github.solanachetis.sgt.android

import android.net.Uri
import com.solana.mobilewalletadapter.clientlib.ActivityResultSender
import com.solana.mobilewalletadapter.clientlib.Blockchain
import com.solana.mobilewalletadapter.clientlib.ConnectionIdentity
import com.solana.mobilewalletadapter.clientlib.MobileWalletAdapter
import com.solana.mobilewalletadapter.clientlib.Solana
import com.solana.mobilewalletadapter.clientlib.TransactionResult
import com.solana.mobilewalletadapter.common.signin.SignInWithSolana
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

sealed class MwaSignInResponse {
    data class SignedIn(
        val publicKeyBytes: ByteArray,
        val signedMessageBytes: ByteArray,
        val signatureBytes: ByteArray,
        val authToken: String,
        val accountLabel: String? = null,
        val walletUriBase: String? = null
    ) : MwaSignInResponse()

    data class NoWalletFound(val message: String) : MwaSignInResponse()
    data class Cancelled(val reason: String) : MwaSignInResponse()
    data class Failed(val reason: String, val cause: Throwable? = null) : MwaSignInResponse()
}

interface MwaAdapterGateway {
    suspend fun signIn(
        sender: ActivityResultSender?,
        request: SeekerSignInRequest,
        cachedAuthToken: String? = null
    ): MwaSignInResponse

    suspend fun disconnect(
        sender: ActivityResultSender?,
        authToken: String
    )
}

/**
 * Production MWA 2.0 gateway backed by `com.solanamobile:mobile-wallet-adapter-clientlib-ktx`.
 */
class RealMwaAdapterGateway(
    identityUri: Uri,
    iconUri: Uri,
    identityName: String,
    blockchain: Blockchain = Solana.Mainnet
) : MwaAdapterGateway {

    private val adapter = MobileWalletAdapter(
        connectionIdentity = ConnectionIdentity(
            identityUri = identityUri,
            iconUri = iconUri,
            identityName = identityName
        )
    ).apply {
        this.blockchain = blockchain
    }

    override suspend fun signIn(
        sender: ActivityResultSender?,
        request: SeekerSignInRequest,
        cachedAuthToken: String?
    ): MwaSignInResponse {
        val activitySender = sender
            ?: return MwaSignInResponse.Failed("ActivityResultSender is required for RealMwaAdapterGateway")
        if (!cachedAuthToken.isNullOrBlank()) {
            adapter.authToken = cachedAuthToken
        }

        val payload = SignInWithSolana.Payload(
            request.domain,
            request.address,
            request.statement,
            request.uri?.let { Uri.parse(it) },
            request.version,
            request.chainId,
            request.nonce,
            request.issuedAt,
            request.expirationTime,
            request.notBefore,
            request.requestId,
            request.resources.takeIf { it.isNotEmpty() }?.map { Uri.parse(it) }?.toTypedArray()
        )

        return try {
            when (val result = adapter.signIn(activitySender, payload)) {
                is TransactionResult.Success -> {
                    val authResult = result.authResult
                    val signInResult = authResult.signInResult
                        ?: return MwaSignInResponse.Failed(
                            "Wallet authorized connection but did not return a SignInResult (SIWS unsupported)"
                        )
                    val firstAccount = authResult.accounts.firstOrNull()
                    MwaSignInResponse.SignedIn(
                        publicKeyBytes = signInResult.publicKey,
                        signedMessageBytes = signInResult.signedMessage,
                        signatureBytes = signInResult.signature,
                        authToken = authResult.authToken,
                        accountLabel = firstAccount?.accountLabel,
                        walletUriBase = authResult.walletUriBase?.toString()
                    )
                }
                is TransactionResult.NoWalletFound -> MwaSignInResponse.NoWalletFound(result.message)
                is TransactionResult.Failure -> {
                    val msg = result.message
                    if (result.e is java.util.concurrent.CancellationException ||
                        msg.contains("cancel", ignoreCase = true)
                    ) {
                        MwaSignInResponse.Cancelled(msg)
                    } else {
                        MwaSignInResponse.Failed(msg, result.e)
                    }
                }
            }
        } catch (e: CancellationException) {
            currentCoroutineContext().ensureActive()
            MwaSignInResponse.Cancelled(e.message ?: "Wallet sign-in cancelled by user")
        } catch (e: Exception) {
            MwaSignInResponse.Failed(e.message ?: "Unexpected MWA sign-in error", e)
        }
    }

    override suspend fun disconnect(
        sender: ActivityResultSender?,
        authToken: String
    ) {
        val activitySender = sender ?: return
        adapter.authToken = authToken
        try {
            adapter.disconnect(activitySender)
        } catch (e: CancellationException) {
            currentCoroutineContext().ensureActive()
        } catch (_: Exception) {
            // Best-effort wallet deauthorization
        }
    }
}
