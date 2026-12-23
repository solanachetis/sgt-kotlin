package io.github.solanachetis.sgt.android

import com.solana.mobilewalletadapter.clientlib.ActivityResultSender
import io.github.solanachetis.sgt.SgtAuthClient
import io.github.solanachetis.sgt.SgtConstants
import io.github.solanachetis.sgt.core.PublicKey
import io.github.solanachetis.sgt.core.RpcTransport
import io.github.solanachetis.sgt.core.SolanaRpcException
import io.github.solanachetis.sgt.siws.SiwsMessage
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyPairGenerator
import java.security.Signature
import java.time.Instant
import java.util.Base64

class SeekerAuthClientTest {

    companion object {
        private const val REAL_MAINNET_SGT_MINT = "H3jTDukK4fYkoUjDC85dsqHVofqR3jBXUqYGpdxkY8SP"
        private const val REAL_MAINNET_SGT_MINT_B64 =
            "AQAAAOWKqhdAvydh2LouHq0lKwjraNJka0hmiNGggbQhTCm9AQAAAAAAAAAAAQEAAADliqoXQL8nYdi6Lh6tJSsI62jSZGtIZojRoIG0IUwpvQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAARIAQADliqoXQL8nYdi6Lh6tJSsI62jSZGtIZojRoIG0IUwpveWJkm0XmBofiHcH5IkGhI6YGUP+gVGTmnUrqnPiEJ7pDAAgAOWKqhdAvydh2LouHq0lKwjraNJka0hmiNGggbQhTCm9AwAgAOWKqhdAvydh2LouHq0lKwjraNJka0hmiNGggbQhTCm9FgBAAOWKqhdAvydh2LouHq0lKwjraNJka0hmiNGggbQhTCm97m4nN/I6RW4GYTjhllVEKr1OvRrlDxOo2m/JwupwvyQXAEgA7m4nN/I6RW4GYTjhllVEKr1OvRrlDxOo2m/JwupwvyTliZJtF5gaH4h3B+SJBoSOmBlD/oFRk5p1K6pz4hCe6QXdAQAAAAAA"
    }

    private fun generateKeypair(): Pair<PublicKey, java.security.PrivateKey> {
        val kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val rawPub = kp.public.encoded.copyOfRange(kp.public.encoded.size - 32, kp.public.encoded.size)
        return PublicKey(rawPub) to kp.private
    }

    private fun signEd25519(privateKey: java.security.PrivateKey, msg: ByteArray): ByteArray {
        val sig = Signature.getInstance("Ed25519")
        sig.initSign(privateKey)
        sig.update(msg)
        return sig.sign()
    }

    private fun mockTokenAccountB64(mint: PublicKey, owner: PublicKey): String {
        val buf = ByteBuffer.allocate(165).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(mint.bytes)
        buf.put(owner.bytes)
        buf.putLong(1L)
        return Base64.getEncoder().encodeToString(buf.array())
    }

    private class FakeMwaGateway(
        private val onSignIn: suspend (SeekerSignInRequest, String?) -> MwaSignInResponse
    ) : MwaAdapterGateway {
        override suspend fun signIn(
            sender: ActivityResultSender?,
            request: SeekerSignInRequest,
            cachedAuthToken: String?
        ): MwaSignInResponse = onSignIn(request, cachedAuthToken)

        override suspend fun disconnect(sender: ActivityResultSender?, authToken: String) = Unit
    }

    @Test
    fun `signInWithSeeker verifies SIWS locally, validates real Mainnet SGT, and persists session`() = runTest {
        val (wallet, privKey) = generateKeypair()
        val sgtMint = PublicKey(REAL_MAINNET_SGT_MINT)
        val tokenAcc = PublicKey(ByteArray(32) { 22 })
        val now = Instant.parse("2026-12-23T15:00:00Z")

        val siwsMessage = SiwsMessage.createChallenge(
            domain = "myapp.example.org",
            address = wallet.toBase58(),
            nonce = "nonce-12345678",
            statement = "Sign in to MyApp",
            ttlSeconds = 300,
            now = now
        )
        val signedBytes = siwsMessage.toMessageBytes()
        val signatureBytes = signEd25519(privKey, signedBytes)
        val tokenAccB64 = mockTokenAccountB64(sgtMint, wallet)

        val transport = RpcTransport { _, body ->
            when {
                body.contains("getTokenAccountsByOwner") -> """
                    {
                      "jsonrpc": "2.0", "id": 1,
                      "result": {
                        "value": [{
                          "pubkey": "${tokenAcc.toBase58()}",
                          "account": {
                            "lamports": 2039280,
                            "owner": "${SgtConstants.TOKEN_2022_PROGRAM_ID}",
                            "executable": false,
                            "data": ["$tokenAccB64", "base64"]
                          }
                        }]
                      }
                    }
                """.trimIndent()
                body.contains("getMultipleAccounts") -> """
                    {
                      "jsonrpc": "2.0", "id": 2,
                      "result": {
                        "value": [{
                          "lamports": 4093200,
                          "owner": "${SgtConstants.TOKEN_2022_PROGRAM_ID}",
                          "executable": false,
                          "data": ["$REAL_MAINNET_SGT_MINT_B64", "base64"]
                        }]
                      }
                    }
                """.trimIndent()
                else -> error("Unexpected RPC: $body")
            }
        }

        val gateway = FakeMwaGateway { _, _ ->
            MwaSignInResponse.SignedIn(
                publicKeyBytes = wallet.bytes,
                signedMessageBytes = signedBytes,
                signatureBytes = signatureBytes,
                authToken = "auth-token-xyz",
                accountLabel = "Seed Vault"
            )
        }
        val store = InMemorySeekerSessionStore()
        val core = SgtAuthClient.mainnet("https://mock.rpc", transport)
        val client = SeekerAuthClient(gateway = gateway, core = core, sessionStore = store)

        val outcome = client.signInWithSeekerInternal(
            sender = null,
            request = SeekerSignInRequest(
                domain = "myapp.example.org",
                statement = "Sign in to MyApp",
                nonce = "nonce-12345678",
                issuedAt = now.toString()
            ),
            now = now.plusSeconds(10)
        )

        assertTrue(outcome is SeekerSignInOutcome.Success)
        val success = outcome as SeekerSignInOutcome.Success
        assertTrue(success.sgtCheck is SgtCheckOutcome.Verified)
        assertTrue(success.isVerifiedSeeker)
        assertEquals(wallet, success.wallet)

        val connected = client.state.value as SeekerAuthState.Connected
        assertEquals("Seed Vault", connected.session.displayName)
        assertTrue(store.load()?.isVerifiedSeeker == true)

        client.disconnect(sender = null)
        assertEquals(SeekerAuthState.Disconnected, client.state.value)
        assertNull(store.load())
    }

    @Test
    fun `reports explicit NetworkError when RPC fails instead of misreporting NotVerified`() = runTest {
        val (wallet, privKey) = generateKeypair()
        val now = Instant.parse("2026-12-23T15:00:00Z")
        val msg = SiwsMessage.createChallenge(
            domain = "myapp.example.org",
            address = wallet.toBase58(),
            nonce = "nonce-42942942",
            now = now
        )
        val sig = signEd25519(privKey, msg.toMessageBytes())

        val failingTransport = RpcTransport { _, _ ->
            throw SolanaRpcException("HTTP 429 Too Many Requests")
        }
        val gateway = FakeMwaGateway { _, _ ->
            MwaSignInResponse.SignedIn(
                publicKeyBytes = wallet.bytes,
                signedMessageBytes = msg.toMessageBytes(),
                signatureBytes = sig,
                authToken = "auth-429"
            )
        }
        val client = SeekerAuthClient(
            gateway = gateway,
            core = SgtAuthClient.mainnet("https://mock.rpc", failingTransport),
            sessionStore = InMemorySeekerSessionStore()
        )

        val outcome = client.signInWithSeekerInternal(
            sender = null,
            request = SeekerSignInRequest(domain = "myapp.example.org", nonce = "nonce-42942942"),
            now = now.plusSeconds(5)
        )

        assertTrue(outcome is SeekerSignInOutcome.Success)
        val success = outcome as SeekerSignInOutcome.Success
        assertTrue(success.sgtCheck is SgtCheckOutcome.NetworkError)
        assertFalse(success.isVerifiedSeeker)
    }

    @Test
    fun `rejects tampered wallet signature during local SIWS check`() = runTest {
        val (wallet, privKey) = generateKeypair()
        val now = Instant.parse("2026-12-23T15:00:00Z")
        val msg = SiwsMessage.createChallenge(
            domain = "myapp.example.org",
            address = wallet.toBase58(),
            nonce = "nonce-99999999",
            now = now
        )
        val badSig = signEd25519(privKey, msg.toMessageBytes()).apply { this[0] = (this[0].toInt() xor 0xFF).toByte() }

        val gateway = FakeMwaGateway { _, _ ->
            MwaSignInResponse.SignedIn(
                publicKeyBytes = wallet.bytes,
                signedMessageBytes = msg.toMessageBytes(),
                signatureBytes = badSig,
                authToken = "bad-auth"
            )
        }
        val core = SgtAuthClient.mainnet("https://mock.rpc", RpcTransport { _, _ -> "{}" })
        val client = SeekerAuthClient(gateway, core, InMemorySeekerSessionStore())

        val outcome = client.signInWithSeekerInternal(
            sender = null,
            request = SeekerSignInRequest(domain = "myapp.example.org", nonce = "nonce-99999999"),
            verifySignatureLocally = true,
            verifySgtOnChain = false,
            now = now.plusSeconds(5)
        )

        assertTrue(outcome is SeekerSignInOutcome.Failure)
        assertTrue(client.state.value is SeekerAuthState.Error)
    }

    @Test
    fun `returns Cancelled cleanly on timeout and restores previous state`() = runTest {
        val gateway = FakeMwaGateway { _, _ ->
            delay(5_000)
            MwaSignInResponse.Cancelled("late")
        }
        val core = SgtAuthClient.mainnet("https://mock.rpc", RpcTransport { _, _ -> "{}" })
        val client = SeekerAuthClient(gateway, core, InMemorySeekerSessionStore())

        val outcome = client.signInWithSeekerInternal(
            sender = null,
            request = SeekerSignInRequest(domain = "myapp.example.org", nonce = "nonce-timeout1"),
            timeoutMs = 50L
        )

        assertTrue(outcome is SeekerSignInOutcome.Cancelled)
        assertEquals(SeekerAuthState.Disconnected, client.state.value)
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun `cancelling while the wallet is open does not leave state stuck on Connecting`() = runTest {
        val gateway = FakeMwaGateway { _, _ -> awaitCancellation() }
        val core = SgtAuthClient.mainnet("https://mock.rpc", RpcTransport { _, _ -> "{}" })
        val client = SeekerAuthClient(gateway, core, InMemorySeekerSessionStore())

        val job = launch {
            client.signInWithSeekerInternal(
                sender = null,
                request = SeekerSignInRequest(domain = "myapp.example.org", nonce = "nonce-cancel1")
            )
        }
        runCurrent()
        assertEquals(SeekerAuthState.Connecting, client.state.value)

        job.cancel()
        job.join()
        assertEquals(SeekerAuthState.Disconnected, client.state.value)
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun `cancelling during the SGT check restores and keeps the previous session`() = runTest {
        val previous = SeekerSession(walletAddress = "previous", authToken = "old", isVerifiedSeeker = true)
        val store = InMemorySeekerSessionStore(previous)
        val gateway = FakeMwaGateway { _, _ ->
            MwaSignInResponse.SignedIn(
                publicKeyBytes = ByteArray(32) { 5 },
                signedMessageBytes = "unused".toByteArray(),
                signatureBytes = ByteArray(64),
                authToken = "new"
            )
        }
        val core = SgtAuthClient.mainnet("https://mock.rpc", RpcTransport { _, _ -> awaitCancellation() })
        val client = SeekerAuthClient(gateway, core, store)

        val job = launch {
            client.signInWithSeekerInternal(
                sender = null,
                request = SeekerSignInRequest(domain = "myapp.example.org", nonce = "nonce-cancel2"),
                verifySignatureLocally = false
            )
        }
        runCurrent()
        assertEquals(SeekerAuthState.Connecting, client.state.value)

        job.cancel()
        job.join()
        assertEquals(SeekerAuthState.Connected(previous), client.state.value)
        assertEquals(previous, store.load())
    }

    @Test
    fun `sign-in requests expire by default`() {
        val request = SeekerSignInRequest(domain = "myapp.example.org", nonce = "nonce-12345678")
        assertTrue(Instant.parse(request.expirationTime!!).isAfter(Instant.now()))
    }
}
