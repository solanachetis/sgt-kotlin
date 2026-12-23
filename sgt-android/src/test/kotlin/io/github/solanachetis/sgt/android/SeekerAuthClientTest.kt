package io.github.solanachetis.sgt.android

import com.solana.mobilewalletadapter.clientlib.ActivityResultSender
import io.ktor.client.*
import io.ktor.client.engine.mock.*
import io.ktor.http.*
import io.github.solanachetis.sgt.SgtAuthClient
import io.github.solanachetis.sgt.SgtConstants
import io.github.solanachetis.sgt.core.PublicKey
import io.github.solanachetis.sgt.core.SolanaRpcClient
import io.github.solanachetis.sgt.siws.SiwsMessage
import io.github.solanachetis.sgt.token.Token2022Parser
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyPairGenerator
import java.security.Signature
import java.time.Instant
import java.util.Base64

class SeekerAuthClientTest {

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

    private fun mockSgtMintB64(mint: PublicKey, group: PublicKey, memberNumber: Int): String {
        val out = ByteArrayOutputStream()
        val header = ByteBuffer.allocate(166).order(ByteOrder.LITTLE_ENDIAN)
        header.position(36)
        header.putLong(1L)
        header.put(0)
        header.put(1)
        header.position(Token2022Parser.ACCOUNT_TYPE_OFFSET)
        header.put(Token2022Parser.ACCOUNT_TYPE_MINT)
        out.write(header.array())

        out.write(Token2022Parser.EXT_TOKEN_GROUP_MEMBER and 0xFF)
        out.write((Token2022Parser.EXT_TOKEN_GROUP_MEMBER ushr 8) and 0xFF)
        out.write(68)
        out.write(0)
        out.write(mint.bytes)
        out.write(group.bytes)
        out.write(ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(memberNumber).array())
        return Base64.getEncoder().encodeToString(out.toByteArray())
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
    fun `signInWithSeeker verifies SIWS locally, checks SGT, and persists session`() = runTest {
        val (wallet, privKey) = generateKeypair()
        val sgtMint = PublicKey(ByteArray(32) { 21 })
        val tokenAcc = PublicKey(ByteArray(32) { 22 })
        val group = PublicKey(SgtConstants.SGT_GROUP_ADDRESS)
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
        val sgtMintB64 = mockSgtMintB64(sgtMint, group, 888)

        val mockEngine = MockEngine { request ->
            val body = request.body.toByteArray().decodeToString()
            val json = when {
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
                          "lamports": 1461600,
                          "owner": "${SgtConstants.TOKEN_2022_PROGRAM_ID}",
                          "executable": false,
                          "data": ["$sgtMintB64", "base64"]
                        }]
                      }
                    }
                """.trimIndent()
                else -> error("Unexpected RPC: $body")
            }
            respond(json, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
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
        val core = SgtAuthClient(SolanaRpcClient("https://mock.rpc", HttpClient(mockEngine)))
        val client = SeekerAuthClient(gateway = gateway, core = core, sessionStore = store)

        assertEquals(SeekerAuthState.Disconnected, client.state.value)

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
        assertTrue(success.isVerifiedSeeker)
        assertEquals(wallet, success.wallet)
        assertEquals(wallet.toBase58(), success.backendPayload.walletAddress)

        val connected = client.state.value as SeekerAuthState.Connected
        assertEquals("Seed Vault", connected.session.displayName)
        assertEquals("auth-token-xyz", store.load()?.authToken)
        assertTrue(store.load()?.isVerifiedSeeker == true)

        client.disconnect(sender = null)
        assertEquals(SeekerAuthState.Disconnected, client.state.value)
        assertNull(store.load())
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
        val core = SgtAuthClient(SolanaRpcClient("https://mock.rpc", HttpClient(MockEngine { respondOk() })))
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
        val core = SgtAuthClient(SolanaRpcClient("https://mock.rpc", HttpClient(MockEngine { respondOk() })))
        val client = SeekerAuthClient(gateway, core, InMemorySeekerSessionStore())

        val outcome = client.signInWithSeekerInternal(
            sender = null,
            request = SeekerSignInRequest(domain = "myapp.example.org"),
            timeoutMs = 50L
        )

        assertTrue(outcome is SeekerSignInOutcome.Cancelled)
        assertEquals(SeekerAuthState.Disconnected, client.state.value)
    }
}
