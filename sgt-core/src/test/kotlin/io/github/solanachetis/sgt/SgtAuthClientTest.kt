package io.github.solanachetis.sgt

import io.ktor.client.*
import io.ktor.client.engine.mock.*
import io.ktor.http.*
import io.github.solanachetis.sgt.core.Base58
import io.github.solanachetis.sgt.core.PublicKey
import io.github.solanachetis.sgt.core.SolanaRpcClient
import io.github.solanachetis.sgt.siws.SiwsMessage
import io.github.solanachetis.sgt.token.Token2022Parser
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

class SgtAuthClientTest {

    private fun generateKeypair(): Pair<PublicKey, java.security.PrivateKey> {
        val kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val rawPub = kp.public.encoded.copyOfRange(kp.public.encoded.size - 32, kp.public.encoded.size)
        return PublicKey(rawPub) to kp.private
    }

    private fun sign(privateKey: java.security.PrivateKey, msg: ByteArray): String {
        val sig = Signature.getInstance("Ed25519")
        sig.initSign(privateKey)
        sig.update(msg)
        return Base58.encode(sig.sign())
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

    @Test
    fun `verifySeekerSignIn authenticates valid SIWS + SGT end to end`() = runTest {
        val (wallet, privKey) = generateKeypair()
        val sgtMint = PublicKey(ByteArray(32) { 42 })
        val tokenAcc = PublicKey(ByteArray(32) { 43 })
        val group = PublicKey(SgtConstants.SGT_GROUP_ADDRESS)
        val now = Instant.parse("2026-12-23T15:00:00Z")

        val challenge = SiwsMessage.createChallenge(
            domain = "dapp.example.org",
            address = wallet.toBase58(),
            nonce = "abc-123456",
            ttlSeconds = 300,
            now = now
        )
        val rawMsg = challenge.toMessageString()
        val signatureBase58 = sign(privKey, rawMsg.toByteArray(Charsets.UTF_8))

        val tokenAccB64 = mockTokenAccountB64(sgtMint, wallet)
        val sgtMintB64 = mockSgtMintB64(sgtMint, group, 777)

        val engine = MockEngine { request ->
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

        val client = SgtAuthClient(SolanaRpcClient("https://mock.rpc", HttpClient(engine)))
        val auth = client.verifySeekerSignIn(
            rawSiwsMessage = rawMsg,
            signatureBase58 = signatureBase58,
            expectedDomain = "dapp.example.org",
            expectedNonce = "abc-123456",
            now = now.plusSeconds(30)
        )

        assertTrue(auth is SeekerAuthResult.Authenticated)
        val ok = auth as SeekerAuthResult.Authenticated
        assertEquals(wallet, ok.wallet)
        assertEquals(sgtMint, ok.sgtMint)
        assertEquals(777L, ok.memberNumber)
    }
}
