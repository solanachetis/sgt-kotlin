package io.github.solanachetis.sgt

import io.github.solanachetis.sgt.core.Base58
import io.github.solanachetis.sgt.core.PublicKey
import io.github.solanachetis.sgt.core.RpcTransport
import io.github.solanachetis.sgt.siws.SiwsMessage
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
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

    @Test
    fun `verifySeekerSignIn authenticates valid SIWS + real Mainnet SGT fixture end to end`() = runTest {
        val (wallet, privKey) = generateKeypair()
        val sgtMint = PublicKey(SgtVerifierTest.REAL_MAINNET_SGT_MINT)
        val tokenAcc = PublicKey(ByteArray(32) { 43 })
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
                          "data": ["${SgtVerifierTest.REAL_MAINNET_SGT_MINT_B64}", "base64"]
                        }]
                      }
                    }
                """.trimIndent()
                else -> error("Unexpected RPC: $body")
            }
        }

        val client = SgtAuthClient.mainnet("https://mock.rpc", transport)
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
        assertEquals(122117L, ok.memberNumber)
    }
}
