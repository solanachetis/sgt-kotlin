package io.github.solanachetis.sgt

import io.github.solanachetis.sgt.core.Base58
import io.github.solanachetis.sgt.core.Ed25519
import io.github.solanachetis.sgt.core.PublicKey
import io.github.solanachetis.sgt.core.RpcTransport
import io.github.solanachetis.sgt.core.SolanaRpcClient
import io.github.solanachetis.sgt.core.SolanaRpcException
import io.github.solanachetis.sgt.siws.SiwsMessage
import io.github.solanachetis.sgt.siws.SiwsVerificationResult
import io.github.solanachetis.sgt.siws.SiwsVerifier
import io.github.solanachetis.sgt.token.SgtVerificationResult
import io.github.solanachetis.sgt.token.SgtVerifier
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.util.Base64

class SecurityRegressionTest {

    private val wallet = PublicKey(ByteArray(32) { 1 })
    private val sgtMint = SgtVerifierTest.REAL_MAINNET_SGT_MINT
    private val genuineMintData = Base64.getDecoder().decode(SgtVerifierTest.REAL_MAINNET_SGT_MINT_B64)

    private fun verifier(respond: (String) -> String) =
        SgtVerifier(SolanaRpcClient("https://mock.rpc", RpcTransport { _, body -> respond(body) }))

    // --- Domain and nonce ---

    private fun signedMessage(nonce: String?): Pair<String, ByteArray> {
        val kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val address = Base58.encode(kp.public.encoded.takeLast(32).toByteArray())
        val raw = SiwsMessage(domain = "app.example.org", address = address, nonce = nonce).toMessageString()
        val signature = Signature.getInstance("Ed25519").run {
            initSign(kp.private)
            update(raw.toByteArray())
            sign()
        }
        return raw to signature
    }

    @Test
    fun `rejects replayed nonce, foreign domain, missing nonce and blank expectations`() {
        val (raw, sig) = signedMessage("nonce-1234")
        assertTrue(SiwsVerifier.verify(raw, sig, "app.example.org", "nonce-1234").isValid)
        assertFalse(SiwsVerifier.verify(raw, sig, "app.example.org", "nonce-5678").isValid)
        assertFalse(SiwsVerifier.verify(raw, sig, "evil.example.org", "nonce-1234").isValid)
        assertFalse(SiwsVerifier.verify(raw, sig, "", "nonce-1234").isValid)

        val (noNonce, noNonceSig) = signedMessage(null)
        assertFalse(SiwsVerifier.verify(noNonce, noNonceSig, "app.example.org", "nonce-1234").isValid)

        val (blankNonce, blankSig) = signedMessage("")
        assertFalse(SiwsVerifier.verify(blankNonce, blankSig, "app.example.org", "").isValid)
    }

    // --- Small-order keys ---

    @Test
    fun `rejects signatures forged without a private key for small-order public keys`() {
        val identity = ByteArray(32).apply { this[0] = 1 }
        val forged = identity + ByteArray(32) // R = identity, S = 0

        repeat(40) { i ->
            val raw = SiwsMessage(
                domain = "app.example.org",
                address = PublicKey(ByteArray(32)).toBase58(),
                nonce = "nonce-$i"
            ).toMessageString()
            assertFalse(Ed25519.verify(identity, raw.toByteArray(), forged))
            val result = SiwsVerifier.verify(raw, forged, "app.example.org", "nonce-$i")
            assertTrue(result is SiwsVerificationResult.Invalid)
        }
    }

    // --- DAS mode ---

    private fun dasItem(id: String) =
        """{"id":"$id","grouping":[{"group_key":"collection","group_value":"${SgtConstants.SGT_GROUP_ADDRESS}"}]}"""

    private fun mintResponse(data: ByteArray): String {
        val encoded = Base64.getEncoder().encodeToString(data)
        return """{"result":{"value":[{"lamports":1,"owner":"${SgtConstants.TOKEN_2022_PROGRAM_ID}",""" +
            """"executable":false,"data":["$encoded","base64"]}]}}"""
    }

    @Test
    fun `DAS mode rejects an asset claiming the SGT group when its mint is not genuine`() = runTest {
        val spoofed = genuineMintData.copyOf().apply { this[4] = (this[4].toInt() xor 1).toByte() }
        val result = verifier { body ->
            if (body.contains("getAssetsByOwner")) """{"result":{"items":[${dasItem(sgtMint)}]}}""" else mintResponse(spoofed)
        }.verifyViaDas(wallet)
        assertTrue(result is SgtVerificationResult.NotVerified)
    }

    @Test
    fun `DAS mode finds a genuine SGT beyond the first page`() = runTest {
        val fullPage = List(1000) { """{"id":"x"}""" }.joinToString(",")
        val result = verifier { body ->
            when {
                body.contains("getMultipleAccounts") -> mintResponse(genuineMintData)
                body.contains("\"page\":1,") -> """{"result":{"items":[$fullPage]}}"""
                else -> """{"result":{"items":[${dasItem(sgtMint)}]}}"""
            }
        }.verifyViaDas(wallet)
        assertTrue(result is SgtVerificationResult.Verified)
        assertEquals(122117L, (result as SgtVerificationResult.Verified).memberNumber)
    }

    // --- RPC responses ---

    @Test
    fun `accepts a null error field next to a valid result`() = runTest {
        val result = verifier { """{"error":null,"result":{"value":[]}}""" }.verify(wallet)
        assertTrue(result is SgtVerificationResult.NotVerified)
    }

    @Test
    fun `incomplete RPC responses throw instead of reporting no SGT`() = runTest {
        val incomplete = listOf(
            """{"result":null}""",
            """{"result":{}}""",
            """{"result":{"value":null}}""",
            """{"result":{"value":[{"pubkey":"x"}]}}""",
            """{"result":[]}"""
        )
        for (response in incomplete) {
            val onChain = runCatching { verifier { response }.verify(wallet) }
            assertTrue(onChain.exceptionOrNull() is SolanaRpcException, "verify: $response -> $onChain")
            val das = runCatching { verifier { response }.verifyViaDas(wallet) }
            assertTrue(das.exceptionOrNull() is SolanaRpcException, "verifyViaDas: $response -> $das")
        }
    }
}
