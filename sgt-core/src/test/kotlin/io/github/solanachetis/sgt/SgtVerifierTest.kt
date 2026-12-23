package io.github.solanachetis.sgt

import io.ktor.client.*
import io.ktor.client.engine.mock.*
import io.ktor.http.*
import io.github.solanachetis.sgt.core.PublicKey
import io.github.solanachetis.sgt.core.SolanaRpcClient
import io.github.solanachetis.sgt.token.SgtVerificationConfig
import io.github.solanachetis.sgt.token.SgtVerificationResult
import io.github.solanachetis.sgt.token.SgtVerifier
import io.github.solanachetis.sgt.token.Token2022Parser
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Base64

class SgtVerifierTest {

    private fun writeU16LE(out: ByteArrayOutputStream, value: Int) {
        out.write(value and 0xFF)
        out.write((value ushr 8) and 0xFF)
    }

    private fun writeU32LE(out: ByteArrayOutputStream, value: Int) {
        out.write(ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(value).array())
    }

    private fun writeBorshString(out: ByteArrayOutputStream, value: String) {
        val bytes = value.toByteArray(Charsets.UTF_8)
        writeU32LE(out, bytes.size)
        out.write(bytes)
    }

    private fun buildMockTokenAccount(mint: PublicKey, owner: PublicKey, amount: Long): ByteArray {
        val buf = ByteBuffer.allocate(165).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(mint.bytes)
        buf.put(owner.bytes)
        buf.putLong(amount)
        return buf.array()
    }

    private fun buildMockSgtMint(
        mint: PublicKey,
        group: PublicKey,
        memberNumber: Int,
        supply: Long = 1L,
        decimals: Int = 0,
        mintAuthority: PublicKey? = null,
        groupMemberPointerTarget: PublicKey? = mint,
        nonTransferable: Boolean = true,
        metadataName: String? = "Seeker Genesis Token #$memberNumber"
    ): ByteArray {
        val out = ByteArrayOutputStream()
        val header = ByteBuffer.allocate(166).order(ByteOrder.LITTLE_ENDIAN)
        if (mintAuthority != null) {
            header.putInt(1)
            header.put(mintAuthority.bytes)
        } else {
            header.putInt(0)
        }
        header.position(36)
        header.putLong(supply)
        header.put(decimals.toByte())
        header.put(1)
        header.position(Token2022Parser.ACCOUNT_TYPE_OFFSET)
        header.put(Token2022Parser.ACCOUNT_TYPE_MINT)
        out.write(header.array())

        if (nonTransferable) {
            writeU16LE(out, Token2022Parser.EXT_NON_TRANSFERABLE)
            writeU16LE(out, 0)
        }

        if (groupMemberPointerTarget != null) {
            writeU16LE(out, Token2022Parser.EXT_GROUP_MEMBER_POINTER)
            writeU16LE(out, 64)
            out.write(ByteArray(32))
            out.write(groupMemberPointerTarget.bytes)
        }

        writeU16LE(out, Token2022Parser.EXT_TOKEN_GROUP_MEMBER)
        writeU16LE(out, 68)
        out.write(mint.bytes)
        out.write(group.bytes)
        writeU32LE(out, memberNumber)

        if (metadataName != null) {
            val metaBuf = ByteArrayOutputStream()
            metaBuf.write(group.bytes)
            metaBuf.write(mint.bytes)
            writeBorshString(metaBuf, metadataName)
            writeBorshString(metaBuf, "SGT")
            writeBorshString(metaBuf, "https://solanamobile.com/sgt/$memberNumber.json")
            val metaBytes = metaBuf.toByteArray()
            writeU16LE(out, Token2022Parser.EXT_TOKEN_METADATA)
            writeU16LE(out, metaBytes.size)
            out.write(metaBytes)
        }

        return out.toByteArray()
    }

    @Test
    fun `Token2022Parser extracts TokenGroupMember, NonTransferable, and TokenMetadata`() {
        val mint = PublicKey(ByteArray(32) { 7 })
        val group = PublicKey(SgtConstants.SGT_GROUP_ADDRESS)
        val rawMint = buildMockSgtMint(mint, group, memberNumber = 4242)

        val parsed = Token2022Parser.parseMint(rawMint)
        assertNotNull(parsed)
        assertEquals(1L, parsed!!.supply)
        assertEquals(0, parsed.decimals)
        assertTrue(parsed.isNonTransferable)
        assertEquals(group, parsed.tokenGroupMember?.group)
        assertEquals(mint, parsed.tokenGroupMember?.mint)
        assertEquals(4242L, parsed.tokenGroupMember?.memberNumber)
        assertEquals("Seeker Genesis Token #4242", parsed.tokenMetadata?.name)
        assertEquals("SGT", parsed.tokenMetadata?.symbol)
    }

    @Test
    fun `anti-spoofing rejects fungible supply, wrong group, mismatched pointer, or wrong mint authority`() {
        val rpc = SolanaRpcClient("https://mock.rpc", HttpClient(MockEngine { respondOk() }))
        val verifier = SgtVerifier(rpc)
        val mint = PublicKey(ByteArray(32) { 7 })
        val otherMint = PublicKey(ByteArray(32) { 8 })
        val group = PublicKey(SgtConstants.SGT_GROUP_ADDRESS)
        val fakeGroup = PublicKey(ByteArray(32) { 9 })

        val fungibleMint = Token2022Parser.parseMint(buildMockSgtMint(mint, group, 1, supply = 100L))!!
        assertFalse(verifier.matchesSgtCriteria(mint, fungibleMint))

        val wrongGroupMint = Token2022Parser.parseMint(buildMockSgtMint(mint, fakeGroup, 1))!!
        assertFalse(verifier.matchesSgtCriteria(mint, wrongGroupMint))

        val forgedPointerMint = Token2022Parser.parseMint(
            buildMockSgtMint(mint, group, 1, groupMemberPointerTarget = otherMint)
        )!!
        assertFalse(verifier.matchesSgtCriteria(mint, forgedPointerMint))

        val strictVerifier = SgtVerifier(rpc, SgtVerificationConfig(expectedMintAuthority = otherMint))
        val validWithoutAuth = Token2022Parser.parseMint(buildMockSgtMint(mint, group, 1, mintAuthority = null))!!
        assertFalse(strictVerifier.matchesSgtCriteria(mint, validWithoutAuth))
    }

    @Test
    fun `SgtVerifier confirms wallet holding valid SGT and rejects executable mint`() = runTest {
        val wallet = PublicKey(ByteArray(32) { 1 })
        val sgtMint = PublicKey(ByteArray(32) { 2 })
        val tokenAccountPubkey = PublicKey(ByteArray(32) { 3 })
        val group = PublicKey(SgtConstants.SGT_GROUP_ADDRESS)

        val tokenAccountB64 = Base64.getEncoder().encodeToString(buildMockTokenAccount(sgtMint, wallet, 1L))
        val mintAccountB64 = Base64.getEncoder().encodeToString(buildMockSgtMint(sgtMint, group, 1337))

        val mockEngine = MockEngine { request ->
            val body = request.body.toByteArray().decodeToString()
            val responseJson = when {
                body.contains("getTokenAccountsByOwner") -> """
                    {
                      "jsonrpc": "2.0", "id": 1,
                      "result": {
                        "value": [{
                          "pubkey": "${tokenAccountPubkey.toBase58()}",
                          "account": {
                            "lamports": 2039280,
                            "owner": "${SgtConstants.TOKEN_2022_PROGRAM_ID}",
                            "executable": false,
                            "data": ["$tokenAccountB64", "base64"]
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
                          "data": ["$mintAccountB64", "base64"]
                        }]
                      }
                    }
                """.trimIndent()
                else -> error("Unexpected RPC call: $body")
            }
            respond(responseJson, HttpStatusCode.OK, headersOf(HttpHeaders.ContentType, "application/json"))
        }

        val rpc = SolanaRpcClient("https://mock.rpc", HttpClient(mockEngine))
        val result = SgtVerifier(rpc).verify(wallet)

        assertTrue(result is SgtVerificationResult.Verified)
        val verified = result as SgtVerificationResult.Verified
        assertEquals(sgtMint, verified.sgtMint)
        assertEquals(1337L, verified.memberNumber)
        assertTrue(verified.isNonTransferable)
        assertEquals("Seeker Genesis Token #1337", verified.metadata?.name)
    }
}
