package io.github.solanachetis.sgt

import io.github.solanachetis.sgt.core.PublicKey
import io.github.solanachetis.sgt.core.RpcTransport
import io.github.solanachetis.sgt.core.SolanaRpcClient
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

    companion object {
        /**
         * Exact 450-byte Solana Mainnet snapshot of genuine Seeker Genesis Token #122117
         * (`H3jTDukK4fYkoUjDC85dsqHVofqR3jBXUqYGpdxkY8SP`).
         */
        const val REAL_MAINNET_SGT_MINT = "H3jTDukK4fYkoUjDC85dsqHVofqR3jBXUqYGpdxkY8SP"
        const val REAL_MAINNET_SGT_MINT_B64 =
            "AQAAAOWKqhdAvydh2LouHq0lKwjraNJka0hmiNGggbQhTCm9AQAAAAAAAAAAAQEAAADliqoXQL8nYdi6Lh6tJSsI62jSZGtIZojRoIG0IUwpvQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAARIAQADliqoXQL8nYdi6Lh6tJSsI62jSZGtIZojRoIG0IUwpveWJkm0XmBofiHcH5IkGhI6YGUP+gVGTmnUrqnPiEJ7pDAAgAOWKqhdAvydh2LouHq0lKwjraNJka0hmiNGggbQhTCm9AwAgAOWKqhdAvydh2LouHq0lKwjraNJka0hmiNGggbQhTCm9FgBAAOWKqhdAvydh2LouHq0lKwjraNJka0hmiNGggbQhTCm97m4nN/I6RW4GYTjhllVEKr1OvRrlDxOo2m/JwupwvyQXAEgA7m4nN/I6RW4GYTjhllVEKr1OvRrlDxOo2m/JwupwvyTliZJtF5gaH4h3B+SJBoSOmBlD/oFRk5p1K6pz4hCe6QXdAQAAAAAA"
    }

    private fun writeU16LE(out: ByteArrayOutputStream, value: Int) {
        out.write(value and 0xFF)
        out.write((value ushr 8) and 0xFF)
    }

    private fun writeU32LE(out: ByteArrayOutputStream, value: Int) {
        out.write(ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(value).array())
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
        group: PublicKey = PublicKey(SgtConstants.SGT_GROUP_ADDRESS),
        mintAuthority: PublicKey? = PublicKey(SgtConstants.SGT_MINT_AUTHORITY),
        metadataPointerTarget: PublicKey? = PublicKey(SgtConstants.SGT_METADATA_ADDRESS),
        groupMemberPointerTarget: PublicKey? = mint,
        memberNumber: Int = 1,
        supply: Long = 1L,
        decimals: Int = 0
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

        if (metadataPointerTarget != null) {
            writeU16LE(out, Token2022Parser.EXT_METADATA_POINTER)
            writeU16LE(out, 64)
            out.write((mintAuthority ?: PublicKey(ByteArray(32))).bytes)
            out.write(metadataPointerTarget.bytes)
        }

        if (groupMemberPointerTarget != null) {
            writeU16LE(out, Token2022Parser.EXT_GROUP_MEMBER_POINTER)
            writeU16LE(out, 64)
            out.write((mintAuthority ?: PublicKey(ByteArray(32))).bytes)
            out.write(groupMemberPointerTarget.bytes)
        }

        writeU16LE(out, Token2022Parser.EXT_TOKEN_GROUP_MEMBER)
        writeU16LE(out, 72)
        out.write(mint.bytes)
        out.write(group.bytes)
        out.write(ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(memberNumber.toLong()).array())

        return out.toByteArray()
    }

    @Test
    fun `parses and verifies real Solana Mainnet SGT #122117 byte for byte`() {
        val rawBytes = Base64.getDecoder().decode(REAL_MAINNET_SGT_MINT_B64)
        assertEquals(450, rawBytes.size)

        val mintAddress = PublicKey(REAL_MAINNET_SGT_MINT)
        val expectedAuthority = PublicKey(SgtConstants.SGT_MINT_AUTHORITY)
        val expectedGroup = PublicKey(SgtConstants.SGT_GROUP_ADDRESS)

        val parsed = Token2022Parser.parseMint(rawBytes)
        assertNotNull(parsed)
        parsed!!

        assertEquals(expectedAuthority, parsed.mintAuthority)
        assertEquals(expectedAuthority, parsed.freezeAuthority)
        assertEquals(expectedAuthority, parsed.permanentDelegate)
        assertEquals(expectedAuthority, parsed.mintCloseAuthority)
        assertEquals(1L, parsed.supply)
        assertEquals(0, parsed.decimals)
        assertTrue(parsed.isInitialized)
        assertEquals(expectedGroup, parsed.metadataPointerAddress)
        assertEquals(mintAddress, parsed.groupMemberPointerAddress)
        assertEquals(mintAddress, parsed.tokenGroupMember?.mint)
        assertEquals(expectedGroup, parsed.tokenGroupMember?.group)
        assertEquals(122117L, parsed.tokenGroupMember?.memberNumber)

        val rpc = SolanaRpcClient("https://mock.rpc", RpcTransport { _, _ -> "{}" })
        assertTrue(SgtVerifier(rpc).matchesSgtCriteria(mintAddress, parsed))
    }

    @Test
    fun `anti-spoofing rejects fake authority, wrong metadata pointer, fungible supply, or wrong group`() {
        val rpc = SolanaRpcClient("https://mock.rpc", RpcTransport { _, _ -> "{}" })
        val verifier = SgtVerifier(rpc)
        val mint = PublicKey(ByteArray(32) { 7 })
        val fakeKey = PublicKey(ByteArray(32) { 9 })

        // Valid baseline passes
        val baseline = Token2022Parser.parseMint(buildMockSgtMint(mint))!!
        assertTrue(verifier.matchesSgtCriteria(mint, baseline))

        // Missing or spoofed mint authority must fail
        val wrongAuthority = Token2022Parser.parseMint(buildMockSgtMint(mint, mintAuthority = fakeKey))!!
        assertFalse(verifier.matchesSgtCriteria(mint, wrongAuthority))
        val nullAuthority = Token2022Parser.parseMint(buildMockSgtMint(mint, mintAuthority = null))!!
        assertFalse(verifier.matchesSgtCriteria(mint, nullAuthority))

        // Spoofed metadata pointer must fail
        val wrongMeta = Token2022Parser.parseMint(buildMockSgtMint(mint, metadataPointerTarget = fakeKey))!!
        assertFalse(verifier.matchesSgtCriteria(mint, wrongMeta))

        // Fungible supply > 1 must fail
        val fungible = Token2022Parser.parseMint(buildMockSgtMint(mint, supply = 100L))!!
        assertFalse(verifier.matchesSgtCriteria(mint, fungible))

        // Wrong group must fail
        val wrongGroup = Token2022Parser.parseMint(buildMockSgtMint(mint, group = fakeKey))!!
        assertFalse(verifier.matchesSgtCriteria(mint, wrongGroup))

        // Mismatched GroupMemberPointer must fail
        val wrongPtr = Token2022Parser.parseMint(buildMockSgtMint(mint, groupMemberPointerTarget = fakeKey))!!
        assertFalse(verifier.matchesSgtCriteria(mint, wrongPtr))
    }

    @Test
    fun `SgtVerifier confirms real Mainnet SGT via custom pluggable RpcTransport`() = runTest {
        val wallet = PublicKey(ByteArray(32) { 1 })
        val sgtMint = PublicKey(REAL_MAINNET_SGT_MINT)
        val tokenAccountPubkey = PublicKey(ByteArray(32) { 3 })
        val tokenAccountB64 = Base64.getEncoder().encodeToString(buildMockTokenAccount(sgtMint, wallet, 1L))

        val transport = RpcTransport { _, body ->
            when {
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
                          "lamports": 4093200,
                          "owner": "${SgtConstants.TOKEN_2022_PROGRAM_ID}",
                          "executable": false,
                          "data": ["$REAL_MAINNET_SGT_MINT_B64", "base64"]
                        }]
                      }
                    }
                """.trimIndent()
                else -> error("Unexpected RPC call: $body")
            }
        }

        val rpc = SolanaRpcClient("https://custom.rpc", transport)
        val result = SgtVerifier(rpc).verify(wallet)

        assertTrue(result is SgtVerificationResult.Verified)
        val verified = result as SgtVerificationResult.Verified
        assertEquals(sgtMint, verified.sgtMint)
        assertEquals(122117L, verified.memberNumber)
    }
}
