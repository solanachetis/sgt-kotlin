package io.github.solanachetis.sgt.token

import io.github.solanachetis.sgt.core.PublicKey
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Zero-dependency binary parser for SPL Token-2022 accounts, mints, and TLV extensions.
 */
object Token2022Parser {
    const val BASE_ACCOUNT_SIZE = 165
    const val BASE_MINT_SIZE = 82
    const val ACCOUNT_TYPE_OFFSET = 165
    const val TLV_START_OFFSET = 166

    const val ACCOUNT_TYPE_MINT: Byte = 1

    const val EXT_MINT_CLOSE_AUTHORITY = 3
    const val EXT_NON_TRANSFERABLE = 9
    const val EXT_PERMANENT_DELEGATE = 12
    const val EXT_METADATA_POINTER = 18
    const val EXT_TOKEN_METADATA = 19
    const val EXT_GROUP_MEMBER_POINTER = 22
    const val EXT_TOKEN_GROUP_MEMBER = 23

    /**
     * Parses the core fields (mint, owner, amount) of an SPL Token / Token-2022 account.
     */
    fun parseTokenAccountHeader(data: ByteArray): TokenAccountHeader? {
        if (data.size < 72) return null
        val mint = PublicKey(data.copyOfRange(0, 32))
        val owner = PublicKey(data.copyOfRange(32, 64))
        val amount = readU64LE(data, 64)
        return TokenAccountHeader(mint = mint, owner = owner, amount = amount)
    }

    /**
     * Parses a Token-2022 Mint account including its TLV extensions.
     */
    fun parseMint(data: ByteArray): Token2022MintInfo? {
        if (data.size < BASE_MINT_SIZE) return null

        val mintAuthOption = readU32LE(data, 0)
        val mintAuthority = if (mintAuthOption == 1) PublicKey(data.copyOfRange(4, 36)) else null
        val supply = readU64LE(data, 36)
        val decimals = data[44].toInt() and 0xFF
        val isInitialized = data[45].toInt() != 0
        val freezeAuthOption = readU32LE(data, 46)
        val freezeAuthority = if (freezeAuthOption == 1) PublicKey(data.copyOfRange(50, 82)) else null

        var isNonTransferable = false
        var mintCloseAuthority: PublicKey? = null
        var permanentDelegate: PublicKey? = null
        var metadataPointerAddress: PublicKey? = null
        var groupMemberPointerAddress: PublicKey? = null
        var tokenGroupMember: TokenGroupMemberExtension? = null
        var tokenMetadata: TokenMetadataExtension? = null

        if (data.size > TLV_START_OFFSET && data[ACCOUNT_TYPE_OFFSET] == ACCOUNT_TYPE_MINT) {
            var offset = TLV_START_OFFSET
            while (offset + 4 <= data.size) {
                val extType = readU16LE(data, offset)
                val extLength = readU16LE(data, offset + 2)
                offset += 4

                if (extType == 0 && extLength == 0) break
                if (offset + extLength > data.size) break

                when (extType) {
                    EXT_MINT_CLOSE_AUTHORITY -> {
                        if (extLength >= 32) {
                            mintCloseAuthority = PublicKey(data.copyOfRange(offset, offset + 32))
                        }
                    }
                    EXT_NON_TRANSFERABLE -> isNonTransferable = true
                    EXT_PERMANENT_DELEGATE -> {
                        if (extLength >= 32) {
                            permanentDelegate = PublicKey(data.copyOfRange(offset, offset + 32))
                        }
                    }
                    EXT_METADATA_POINTER -> {
                        if (extLength >= 64) {
                            metadataPointerAddress = PublicKey(data.copyOfRange(offset + 32, offset + 64))
                        }
                    }
                    EXT_TOKEN_METADATA -> {
                        tokenMetadata = parseTokenMetadata(data, offset, offset + extLength)
                    }
                    EXT_GROUP_MEMBER_POINTER -> {
                        if (extLength >= 64) {
                            groupMemberPointerAddress = PublicKey(data.copyOfRange(offset + 32, offset + 64))
                        }
                    }
                    EXT_TOKEN_GROUP_MEMBER -> {
                        if (extLength >= 68) {
                            val memberMint = PublicKey(data.copyOfRange(offset, offset + 32))
                            val group = PublicKey(data.copyOfRange(offset + 32, offset + 64))
                            val memberNumber = if (extLength >= 72) {
                                readU64LE(data, offset + 64)
                            } else {
                                readU32LE(data, offset + 64).toLong() and 0xFFFFFFFFL
                            }
                            tokenGroupMember = TokenGroupMemberExtension(
                                mint = memberMint,
                                group = group,
                                memberNumber = memberNumber
                            )
                        }
                    }
                }
                offset += extLength
            }
        }

        return Token2022MintInfo(
            mintAuthority = mintAuthority,
            freezeAuthority = freezeAuthority,
            supply = supply,
            decimals = decimals,
            isInitialized = isInitialized,
            isNonTransferable = isNonTransferable,
            mintCloseAuthority = mintCloseAuthority,
            permanentDelegate = permanentDelegate,
            metadataPointerAddress = metadataPointerAddress,
            groupMemberPointerAddress = groupMemberPointerAddress,
            tokenGroupMember = tokenGroupMember,
            tokenMetadata = tokenMetadata
        )
    }

    private fun parseTokenMetadata(data: ByteArray, start: Int, end: Int): TokenMetadataExtension? {
        if (end - start < 64) return null
        val updateAuthority = PublicKey(data.copyOfRange(start, start + 32))
        val mint = PublicKey(data.copyOfRange(start + 32, start + 64))
        var cursor = start + 64

        val (name, afterName) = readBorshString(data, cursor, end) ?: return null
        cursor = afterName
        val (symbol, afterSymbol) = readBorshString(data, cursor, end) ?: return null
        cursor = afterSymbol
        val (uri, _) = readBorshString(data, cursor, end) ?: return null

        return TokenMetadataExtension(
            updateAuthority = updateAuthority,
            mint = mint,
            name = name,
            symbol = symbol,
            uri = uri
        )
    }

    private fun readBorshString(data: ByteArray, offset: Int, limit: Int): Pair<String, Int>? {
        if (offset + 4 > limit) return null
        val len = readU32LE(data, offset)
        if (len < 0 || offset + 4 + len > limit) return null
        val str = String(data, offset + 4, len, Charsets.UTF_8)
        return str to (offset + 4 + len)
    }

    private fun readU16LE(data: ByteArray, offset: Int): Int {
        return (data[offset].toInt() and 0xFF) or
            ((data[offset + 1].toInt() and 0xFF) shl 8)
    }

    private fun readU32LE(data: ByteArray, offset: Int): Int {
        return ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN).int
    }

    private fun readU64LE(data: ByteArray, offset: Int): Long {
        return ByteBuffer.wrap(data, offset, 8).order(ByteOrder.LITTLE_ENDIAN).long
    }
}
