package io.github.solanachetis.sgt.token

import io.github.solanachetis.sgt.core.PublicKey

/**
 * Result of verifying whether a wallet holds a genuine Seeker Genesis Token (SGT).
 */
sealed class SgtVerificationResult {
    data class Verified(
        val wallet: PublicKey,
        val sgtMint: PublicKey,
        val groupAddress: PublicKey,
        val memberNumber: Long? = null,
        val isNonTransferable: Boolean = false,
        val metadata: TokenMetadataExtension? = null
    ) : SgtVerificationResult()

    data class NotVerified(
        val wallet: PublicKey,
        val reason: String
    ) : SgtVerificationResult()

    val isVerified: Boolean get() = this is Verified
}

/**
 * Parsed SPL Token-2022 Account header (mint, owner, amount).
 */
data class TokenAccountHeader(
    val mint: PublicKey,
    val owner: PublicKey,
    val amount: Long
)

/**
 * Parsed SPL Token-2022 Mint with relevant Token-2022 TLV extensions.
 */
data class Token2022MintInfo(
    val mintAuthority: PublicKey?,
    val freezeAuthority: PublicKey?,
    val supply: Long,
    val decimals: Int,
    val isInitialized: Boolean,
    val isNonTransferable: Boolean,
    val mintCloseAuthority: PublicKey?,
    val permanentDelegate: PublicKey?,
    val metadataPointerAddress: PublicKey?,
    val groupMemberPointerAddress: PublicKey?,
    val tokenGroupMember: TokenGroupMemberExtension?,
    val tokenMetadata: TokenMetadataExtension?
)

/**
 * SPL Token-2022 TokenGroupMember extension (TLV type 23).
 */
data class TokenGroupMemberExtension(
    val mint: PublicKey,
    val group: PublicKey,
    val memberNumber: Long
)

/**
 * SPL Token-2022 TokenMetadata extension (TLV type 19).
 */
data class TokenMetadataExtension(
    val updateAuthority: PublicKey,
    val mint: PublicKey,
    val name: String,
    val symbol: String,
    val uri: String
)
