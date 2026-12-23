package io.github.solanachetis.sgt

/**
 * Official Solana Mainnet and Seeker Genesis Token (SGT) protocol constants,
 * verified against live Solana Mainnet Token-2022 accounts.
 */
object SgtConstants {
    /** Default Solana Mainnet RPC endpoint (use a dedicated RPC provider in production). */
    const val MAINNET_RPC_URL = "https://api.mainnet-beta.solana.com"

    /** SPL Token-2022 Program ID. */
    const val TOKEN_2022_PROGRAM_ID = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"

    /**
     * Seeker Genesis Token (SGT) Mint Authority, Freeze Authority, and Group Update Authority.
     */
    const val SGT_MINT_AUTHORITY = "GT2zuHVaZQYZSyQMgJPLzvkmyztfyXg2NJunqFp4p3A4"

    /**
     * Seeker Genesis Token (SGT) Token-2022 Group Address.
     * Every genuine Seeker Genesis Token belongs to this Token Group.
     */
    const val SGT_GROUP_ADDRESS = "GT22s89nU4iWFkNXj1Bw6uYhJJWDRPpShHt4Bk8f99Te"

    /**
     * Seeker Genesis Token (SGT) shared Metadata Pointer target address (same as [SGT_GROUP_ADDRESS]).
     */
    const val SGT_METADATA_ADDRESS = SGT_GROUP_ADDRESS
}
