package io.github.solanachetis.sgt

/**
 * Official Solana Mainnet and Seeker Genesis Token (SGT) protocol constants.
 */
object SgtConstants {
    /** Default Solana Mainnet RPC endpoint (use a dedicated RPC provider in production). */
    const val MAINNET_RPC_URL = "https://api.mainnet-beta.solana.com"

    /** SPL Token-2022 Program ID. */
    const val TOKEN_2022_PROGRAM_ID = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"

    /**
     * Seeker Genesis Token (SGT) Token-2022 Group & Metadata Address.
     * Every genuine Seeker Genesis Token belongs to this Token Group.
     */
    const val SGT_GROUP_ADDRESS = "GT22s89nU4iWFkNXj1Bw6uYhJJWDRPpShHt4Bk8f99Te"
}
