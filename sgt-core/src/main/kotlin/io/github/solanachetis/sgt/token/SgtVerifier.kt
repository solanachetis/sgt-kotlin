package io.github.solanachetis.sgt.token

import io.github.solanachetis.sgt.SgtConstants
import io.github.solanachetis.sgt.core.PublicKey
import io.github.solanachetis.sgt.core.SolanaRpcClient
import io.github.solanachetis.sgt.core.SolanaRpcException
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Configuration for strict anti-spoofing SGT verification, defaulting to all official
 * Solana Mainnet Seeker Genesis Token invariants.
 */
data class SgtVerificationConfig(
    val sgtGroupAddress: PublicKey = PublicKey(SgtConstants.SGT_GROUP_ADDRESS),
    val expectedMintAuthority: PublicKey? = PublicKey(SgtConstants.SGT_MINT_AUTHORITY),
    val expectedMetadataAddress: PublicKey? = PublicKey(SgtConstants.SGT_METADATA_ADDRESS),
    val requireGroupMemberPointer: Boolean = true,
    val requireNftSupplyAndDecimals: Boolean = true,
    val requireNonTransferable: Boolean = false
)

/**
 * Verifies whether a Solana wallet holds a genuine Seeker Genesis Token (SGT).
 */
class SgtVerifier(
    private val rpcClient: SolanaRpcClient,
    private val config: SgtVerificationConfig = SgtVerificationConfig()
) {
    private val token2022ProgramId = PublicKey(SgtConstants.TOKEN_2022_PROGRAM_ID)

    constructor(
        rpcClient: SolanaRpcClient,
        sgtGroupAddress: PublicKey,
        expectedMintAuthority: PublicKey? = PublicKey(SgtConstants.SGT_MINT_AUTHORITY)
    ) : this(
        rpcClient = rpcClient,
        config = SgtVerificationConfig(
            sgtGroupAddress = sgtGroupAddress,
            expectedMintAuthority = expectedMintAuthority
        )
    )

    suspend fun verify(walletAddress: String): SgtVerificationResult =
        verify(PublicKey(walletAddress))

    suspend fun verify(wallet: PublicKey): SgtVerificationResult {
        val tokenAccounts = rpcClient.getTokenAccountsByOwner(wallet, token2022ProgramId)
        val candidateMints = tokenAccounts
            .filter { it.account.owner == token2022ProgramId && !it.account.executable }
            .mapNotNull { Token2022Parser.parseTokenAccountHeader(it.account.data) }
            .filter { header ->
                header.owner == wallet &&
                    if (config.requireNftSupplyAndDecimals) header.amount == 1L else header.amount >= 1L
            }
            .map { it.mint }
            .distinct()

        if (candidateMints.isEmpty()) {
            return SgtVerificationResult.NotVerified(wallet, "No eligible Token-2022 accounts found for wallet")
        }

        findGenuineSgt(wallet, candidateMints)?.let { return it }

        return SgtVerificationResult.NotVerified(
            wallet = wallet,
            reason = "Wallet does not hold a valid SGT in group ${config.sgtGroupAddress.toBase58()}"
        )
    }

    /**
     * Reads the candidate mints on-chain and returns the first one matching every SGT invariant.
     */
    private suspend fun findGenuineSgt(
        wallet: PublicKey,
        candidateMints: List<PublicKey>
    ): SgtVerificationResult.Verified? {
        for (chunk in candidateMints.chunked(100)) {
            val mintAccounts = rpcClient.getMultipleAccounts(chunk)
            for (i in chunk.indices) {
                val mintAddress = chunk[i]
                val accountInfo = mintAccounts.getOrNull(i) ?: continue
                if (accountInfo.owner != token2022ProgramId || accountInfo.executable) continue

                val mintInfo = Token2022Parser.parseMint(accountInfo.data) ?: continue
                if (!matchesSgtCriteria(mintAddress, mintInfo)) continue

                val groupMember = mintInfo.tokenGroupMember!!
                return SgtVerificationResult.Verified(
                    wallet = wallet,
                    sgtMint = mintAddress,
                    groupAddress = groupMember.group,
                    memberNumber = groupMember.memberNumber,
                    isNonTransferable = mintInfo.isNonTransferable,
                    metadata = mintInfo.tokenMetadata
                )
            }
        }
        return null
    }

    internal fun matchesSgtCriteria(mintAddress: PublicKey, mintInfo: Token2022MintInfo): Boolean {
        if (!mintInfo.isInitialized) return false
        if (config.requireNftSupplyAndDecimals && (mintInfo.decimals != 0 || mintInfo.supply != 1L)) {
            return false
        }
        if (config.requireNonTransferable && !mintInfo.isNonTransferable) {
            return false
        }

        if (config.expectedMintAuthority != null && mintInfo.mintAuthority != config.expectedMintAuthority) {
            return false
        }

        if (config.expectedMetadataAddress != null && mintInfo.metadataPointerAddress != config.expectedMetadataAddress) {
            return false
        }

        if (config.requireGroupMemberPointer && mintInfo.groupMemberPointerAddress != mintAddress) {
            return false
        }
        if (mintInfo.groupMemberPointerAddress != null && mintInfo.groupMemberPointerAddress != mintAddress) {
            return false
        }

        val groupMember = mintInfo.tokenGroupMember ?: return false
        if (groupMember.group != config.sgtGroupAddress) return false
        if (groupMember.mint != mintAddress) return false

        return true
    }

    /**
     * Verification using a DAS-compatible RPC (e.g. Helius `getAssetsByOwner`).
     *
     * DAS is only used to find which assets the wallet owns. Every candidate mint is then read
     * on-chain and must match the same invariants as [verify].
     *
     * @throws SolanaRpcException if the RPC fails, returns an incomplete response, or the wallet
     * holds more assets than can be scanned.
     */
    suspend fun verifyViaDas(wallet: PublicKey): SgtVerificationResult {
        val expectedGroup = config.sgtGroupAddress.toBase58()

        for (page in 1..MAX_DAS_PAGES) {
            val items = rpcClient.getAssetsByOwnerDas(wallet, page = page, limit = DAS_PAGE_SIZE)["items"] as? JsonArray
                ?: throw SolanaRpcException("Missing 'items' in RPC response for getAssetsByOwner")

            // Loose pre-filter only: the on-chain check below is what decides.
            val candidateMints = items
                .filter { it.toString().contains(expectedGroup) }
                .mapNotNull { ((it as? JsonObject)?.get("id") as? JsonPrimitive)?.content }
                .mapNotNull { PublicKey.fromBase58OrNull(it) }
                .distinct()
            findGenuineSgt(wallet, candidateMints)?.let { return it }

            if (items.size < DAS_PAGE_SIZE) {
                return SgtVerificationResult.NotVerified(
                    wallet = wallet,
                    reason = "No genuine SGT in group $expectedGroup found via DAS API"
                )
            }
        }

        throw SolanaRpcException("Wallet holds too many assets to scan via DAS; use verify() instead")
    }

    private companion object {
        const val DAS_PAGE_SIZE = 1000
        const val MAX_DAS_PAGES = 20
    }
}
