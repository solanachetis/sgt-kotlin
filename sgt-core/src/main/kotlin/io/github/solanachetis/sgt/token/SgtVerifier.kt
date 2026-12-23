package io.github.solanachetis.sgt.token

import io.github.solanachetis.sgt.SgtConstants
import io.github.solanachetis.sgt.core.PublicKey
import io.github.solanachetis.sgt.core.SolanaRpcClient
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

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

        return SgtVerificationResult.NotVerified(
            wallet = wallet,
            reason = "Wallet does not hold a valid SGT in group ${config.sgtGroupAddress.toBase58()}"
        )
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
     * Single-request verification using a DAS-compatible RPC (e.g. Helius `getAssetsByOwner`).
     */
    suspend fun verifyViaDas(wallet: PublicKey): SgtVerificationResult {
        val result = rpcClient.getAssetsByOwnerDas(wallet)
        val items = result["items"]?.jsonArray ?: return SgtVerificationResult.NotVerified(
            wallet,
            "No DAS assets returned for wallet"
        )

        val expectedGroup = config.sgtGroupAddress.toBase58()
        for (itemElement in items) {
            val item = itemElement.jsonObject
            val grouping = item["grouping"]?.jsonArray ?: continue
            val matchesGroup = grouping.any { groupEl ->
                val groupObj = groupEl.jsonObject
                groupObj["group_value"]?.jsonPrimitive?.content == expectedGroup
            }
            if (matchesGroup) {
                val mintId = item["id"]?.jsonPrimitive?.content ?: continue
                val mintPubkey = PublicKey.fromBase58OrNull(mintId) ?: continue
                return SgtVerificationResult.Verified(
                    wallet = wallet,
                    sgtMint = mintPubkey,
                    groupAddress = config.sgtGroupAddress
                )
            }
        }

        return SgtVerificationResult.NotVerified(
            wallet = wallet,
            reason = "No asset in SGT group $expectedGroup found via DAS API"
        )
    }
}
