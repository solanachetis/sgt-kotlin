package io.github.solanachetis.sgt

import io.github.solanachetis.sgt.core.PublicKey
import io.github.solanachetis.sgt.token.SgtVerificationResult
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test

/**
 * Live Solana Mainnet integration test (skipped during offline CI unless `SGT_LIVE_WALLET` is set).
 *
 * Run manually:
 * `SGT_LIVE_WALLET=Cs3ZAwhgDGYSNFNssLLJDU1TNQYR6se9V1fovCiSt1iP gradle :sgt-core:test --tests '*LiveTest'`
 */
class LiveTest {

    @Test
    fun `verifies genuine SGT holder and rejects non-holder on Solana Mainnet`() = runTest {
        val liveWallet = System.getenv("SGT_LIVE_WALLET")?.trim()
        assumeTrue(!liveWallet.isNullOrEmpty(), "Set SGT_LIVE_WALLET to run live Mainnet verification")

        val rpcUrl = System.getenv("SGT_LIVE_RPC")?.trim()?.takeIf { it.isNotEmpty() }
            ?: SgtConstants.MAINNET_RPC_URL

        SgtAuthClient.mainnet(rpcUrl).use { client ->
            val positive = client.sgt.verify(liveWallet!!)
            assertTrue(positive is SgtVerificationResult.Verified, "Expected Verified SGT for $liveWallet, got $positive")
            val verified = positive as SgtVerificationResult.Verified
            assertTrue((verified.memberNumber ?: 0L) > 0L)

            // System Program (11111111111111111111111111111111) does not hold an SGT
            val negative = client.sgt.verify(PublicKey(ByteArray(32)))
            assertTrue(negative is SgtVerificationResult.NotVerified)
        }
    }
}
