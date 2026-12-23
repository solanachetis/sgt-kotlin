# sgt-kotlin

[![CI](https://github.com/solanachetis/sgt-kotlin/actions/workflows/ci.yml/badge.svg)](https://github.com/solanachetis/sgt-kotlin/actions/workflows/ci.yml)
[![JitPack](https://jitpack.io/v/solanachetis/sgt-kotlin.svg)](https://jitpack.io/#solanachetis/sgt-kotlin)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

Verifies the **Seeker Genesis Token (SGT)** and **Sign-In With Solana (SIWS)** from Kotlin (JVM and Android).

- **`:sgt-core`** — checks Token-2022 SGT ownership on Solana mainnet (standard RPC or Helius DAS) and verifies SIWS challenges using a zero-dependency RFC 8032 Ed25519 verifier (works on Android API 26+ and JVM 17+).
- **`:sgt-android`** — wraps Mobile Wallet Adapter 2.0 (`mobile-wallet-adapter-clientlib-ktx`) for Seed Vault SIWS sign-in, defensive cancellation/timeout handling, session caching, and a Compose-ready `StateFlow`.

**Unofficial.** A community library, not made or endorsed by Solana Mobile.

Looking for `.skr` name resolution? See the companion library [`skr-kotlin`](https://github.com/solanachetis/skr-kotlin). A `.skr` name does not prove Seeker ownership; an SGT does.

---

## Install

In `settings.gradle.kts`, add JitPack to your repositories:

```kotlin
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
        maven("https://jitpack.io")
    }
}
```

**On a JVM backend (Ktor / Spring Boot)** — lightweight, no Android dependencies:

```kotlin
dependencies {
    implementation("com.github.solanachetis.sgt-kotlin:sgt-core:v0.1.0")
}
```

**In an Android / Seeker app** — includes `:sgt-core` and MWA 2.0:

```kotlin
dependencies {
    implementation("com.github.solanachetis.sgt-kotlin:sgt-android:v0.1.0")
}
```

---

## Use on a backend (`:sgt-core`)

Seeker Genesis Tokens exist on Solana **mainnet** only.

```kotlin
import io.github.solanachetis.sgt.SgtAuthClient

val client = SgtAuthClient.mainnet("https://your-mainnet-rpc.example")

// Authoritative server-side verification: SIWS Ed25519 signature + on-chain SGT ownership
val result = client.verifySeekerSignIn(
    rawSiwsMessage = payload.rawSiwsMessage,
    signatureBase58 = payload.signatureBase58,
    expectedDomain = "your-app.example",
    expectedNonce = sessionNonce
)

if (result.isAuthenticated) {
    // Verified genuine Solana Seeker device holder
}
```

You can also inspect SGT ownership directly with `client.sgt.verify(walletAddress)` (standard RPC) or `client.sgt.verifyViaDas(wallet)` (single-request DAS RPC).

---

## Use in an Android app (`:sgt-android`)

```kotlin
import android.net.Uri
import com.solana.mobilewalletadapter.clientlib.ActivityResultSender
import io.github.solanachetis.sgt.android.SeekerAuthClient
import io.github.solanachetis.sgt.android.SeekerSignInOutcome
import io.github.solanachetis.sgt.android.SeekerSignInRequest

val seekerAuth = SeekerAuthClient(
    context = applicationContext,
    identityUri = Uri.parse("https://your-app.example"),
    iconUri = Uri.parse("favicon.ico"),
    identityName = "Your Seeker App"
)

val outcome = seekerAuth.signInWithSeeker(
    sender = activityResultSender,
    request = SeekerSignInRequest(
        domain = "your-app.example",
        statement = "Sign in to verify your Solana Seeker.",
        nonce = serverGeneratedNonce // >= 8 characters
    ),
    verifySgtOnChain = true // UX badge only; always re-verify on your backend for gated actions
)

when (outcome) {
    is SeekerSignInOutcome.Success -> {
        // Send outcome.backendPayload (JSON) to your backend for authoritative verification
        postToBackend(outcome.backendPayload)
    }
    is SeekerSignInOutcome.Cancelled -> { /* User dismissed Seed Vault sheet */ }
    is SeekerSignInOutcome.NoWalletFound -> { /* No MWA wallet installed */ }
    is SeekerSignInOutcome.Failure -> { /* Handle error: outcome.reason */ }
}
```

In Jetpack Compose, collect `seekerAuth.state.collectAsState()` (`Disconnected`, `Connecting`, `Connected`, `Error`).

---

## Security notes

- **Never rely on client-side SGT checks alone** for airdrops, rewards, or one-per-device limits. Always verify `BackendVerificationPayload` on your backend server using `SgtAuthClient.verifySeekerSignIn(...)`.
- **Single-use nonces**: generate a fresh random nonce (≥ 8 chars) per sign-in attempt on your backend and invalidate it once verified.
- **Anti-spoofing invariants**: `SgtVerifier` verifies Token-2022 program ownership, wallet ownership, `amount == 1`, `decimals == 0`, `supply == 1`, `TokenGroupMember.group == GT22s89nU4iWFkNXj1Bw6uYhJJWDRPpShHt4Bk8f99Te`, `TokenGroupMember.mint == mint`, and `GroupMemberPointer` consistency (plus optional `expectedMintAuthority`, `expectedMetadataAddress`, and `NonTransferable`).
- **Do not put secret RPC API keys in an Android app**: anyone can extract them from the APK.

## Not included

- Reading `.skr` domain names (use [`skr-kotlin`](https://github.com/solanachetis/skr-kotlin)).
- Minting or transferring SGTs.

## Tests

```sh
gradle :sgt-core:check
gradle :sgt-android:testDebugUnitTest
```

## License

Apache-2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).
