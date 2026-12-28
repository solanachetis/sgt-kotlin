# sgt-kotlin

[![CI](https://github.com/solanachetis/sgt-kotlin/actions/workflows/ci.yml/badge.svg)](https://github.com/solanachetis/sgt-kotlin/actions/workflows/ci.yml)
[![JitPack](https://jitpack.io/v/solanachetis/sgt-kotlin.svg)](https://jitpack.io/#solanachetis/sgt-kotlin)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

Verifies the **Seeker Genesis Token (SGT)** and **Sign-In With Solana (SIWS)** from Kotlin (JVM and Android).

- **`:sgt-core`** — checks Token-2022 SGT ownership on Solana mainnet (standard RPC or Helius DAS) against the live Mainnet SGT mint invariants (`SGT_MINT_AUTHORITY`, `SGT_GROUP_ADDRESS`, `SGT_METADATA_ADDRESS`, `GroupMemberPointer`, `TokenGroupMember`) and verifies SIWS challenges using a zero-dependency RFC 8032 Ed25519 verifier (Android API 26+ and JVM 17+).
- **`:sgt-android`** — wraps Mobile Wallet Adapter 2.0 (`mobile-wallet-adapter-clientlib-ktx`) for Seed Vault SIWS sign-in, defensive cancellation/timeout handling, explicit network error separation (`SgtCheckOutcome.NetworkError`), session caching, and a Compose-ready `StateFlow`.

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
    implementation("com.github.solanachetis.sgt-kotlin:sgt-core:v0.3.0")
}
```

**In an Android / Seeker app** — includes `:sgt-core` and MWA 2.0:

```kotlin
dependencies {
    implementation("com.github.solanachetis.sgt-kotlin:sgt-android:v0.3.0")
}
```

### Upgrading from v0.2.0

- `expectedDomain` and `expectedNonce` are now required in `verifySeekerSignIn(...)` and `SiwsVerifier.verify(...)`.
- `SeekerSignInRequest` now requires a `nonce`, and messages expire after 10 minutes unless you set `expirationTime`.
- Incomplete RPC responses now throw `SolanaRpcException` instead of returning `NotVerified`.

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

If your app already has an HTTP client (OkHttp, Retrofit, or `web3-solana`), pass a custom `RpcTransport` lambda instead of using Ktor CIO:

```kotlin
val client = SgtAuthClient.mainnet("https://your-mainnet-rpc.example") { url, jsonBody ->
    myHttpClient.postJson(url, jsonBody)
}
```

---

## Use in an Android app (`:sgt-android`)

```kotlin
import android.net.Uri
import com.solana.mobilewalletadapter.clientlib.ActivityResultSender
import io.github.solanachetis.sgt.android.SeekerAuthClient
import io.github.solanachetis.sgt.android.SeekerSignInOutcome
import io.github.solanachetis.sgt.android.SeekerSignInRequest
import io.github.solanachetis.sgt.android.SgtCheckOutcome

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
        when (val sgt = outcome.sgtCheck) {
            is SgtCheckOutcome.Verified -> { /* Genuine SGT holder */ }
            is SgtCheckOutcome.NotVerified -> { /* Wallet has no SGT */ }
            is SgtCheckOutcome.NetworkError -> { /* Transient RPC error — retry later */ }
            SgtCheckOutcome.Skipped -> Unit
        }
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
- **Domain and nonce are mandatory** in `verifySeekerSignIn(...)` and `SiwsVerifier.verify(...)`; without them a signature could be replayed or reused from another site. Android sign-in messages expire after 10 minutes by default.
- **Single-use nonces**: generate a fresh random nonce (≥ 8 chars) per sign-in attempt on your backend and invalidate it once verified.
- **Mainnet-verified anti-spoofing invariants**: `SgtVerifier` enforces Token-2022 program ownership, non-executable accounts, wallet ownership, `amount == 1`, `decimals == 0`, `supply == 1`, `mintAuthority == GT2zuHVaZQYZSyQMgJPLzvkmyztfyXg2NJunqFp4p3A4`, `MetadataPointer.metadataAddress == GT22s89nU4iWFkNXj1Bw6uYhJJWDRPpShHt4Bk8f99Te`, `GroupMemberPointer.memberAddress == mint`, and `TokenGroupMember` (`group == GT22s89nU4iWFkNXj1Bw6uYhJJWDRPpShHt4Bk8f99Te`, `mint == mint`).
- **DAS mode** (`useDasApi = true`) only uses DAS to find candidate assets; each mint is then checked on-chain against the same invariants. It is tested with mocked responses only, not yet against a live DAS provider.
- **RPC failures throw** `SolanaRpcException`, including incomplete responses: they are never reported as "no SGT".
- **Do not put secret RPC API keys in an Android app**: anyone can extract them from the APK.

## Not included

- Reading `.skr` domain names (use [`skr-kotlin`](https://github.com/solanachetis/skr-kotlin)).
- Minting or transferring SGTs.

## Tests

```sh
# Offline unit tests (includes a real 450-byte Mainnet SGT binary fixture)
gradle :sgt-core:check
gradle :sgt-android:testDebugUnitTest

# Optional live Solana Mainnet check against a real Seeker wallet
SGT_LIVE_WALLET=<SEEKER_WALLET_BASE58> gradle :sgt-core:test --tests '*LiveTest'
```

## License

Apache-2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).

---

## SolanaChetis Seeker Toolkit

Part of a modular set of open-source tools for building and testing Solana Seeker apps:

- [`mwa-test-kit`](https://github.com/solanachetis/mwa-test-kit) — Fake MWA 2.0 / Seeker Connect wallet for JVM & Android tests
- [`solana-explain`](https://github.com/solanachetis/solana-explain) — Plain-language Solana transaction explainer (EN/FR + Compose sheet)
- [`sgt-kotlin`](https://github.com/solanachetis/sgt-kotlin) — Seeker Genesis Token (SGT) & Sign-In With Solana (SIWS) verification
- [`jupiter-kotlin`](https://github.com/solanachetis/jupiter-kotlin) — Typed Kotlin client for Jupiter APIs with MWA signing bridge
- [`skr-kotlin`](https://github.com/solanachetis/skr-kotlin) — Read-only `.skr` Seeker domain resolver
- [`codama-kotlin`](https://github.com/solanachetis/codama-kotlin) & [`codama-kotlin-gradle-plugin`](https://github.com/solanachetis/codama-kotlin-gradle-plugin) — Codama-to-Kotlin client generator
- [`seeker-preflight`](https://github.com/solanachetis/seeker-preflight) — Pre-submission CLI & GitHub Action for the Solana dApp Store
