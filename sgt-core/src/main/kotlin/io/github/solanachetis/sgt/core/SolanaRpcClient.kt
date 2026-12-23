package io.github.solanachetis.sgt.core

import io.ktor.client.*
import io.ktor.client.engine.cio.*
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.serialization.json.*
import java.io.Closeable
import java.util.Base64
import java.util.concurrent.atomic.AtomicLong

/**
 * Lightweight Solana JSON-RPC client (JVM & Android compatible).
 *
 * Uses [KtorRpcTransport] by default, or any custom [RpcTransport] (e.g. OkHttp).
 */
class SolanaRpcClient(
    val rpcUrl: String,
    private val transport: RpcTransport
) : Closeable {

    constructor(
        rpcUrl: String,
        httpClient: HttpClient = HttpClient(CIO),
        ownsClient: Boolean = true
    ) : this(
        rpcUrl = rpcUrl,
        transport = KtorRpcTransport(httpClient = httpClient, ownsClient = ownsClient)
    )

    private val json = Json { ignoreUnknownKeys = true }
    private val requestId = AtomicLong(1)

    data class AccountInfo(
        val lamports: Long,
        val owner: PublicKey,
        val data: ByteArray,
        val executable: Boolean
    )

    data class ProgramAccount(
        val pubkey: PublicKey,
        val account: AccountInfo
    )

    suspend fun getMultipleAccounts(addresses: List<PublicKey>): List<AccountInfo?> {
        if (addresses.isEmpty()) return emptyList()
        val params = buildJsonArray {
            add(buildJsonArray { addresses.forEach { add(it.toBase58()) } })
            add(buildJsonObject { put("encoding", "base64") })
        }
        val result = rpcCall("getMultipleAccounts", params)
        return parseResponse("getMultipleAccounts") {
            val values = requireValueArray(result)
            check(values.size == addresses.size) { "expected ${addresses.size} accounts, got ${values.size}" }
            values.map { el ->
                if (el is JsonNull) null else parseAccountInfo(el.jsonObject)
            }
        }
    }

    suspend fun getTokenAccountsByOwner(
        owner: PublicKey,
        programId: PublicKey
    ): List<ProgramAccount> {
        val params = buildJsonArray {
            add(owner.toBase58())
            add(buildJsonObject { put("programId", programId.toBase58()) })
            add(buildJsonObject { put("encoding", "base64") })
        }
        val result = rpcCall("getTokenAccountsByOwner", params)
        return parseResponse("getTokenAccountsByOwner") {
            requireValueArray(result).map { parseProgramAccount(it.jsonObject) }
        }
    }

    /**
     * Calls a DAS-compatible RPC endpoint (e.g. Helius) `getAssetsByOwner` for single-request SGT checks.
     */
    suspend fun getAssetsByOwnerDas(owner: PublicKey, page: Int = 1, limit: Int = 1000): JsonObject {
        val params = buildJsonObject {
            put("ownerAddress", owner.toBase58())
            put("page", page)
            put("limit", limit)
        }
        val result = rpcCall("getAssetsByOwner", params)
        return parseResponse("getAssetsByOwner") { result.jsonObject }
    }

    internal suspend fun rpcCall(method: String, params: JsonElement): JsonElement {
        val payload = buildJsonObject {
            put("jsonrpc", "2.0")
            put("id", requestId.getAndIncrement())
            put("method", method)
            put("params", params)
        }

        val bodyText = try {
            transport.postJson(rpcUrl, payload.toString())
        } catch (e: SolanaRpcException) {
            throw e
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            throw SolanaRpcException("RPC transport error ($method): ${e.message}", e)
        }

        val root = try {
            json.parseToJsonElement(bodyText).jsonObject
        } catch (e: Exception) {
            throw SolanaRpcException("Malformed JSON response from RPC ($method): ${e.message}", e)
        }

        // Some RPC servers send `"error": null` alongside a successful result.
        root["error"]?.takeIf { it !is JsonNull }?.let { errorObj ->
            throw SolanaRpcException("Solana RPC error ($method): $errorObj")
        }
        return root["result"]?.takeIf { it !is JsonNull }
            ?: throw SolanaRpcException("Missing 'result' in RPC response for $method")
    }

    private fun requireValueArray(result: JsonElement): JsonArray =
        result.jsonObject["value"] as? JsonArray ?: error("missing 'value' array")

    /** Reports an incomplete or malformed response as an RPC failure, never as an empty result. */
    private inline fun <T> parseResponse(method: String, block: () -> T): T = try {
        block()
    } catch (e: RuntimeException) {
        throw SolanaRpcException("Unexpected RPC response ($method): ${e.message}", e)
    }

    private fun parseProgramAccount(obj: JsonObject): ProgramAccount {
        val pubkeyStr = obj["pubkey"]?.jsonPrimitive?.content ?: error("Missing token account pubkey")
        val accountObj = obj["account"]?.jsonObject ?: error("Missing token account data")
        return ProgramAccount(
            pubkey = PublicKey(pubkeyStr),
            account = parseAccountInfo(accountObj)
        )
    }

    private fun parseAccountInfo(obj: JsonObject): AccountInfo {
        val lamports = obj["lamports"]?.jsonPrimitive?.long ?: 0L
        val owner = PublicKey(obj["owner"]?.jsonPrimitive?.content ?: error("Missing account owner"))
        val executable = obj["executable"]?.jsonPrimitive?.booleanOrNull ?: false
        val dataElement = obj["data"]
        val rawBytes = when (dataElement) {
            is JsonArray -> {
                val base64Str = dataElement.firstOrNull()?.jsonPrimitive?.content ?: ""
                Base64.getDecoder().decode(base64Str)
            }
            is JsonPrimitive -> Base64.getDecoder().decode(dataElement.content)
            else -> error("Missing account data")
        }
        return AccountInfo(
            lamports = lamports,
            owner = owner,
            data = rawBytes,
            executable = executable
        )
    }

    override fun close() {
        if (transport is Closeable) {
            transport.close()
        }
    }
}

class SolanaRpcException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)
