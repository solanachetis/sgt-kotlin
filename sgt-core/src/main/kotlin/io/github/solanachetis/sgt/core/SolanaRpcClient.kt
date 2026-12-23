package io.github.solanachetis.sgt.core

import io.ktor.client.*
import io.ktor.client.engine.cio.*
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
        val values = result.jsonObject["value"]?.jsonArray ?: return emptyList()
        return values.map { el ->
            if (el is JsonNull) null else parseAccountInfo(el.jsonObject)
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
        val values = result.jsonObject["value"]?.jsonArray ?: return emptyList()
        return values.mapNotNull { parseProgramAccount(it.jsonObject) }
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
        return rpcCall("getAssetsByOwner", params).jsonObject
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
            throw SolanaRpcException("RPC transport error ($method): ${e.message}", e)
        }

        val root = try {
            json.parseToJsonElement(bodyText).jsonObject
        } catch (e: Exception) {
            throw SolanaRpcException("Malformed JSON response from RPC ($method): ${e.message}", e)
        }

        root["error"]?.let { errorObj ->
            throw SolanaRpcException("Solana RPC error ($method): $errorObj")
        }
        return root["result"] ?: throw SolanaRpcException("Missing 'result' in RPC response for $method")
    }

    private fun parseProgramAccount(obj: JsonObject): ProgramAccount? {
        val pubkeyStr = obj["pubkey"]?.jsonPrimitive?.content ?: return null
        val accountObj = obj["account"]?.jsonObject ?: return null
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
            else -> ByteArray(0)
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
