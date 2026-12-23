package io.github.solanachetis.sgt.core

import io.ktor.client.*
import io.ktor.client.engine.cio.*
import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.io.Closeable

/**
 * Pluggable HTTP JSON-RPC transport.
 *
 * Implement this single-method interface to plug OkHttp, Retrofit, or your app's
 * existing Solana HTTP client into [SolanaRpcClient] without using Ktor CIO.
 */
fun interface RpcTransport {
    /**
     * Sends a JSON-RPC POST request with `Content-Type: application/json` to [url]
     * and returns the raw UTF-8 response body. Throw [SolanaRpcException] on HTTP/network failure.
     */
    suspend fun postJson(url: String, body: String): String
}

/**
 * Default [RpcTransport] backed by Ktor [HttpClient].
 */
class KtorRpcTransport(
    private val httpClient: HttpClient = HttpClient(CIO),
    private val ownsClient: Boolean = true
) : RpcTransport, Closeable {

    override suspend fun postJson(url: String, body: String): String {
        val response = try {
            httpClient.post(url) {
                contentType(ContentType.Application.Json)
                setBody(body)
            }
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            throw SolanaRpcException("Network error calling RPC $url: ${e.message}", e)
        }

        val bodyText = response.bodyAsText()
        if (!response.status.isSuccess()) {
            throw SolanaRpcException("HTTP ${response.status.value} from RPC: $bodyText")
        }
        return bodyText
    }

    override fun close() {
        if (ownsClient) {
            httpClient.close()
        }
    }
}
