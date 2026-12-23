package io.github.solanachetis.sgt.siws

import io.github.solanachetis.sgt.core.PublicKey
import java.time.Instant

/**
 * Sign-In With Solana (SIWS) message following the Solana Mobile / CAIP-122 specification.
 */
data class SiwsMessage(
    val domain: String,
    val address: String,
    val statement: String? = null,
    val uri: String? = null,
    val version: String? = "1",
    val chainId: String? = "mainnet",
    val nonce: String? = null,
    val issuedAt: String? = null,
    val expirationTime: String? = null,
    val notBefore: String? = null,
    val requestId: String? = null,
    val resources: List<String> = emptyList()
) {
    init {
        require(domain.isNotBlank()) { "SIWS domain must not be blank" }
        require(PublicKey.fromBase58OrNull(address) != null) { "SIWS address must be a valid Base58 Solana PublicKey" }
    }

    fun toMessageString(): String = buildString {
        append("$domain wants you to sign in with your Solana account:\n")
        append(address)

        if (!statement.isNullOrBlank()) {
            append("\n\n")
            append(statement)
        }

        val fields = mutableListOf<String>()
        uri?.let { fields += "URI: $it" }
        version?.let { fields += "Version: $it" }
        chainId?.let { fields += "Chain ID: $it" }
        nonce?.let { fields += "Nonce: $it" }
        issuedAt?.let { fields += "Issued At: $it" }
        expirationTime?.let { fields += "Expiration Time: $it" }
        notBefore?.let { fields += "Not Before: $it" }
        requestId?.let { fields += "Request ID: $it" }

        if (fields.isNotEmpty() || resources.isNotEmpty()) {
            append("\n")
        }
        if (fields.isNotEmpty()) {
            append("\n")
            append(fields.joinToString("\n"))
        }
        if (resources.isNotEmpty()) {
            append("\nResources:")
            resources.forEach { resource ->
                append("\n- $resource")
            }
        }
    }

    fun toMessageBytes(): ByteArray = toMessageString().toByteArray(Charsets.UTF_8)

    companion object {
        private const val HEADER_SUFFIX = " wants you to sign in with your Solana account:"

        fun createChallenge(
            domain: String,
            address: String,
            nonce: String,
            statement: String = "Sign in with your Solana Seeker account.",
            uri: String? = null,
            chainId: String = "mainnet",
            ttlSeconds: Long? = 300L,
            now: Instant = Instant.now()
        ): SiwsMessage {
            return SiwsMessage(
                domain = domain,
                address = address,
                statement = statement,
                uri = uri,
                version = "1",
                chainId = chainId,
                nonce = nonce,
                issuedAt = now.toString(),
                expirationTime = ttlSeconds?.let { now.plusSeconds(it).toString() }
            )
        }

        fun parse(raw: String): SiwsMessage? {
            val lines = raw.replace("\r\n", "\n").split("\n")
            if (lines.size < 2) return null

            val firstLine = lines[0]
            if (!firstLine.endsWith(HEADER_SUFFIX)) return null
            val domain = firstLine.removeSuffix(HEADER_SUFFIX).trim()
            val address = lines[1].trim()
            if (domain.isBlank() || PublicKey.fromBase58OrNull(address) == null) return null

            var statement: String? = null
            var uri: String? = null
            var version: String? = null
            var chainId: String? = null
            var nonce: String? = null
            var issuedAt: String? = null
            var expirationTime: String? = null
            var notBefore: String? = null
            var requestId: String? = null
            val resources = mutableListOf<String>()

            var inResources = false
            var index = 2

            if (index < lines.size && lines[index].isBlank()) {
                index++
            }

            if (index < lines.size && !isFieldLine(lines[index]) && lines[index] != "Resources:") {
                val stmtLines = mutableListOf<String>()
                while (index < lines.size && lines[index].isNotBlank() && !isFieldLine(lines[index]) && lines[index] != "Resources:") {
                    stmtLines += lines[index]
                    index++
                }
                if (stmtLines.isNotEmpty()) {
                    statement = stmtLines.joinToString("\n")
                }
            }

            while (index < lines.size) {
                val line = lines[index]
                index++
                if (line.isBlank()) continue
                if (inResources) {
                    if (line.startsWith("- ")) {
                        resources += line.removePrefix("- ").trim()
                    }
                    continue
                }
                when {
                    line == "Resources:" -> inResources = true
                    line.startsWith("URI: ") -> uri = line.removePrefix("URI: ").trim()
                    line.startsWith("Version: ") -> version = line.removePrefix("Version: ").trim()
                    line.startsWith("Chain ID: ") -> chainId = line.removePrefix("Chain ID: ").trim()
                    line.startsWith("Nonce: ") -> nonce = line.removePrefix("Nonce: ").trim()
                    line.startsWith("Issued At: ") -> issuedAt = line.removePrefix("Issued At: ").trim()
                    line.startsWith("Expiration Time: ") -> expirationTime = line.removePrefix("Expiration Time: ").trim()
                    line.startsWith("Not Before: ") -> notBefore = line.removePrefix("Not Before: ").trim()
                    line.startsWith("Request ID: ") -> requestId = line.removePrefix("Request ID: ").trim()
                }
            }

            return SiwsMessage(
                domain = domain,
                address = address,
                statement = statement,
                uri = uri,
                version = version,
                chainId = chainId,
                nonce = nonce,
                issuedAt = issuedAt,
                expirationTime = expirationTime,
                notBefore = notBefore,
                requestId = requestId,
                resources = resources
            )
        }

        private fun isFieldLine(line: String): Boolean {
            return line.startsWith("URI: ") ||
                line.startsWith("Version: ") ||
                line.startsWith("Chain ID: ") ||
                line.startsWith("Nonce: ") ||
                line.startsWith("Issued At: ") ||
                line.startsWith("Expiration Time: ") ||
                line.startsWith("Not Before: ") ||
                line.startsWith("Request ID: ")
        }
    }
}
