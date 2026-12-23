package io.github.solanachetis.sgt.core

import java.math.BigInteger
import java.security.MessageDigest

/**
 * Pure-Kotlin RFC 8032 Ed25519 implementation (zero external dependencies).
 *
 * Relies solely on `BigInteger` and `SHA-512`, guaranteeing identical behavior on
 * Android (API 26+) and JVM (Java 17+).
 */
object Ed25519 {
    private val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val L: BigInteger = BigInteger.ONE.shiftLeft(252)
        .add(BigInteger("27742317777372353535851937790883648493"))
    private val D: BigInteger = BigInteger.valueOf(-121665)
        .multiply(BigInteger.valueOf(121666).modInverse(P))
        .mod(P)
    private val TWO: BigInteger = BigInteger.valueOf(2)
    private val TWO_D: BigInteger = TWO.multiply(D).mod(P)
    private val P_PLUS_3_OVER_8: BigInteger = P.add(BigInteger.valueOf(3)).shiftRight(3)
    private val SQRT_MINUS_ONE: BigInteger = TWO.modPow(P.subtract(BigInteger.ONE).shiftRight(2), P)

    private data class ExtendedPoint(
        val x: BigInteger,
        val y: BigInteger,
        val z: BigInteger,
        val t: BigInteger
    )

    private val IDENTITY = ExtendedPoint(BigInteger.ZERO, BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO)

    private val BASE_POINT: ExtendedPoint by lazy {
        val bx = BigInteger("15112221349535400772501151409588531511454012693041857206046113283949847762202")
        val by = BigInteger("46316835694926478169428394003475163141307993866256225615783033603165251855960")
        ExtendedPoint(bx, by, BigInteger.ONE, bx.multiply(by).mod(P))
    }

    /**
     * Strictly verifies an Ed25519 [signature] (64 bytes) over [message] using a 32-byte [publicKey]
     * according to RFC 8032 §5.1.7.
     *
     * Small-order public keys and R values are rejected as well: for such keys (e.g. the all-zero
     * System Program address) valid-looking signatures can be produced without any private key.
     */
    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != 32 || signature.size != 64) return false

        val pointA = decodePoint(publicKey) ?: return false
        val rBytes = signature.copyOfRange(0, 32)
        val sBytes = signature.copyOfRange(32, 64)

        val pointR = decodePoint(rBytes) ?: return false
        val s = decodeLittleEndian(sBytes)

        if (s < BigInteger.ZERO || s >= L) return false
        if (isSmallOrder(pointA) || isSmallOrder(pointR)) return false

        val sha512 = MessageDigest.getInstance("SHA-512")
        sha512.update(rBytes)
        sha512.update(publicKey)
        sha512.update(message)
        val k = decodeLittleEndian(sha512.digest()).mod(L)

        val lhs = scalarMultiply(s, BASE_POINT)
        val rhs = add(pointR, scalarMultiply(k, pointA))
        return pointsEqual(lhs, rhs)
    }

    /**
     * Checks whether a 32-byte compressed point lies on the Ed25519 curve.
     */
    fun isOnCurve(bytes: ByteArray): Boolean = decodePoint(bytes) != null

    private fun decodePoint(encoded: ByteArray): ExtendedPoint? {
        if (encoded.size != 32) return null

        val yBytes = encoded.copyOf()
        val signBit = (yBytes[31].toInt() and 0x80) ushr 7
        yBytes[31] = (yBytes[31].toInt() and 0x7F).toByte()

        val y = decodeLittleEndian(yBytes)
        if (y >= P) return null

        val y2 = y.multiply(y).mod(P)
        val u = y2.subtract(BigInteger.ONE).mod(P)
        val v = D.multiply(y2).add(BigInteger.ONE).mod(P)
        if (v == BigInteger.ZERO) return null

        val x2 = u.multiply(v.modInverse(P)).mod(P)

        var x: BigInteger = if (x2 == BigInteger.ZERO) {
            if (signBit == 1) return null
            BigInteger.ZERO
        } else {
            val candidate = x2.modPow(P_PLUS_3_OVER_8, P)
            val candidateSq = candidate.multiply(candidate).mod(P)
            when {
                candidateSq == x2 -> candidate
                candidateSq == P.subtract(x2) -> candidate.multiply(SQRT_MINUS_ONE).mod(P)
                else -> return null
            }
        }

        if (x.testBit(0) != (signBit == 1)) {
            x = P.subtract(x).mod(P)
        }

        return ExtendedPoint(x = x, y = y, z = BigInteger.ONE, t = x.multiply(y).mod(P))
    }

    private fun add(p1: ExtendedPoint, p2: ExtendedPoint): ExtendedPoint {
        val a = p1.y.subtract(p1.x).multiply(p2.y.subtract(p2.x)).mod(P)
        val b = p1.y.add(p1.x).multiply(p2.y.add(p2.x)).mod(P)
        val c = p1.t.multiply(TWO_D).multiply(p2.t).mod(P)
        val d = p1.z.multiply(TWO).multiply(p2.z).mod(P)
        val e = b.subtract(a).mod(P)
        val f = d.subtract(c).mod(P)
        val g = d.add(c).mod(P)
        val h = b.add(a).mod(P)
        return ExtendedPoint(
            x = e.multiply(f).mod(P),
            y = g.multiply(h).mod(P),
            z = f.multiply(g).mod(P),
            t = e.multiply(h).mod(P)
        )
    }

    private fun scalarMultiply(scalar: BigInteger, point: ExtendedPoint): ExtendedPoint {
        var result = IDENTITY
        var addend = point
        var k = scalar
        while (k > BigInteger.ZERO) {
            if (k.testBit(0)) {
                result = add(result, addend)
            }
            addend = add(addend, addend)
            k = k.shiftRight(1)
        }
        return result
    }

    /** True if the point's order divides the curve cofactor, i.e. `[8]P` is the identity. */
    private fun isSmallOrder(point: ExtendedPoint): Boolean {
        var multiple = point
        repeat(3) { multiple = add(multiple, multiple) }
        return pointsEqual(multiple, IDENTITY)
    }

    private fun pointsEqual(p1: ExtendedPoint, p2: ExtendedPoint): Boolean {
        val xEqual = p1.x.multiply(p2.z).mod(P) == p2.x.multiply(p1.z).mod(P)
        val yEqual = p1.y.multiply(p2.z).mod(P) == p2.y.multiply(p1.z).mod(P)
        return xEqual && yEqual
    }

    private fun decodeLittleEndian(bytes: ByteArray): BigInteger {
        return BigInteger(1, bytes.reversedArray())
    }
}
