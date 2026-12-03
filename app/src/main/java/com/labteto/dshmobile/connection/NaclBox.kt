package com.labteto.dshmobile.connection

import java.math.BigInteger
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * The part of NaCl's `crypto_box` that Cloudflare's login transfer needs, in plain Kotlin: an X25519
 * key pair, and `box.Open` (Curve25519 key agreement, XSalsa20 stream, Poly1305 tag).
 *
 * `cloudflared access login` receives the Access token sealed with Go's `nacl/box` to a key pair it made
 * for that one sign-in, and [CloudflareAccessBrowserLogin] does the same. Android has no NaCl, and
 * its X25519 only arrived in API 33, so this is the algorithm as the specifications give it: RFC 7748
 * for X25519, Bernstein's Salsa20 and XSalsa20 papers, RFC 8439 section 2.5 for Poly1305. The tests
 * check it against libsodium's output.
 *
 * It is not constant time (the field arithmetic is [BigInteger]). That is acceptable here and nowhere
 * else: the secret key is random, used once, and lives for the minute or two of a sign-in.
 */
internal object NaclBox {
    const val KEY_BYTES: Int = 32
    const val NONCE_BYTES: Int = 24
    const val TAG_BYTES: Int = 16

    class KeyPair(val publicKey: ByteArray, val secretKey: ByteArray)

    fun keyPair(random: SecureRandom): KeyPair {
        val secret = ByteArray(KEY_BYTES).also(random::nextBytes)
        return KeyPair(publicKeyOf(secret), secret)
    }

    fun publicKeyOf(secretKey: ByteArray): ByteArray = x25519(secretKey, BASE_POINT)

    /**
     * `box.Open`: the plaintext of [sealed] (`tag || ciphertext`, as Go and libsodium write it), sent by
     * the holder of [theirPublicKey] to [mySecretKey] under [nonce]. Null when it does not authenticate.
     */
    fun open(sealed: ByteArray, nonce: ByteArray, theirPublicKey: ByteArray, mySecretKey: ByteArray): ByteArray? {
        require(nonce.size == NONCE_BYTES) { "nonce must be $NONCE_BYTES bytes" }
        require(theirPublicKey.size == KEY_BYTES && mySecretKey.size == KEY_BYTES) { "keys must be $KEY_BYTES bytes" }
        if (sealed.size < TAG_BYTES) return null
        val key = hsalsa20(x25519(mySecretKey, theirPublicKey), ByteArray(16))
        return secretboxOpen(sealed, nonce, key)
    }

    // --- X25519 (RFC 7748) --------------------------------------------------------------------------

    private val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val A24: BigInteger = BigInteger.valueOf(121665)
    private val BASE_POINT: ByteArray = ByteArray(KEY_BYTES).also { it[0] = 9 }

    internal fun x25519(scalar: ByteArray, point: ByteArray): ByteArray {
        require(scalar.size == KEY_BYTES && point.size == KEY_BYTES)
        val k = scalar.copyOf()
        k[0] = (k[0].toInt() and 248).toByte()
        k[31] = ((k[31].toInt() and 127) or 64).toByte()
        val kInt = littleEndian(k)
        val u = point.copyOf()
        u[31] = (u[31].toInt() and 127).toByte()
        val x1 = littleEndian(u).mod(P)

        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = x1
        var z3 = BigInteger.ONE
        var swap = false
        for (t in 254 downTo 0) {
            val bit = kInt.testBit(t)
            if (swap != bit) {
                x2 = x3.also { x3 = x2 }
                z2 = z3.also { z3 = z2 }
            }
            swap = bit
            val a = x2.add(z2).mod(P)
            val aa = a.multiply(a).mod(P)
            val b = x2.subtract(z2).mod(P)
            val bb = b.multiply(b).mod(P)
            val e = aa.subtract(bb).mod(P)
            val c = x3.add(z3).mod(P)
            val d = x3.subtract(z3).mod(P)
            val da = d.multiply(a).mod(P)
            val cb = c.multiply(b).mod(P)
            val sum = da.add(cb).mod(P)
            val diff = da.subtract(cb).mod(P)
            x3 = sum.multiply(sum).mod(P)
            z3 = x1.multiply(diff.multiply(diff)).mod(P)
            x2 = aa.multiply(bb).mod(P)
            z2 = e.multiply(aa.add(A24.multiply(e))).mod(P)
        }
        if (swap) {
            x2 = x3
            z2 = z3
        }
        return toLittleEndian(x2.multiply(z2.modPow(P.subtract(BigInteger.valueOf(2)), P)).mod(P), KEY_BYTES)
    }

    // --- Salsa20, HSalsa20, XSalsa20 -----------------------------------------------------------------

    private val SIGMA: ByteArray = "expand 32-byte k".toByteArray(Charsets.US_ASCII)

    /** The Salsa20 input matrix for [key] and a 16-byte [input] (nonce and counter, or HSalsa20's nonce). */
    private fun matrix(key: ByteArray, input: ByteArray): IntArray {
        val x = IntArray(16)
        x[0] = load32(SIGMA, 0)
        x[5] = load32(SIGMA, 4)
        x[10] = load32(SIGMA, 8)
        x[15] = load32(SIGMA, 12)
        for (i in 0 until 4) {
            x[1 + i] = load32(key, 4 * i)
            x[11 + i] = load32(key, 16 + 4 * i)
            x[6 + i] = load32(input, 4 * i)
        }
        return x
    }

    /** Twenty rounds: ten column rounds, each followed by a row round. */
    private fun rounds(x: IntArray) {
        repeat(10) {
            x[4] = x[4] xor rotl(x[0] + x[12], 7)
            x[8] = x[8] xor rotl(x[4] + x[0], 9)
            x[12] = x[12] xor rotl(x[8] + x[4], 13)
            x[0] = x[0] xor rotl(x[12] + x[8], 18)
            x[9] = x[9] xor rotl(x[5] + x[1], 7)
            x[13] = x[13] xor rotl(x[9] + x[5], 9)
            x[1] = x[1] xor rotl(x[13] + x[9], 13)
            x[5] = x[5] xor rotl(x[1] + x[13], 18)
            x[14] = x[14] xor rotl(x[10] + x[6], 7)
            x[2] = x[2] xor rotl(x[14] + x[10], 9)
            x[6] = x[6] xor rotl(x[2] + x[14], 13)
            x[10] = x[10] xor rotl(x[6] + x[2], 18)
            x[3] = x[3] xor rotl(x[15] + x[11], 7)
            x[7] = x[7] xor rotl(x[3] + x[15], 9)
            x[11] = x[11] xor rotl(x[7] + x[3], 13)
            x[15] = x[15] xor rotl(x[11] + x[7], 18)

            x[1] = x[1] xor rotl(x[0] + x[3], 7)
            x[2] = x[2] xor rotl(x[1] + x[0], 9)
            x[3] = x[3] xor rotl(x[2] + x[1], 13)
            x[0] = x[0] xor rotl(x[3] + x[2], 18)
            x[6] = x[6] xor rotl(x[5] + x[4], 7)
            x[7] = x[7] xor rotl(x[6] + x[5], 9)
            x[4] = x[4] xor rotl(x[7] + x[6], 13)
            x[5] = x[5] xor rotl(x[4] + x[7], 18)
            x[11] = x[11] xor rotl(x[10] + x[9], 7)
            x[8] = x[8] xor rotl(x[11] + x[10], 9)
            x[9] = x[9] xor rotl(x[8] + x[11], 13)
            x[10] = x[10] xor rotl(x[9] + x[8], 18)
            x[12] = x[12] xor rotl(x[15] + x[14], 7)
            x[13] = x[13] xor rotl(x[12] + x[15], 9)
            x[14] = x[14] xor rotl(x[13] + x[12], 13)
            x[15] = x[15] xor rotl(x[14] + x[13], 18)
        }
    }

    /** HSalsa20: the 32-byte subkey for [key] and a 16-byte [input]. */
    internal fun hsalsa20(key: ByteArray, input: ByteArray): ByteArray {
        val x = matrix(key, input)
        rounds(x)
        val out = ByteArray(32)
        intArrayOf(0, 5, 10, 15, 6, 7, 8, 9).forEachIndexed { i, word -> store32(out, 4 * i, x[word]) }
        return out
    }

    /** [length] bytes of the Salsa20 keystream for [key] and an 8-byte [nonce], from block 0. */
    private fun salsa20Stream(key: ByteArray, nonce: ByteArray, length: Int): ByteArray {
        val out = ByteArray(length)
        val input = ByteArray(16)
        nonce.copyInto(input, 0, 0, 8)
        val block = ByteArray(64)
        var counter = 0L
        var offset = 0
        while (offset < length) {
            for (i in 0 until 8) input[8 + i] = (counter ushr (8 * i)).toByte()
            val start = matrix(key, input)
            val x = start.copyOf()
            rounds(x)
            for (i in 0 until 16) store32(block, 4 * i, x[i] + start[i])
            val n = minOf(64, length - offset)
            block.copyInto(out, offset, 0, n)
            offset += n
            counter++
        }
        return out
    }

    /**
     * `secretbox.Open` under the box key [key]: XSalsa20's first 32 keystream bytes are the Poly1305 key,
     * and the message is XORed with the stream from byte 32 on.
     */
    private fun secretboxOpen(sealed: ByteArray, nonce: ByteArray, key: ByteArray): ByteArray? {
        val subkey = hsalsa20(key, nonce.copyOfRange(0, 16))
        val ciphertext = sealed.copyOfRange(TAG_BYTES, sealed.size)
        val stream = salsa20Stream(subkey, nonce.copyOfRange(16, 24), 32 + ciphertext.size)
        val expected = poly1305(ciphertext, stream.copyOfRange(0, 32))
        if (!MessageDigest.isEqual(expected, sealed.copyOfRange(0, TAG_BYTES))) return null
        return ByteArray(ciphertext.size) { i -> (ciphertext[i].toInt() xor stream[32 + i].toInt()).toByte() }
    }

    // --- Poly1305 -----------------------------------------------------------------------------------

    private val P1305: BigInteger = BigInteger.ONE.shiftLeft(130).subtract(BigInteger.valueOf(5))
    private val MASK128: BigInteger = BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE)

    internal fun poly1305(message: ByteArray, key: ByteArray): ByteArray {
        val rBytes = key.copyOfRange(0, 16)
        for (i in intArrayOf(3, 7, 11, 15)) rBytes[i] = (rBytes[i].toInt() and 15).toByte()
        for (i in intArrayOf(4, 8, 12)) rBytes[i] = (rBytes[i].toInt() and 252).toByte()
        val r = littleEndian(rBytes)
        val s = littleEndian(key.copyOfRange(16, 32))
        var acc = BigInteger.ZERO
        var offset = 0
        while (offset < message.size) {
            val end = minOf(offset + 16, message.size)
            val block = message.copyOfRange(offset, end) + byteArrayOf(1)
            acc = acc.add(littleEndian(block)).multiply(r).mod(P1305)
            offset = end
        }
        return toLittleEndian(acc.add(s).and(MASK128), TAG_BYTES)
    }

    // --- Bytes --------------------------------------------------------------------------------------

    private fun rotl(value: Int, bits: Int): Int = (value shl bits) or (value ushr (32 - bits))

    private fun load32(bytes: ByteArray, offset: Int): Int =
        (bytes[offset].toInt() and 0xff) or
            ((bytes[offset + 1].toInt() and 0xff) shl 8) or
            ((bytes[offset + 2].toInt() and 0xff) shl 16) or
            ((bytes[offset + 3].toInt() and 0xff) shl 24)

    private fun store32(bytes: ByteArray, offset: Int, value: Int) {
        for (i in 0 until 4) bytes[offset + i] = (value ushr (8 * i)).toByte()
    }

    private fun littleEndian(bytes: ByteArray): BigInteger = BigInteger(1, bytes.reversedArray())

    private fun toLittleEndian(value: BigInteger, size: Int): ByteArray =
        ByteArray(size) { i -> value.shiftRight(8 * i).toInt().toByte() }
}
