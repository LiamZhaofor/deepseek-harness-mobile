package com.labteto.dshmobile.connection

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.util.Base64

/** [NaclBox] against libsodium's own output ([NaclBoxVectors]) and the RFC test vectors. */
class NaclBoxTest {

    private fun hex(text: String): ByteArray = ByteArray(text.length / 2) { i -> text.substring(2 * i, 2 * i + 2).toInt(16).toByte() }
    private fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }

    private val recipientSecret = hex(NaclBoxVectors.RECIPIENT_SECRET)
    private val senderPublic = hex(NaclBoxVectors.SENDER_PUBLIC)

    /** Splits base64 `nonce || tag || ciphertext` the way the transfer answer is split. */
    private fun open(sealedB64: String, secret: ByteArray = recipientSecret, sender: ByteArray = senderPublic): ByteArray? {
        val data = Base64.getDecoder().decode(sealedB64)
        return NaclBox.open(data.copyOfRange(24, data.size), data.copyOfRange(0, 24), sender, secret)
    }

    @Test
    fun x25519MatchesRfc7748() {
        val a = hex(NaclBoxVectors.RFC_A_SECRET)
        val b = hex(NaclBoxVectors.RFC_B_SECRET)
        assertEquals("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", NaclBox.publicKeyOf(a).hex())
        assertEquals("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", NaclBox.publicKeyOf(b).hex())
        val shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        assertEquals(shared, NaclBox.x25519(a, NaclBox.publicKeyOf(b)).hex())
        assertEquals(shared, NaclBox.x25519(b, NaclBox.publicKeyOf(a)).hex())
        assertEquals(NaclBoxVectors.RFC_SHARED, shared)
    }

    @Test
    fun publicKeysAndSharedSecretMatchLibsodium() {
        assertEquals(NaclBoxVectors.RECIPIENT_PUBLIC, NaclBox.publicKeyOf(recipientSecret).hex())
        assertEquals(NaclBoxVectors.SENDER_PUBLIC, NaclBox.publicKeyOf(hex(NaclBoxVectors.SENDER_SECRET)).hex())
        assertEquals(NaclBoxVectors.SHARED, NaclBox.x25519(recipientSecret, senderPublic).hex())
    }

    @Test
    fun poly1305MatchesRfc8439() {
        val key = hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
        val tag = NaclBox.poly1305("Cryptographic Forum Research Group".toByteArray(Charsets.US_ASCII), key)
        assertEquals("a8061dc1305136c6c22b8baf0c0127a9", tag.hex())
    }

    @Test
    fun opensWhatLibsodiumSealed() {
        assertEquals(NaclBoxVectors.PAYLOAD, open(NaclBoxVectors.PAYLOAD_SEALED_B64)?.toString(Charsets.UTF_8))
        assertArrayEquals(hex(NaclBoxVectors.SHORT_PLAIN), open(NaclBoxVectors.SHORT_SEALED_B64))
        // 200 bytes: the keystream runs past the first Salsa20 block and into a fourth.
        assertArrayEquals(hex(NaclBoxVectors.LONG_PLAIN), open(NaclBoxVectors.LONG_SEALED_B64))
    }

    @Test
    fun refusesAnythingThatDoesNotAuthenticate() {
        val data = Base64.getDecoder().decode(NaclBoxVectors.PAYLOAD_SEALED_B64)
        for (index in listOf(24, 24 + 15, 24 + 16, data.size - 1)) {
            val tampered = data.copyOf().also { it[index] = (it[index].toInt() xor 1).toByte() }
            assertNull("byte $index flipped", open(Base64.getEncoder().encodeToString(tampered)))
        }
        val otherSecret = ByteArray(32) { 42 }
        assertNull(open(NaclBoxVectors.PAYLOAD_SEALED_B64, secret = otherSecret))
        assertNull(open(NaclBoxVectors.PAYLOAD_SEALED_B64, sender = NaclBox.publicKeyOf(otherSecret)))
        assertNull(NaclBox.open(ByteArray(15), ByteArray(24), senderPublic, recipientSecret))
    }
}
