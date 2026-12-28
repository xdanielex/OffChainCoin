package dev.offchaincoin.pqdemo

import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** Demo packet crypto: ChaCha20 (RFC 8439) encrypt-then-HMAC-SHA256.
 *  Keys derived from the loop-KEM shared secret via HKDF-like HMAC expand.
 *  Loop KEM is NOT audited; demo only, no production value. */
object Crypto {
    val random = SecureRandom()

    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)
    fun sha512(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-512").digest(data)
    fun sha512Hex(data: ByteArray): String = sha512(data).joinToString("") { "%02x".format(it) }

    fun fingerprint(signPk: ByteArray): String =
        sha256(signPk).joinToString("") { "%02x".format(it) }.take(16)

    private fun hmac(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    private fun derive(ss: ByteArray, label: String): ByteArray =
        hmac(ss, "OFFCHAINCOIN-PQ-DEMO-V1|$label".toByteArray(Charsets.UTF_8))

    /** Returns nonce(12) || ciphertext || tag(32). */
    fun seal(ss: ByteArray, plaintext: ByteArray): ByteArray {
        val nonce = ByteArray(12).also { random.nextBytes(it) }
        val encKey = derive(ss, "enc")
        val macKey = derive(ss, "mac")
        val ct = chacha20(encKey, nonce, plaintext)
        val tag = hmac(macKey, nonce + ct)
        encKey.fill(0); macKey.fill(0)
        return nonce + ct + tag
    }

    /** Returns plaintext, or null if the HMAC tag does not verify
     *  (this is also how a tampered KEM ciphertext is detected: FO implicit
     *  rejection gives a wrong secret, the tag then fails). */
    fun open(ss: ByteArray, sealed: ByteArray): ByteArray? =
        openWithCounter(ss, sealed, 1)

    /**
     * Legacy variant: node endowments sealed by the first governance
     * server build used ChaCha20 initial counter 0 instead of the
     * app's counter 1. The HMAC tag is verified exactly as in [open]
     * before any decryption, so this only changes the keystream
     * offset for files already authenticated under the same shared
     * secret; it does not weaken authentication.
     */
    fun openLegacyCounter0(ss: ByteArray, sealed: ByteArray): ByteArray? =
        openWithCounter(ss, sealed, 0)

    private fun openWithCounter(ss: ByteArray, sealed: ByteArray,
                                initialCounter: Int): ByteArray? {
        if (sealed.size < 12 + 32) return null
        val nonce = sealed.copyOfRange(0, 12)
        val ct = sealed.copyOfRange(12, sealed.size - 32)
        val tag = sealed.copyOfRange(sealed.size - 32, sealed.size)
        val macKey = derive(ss, "mac")
        val expected = hmac(macKey, nonce + ct)
        macKey.fill(0)
        if (!MessageDigest.isEqual(expected, tag)) return null
        val encKey = derive(ss, "enc")
        val pt = chacha20(encKey, nonce, ct, initialCounter)
        encKey.fill(0)
        return pt
    }

    private fun chacha20(key: ByteArray, nonce: ByteArray, data: ByteArray,
                         initialCounter: Int = 1): ByteArray {
        val out = ByteArray(data.size)
        var counter = initialCounter
        var offset = 0
        while (offset < data.size) {
            val block = chachaBlock(key, nonce, counter++)
            val n = minOf(64, data.size - offset)
            for (i in 0 until n) out[offset + i] = (data[offset + i].toInt() xor block[i].toInt()).toByte()
            offset += n
        }
        return out
    }

    private fun chachaBlock(key: ByteArray, nonce: ByteArray, counter: Int): ByteArray {
        val st = IntArray(16)
        st[0] = 0x61707865; st[1] = 0x3320646e; st[2] = 0x79622d32; st[3] = 0x6b206574
        val kb = ByteBuffer.wrap(key).order(java.nio.ByteOrder.LITTLE_ENDIAN)
        for (i in 0 until 8) st[4 + i] = kb.getInt(i * 4)
        st[12] = counter
        val nb = ByteBuffer.wrap(nonce).order(java.nio.ByteOrder.LITTLE_ENDIAN)
        for (i in 0 until 3) st[13 + i] = nb.getInt(i * 4)
        val w = st.copyOf()
        repeat(10) {
            qr(w, 0, 4, 8, 12); qr(w, 1, 5, 9, 13); qr(w, 2, 6, 10, 14); qr(w, 3, 7, 11, 15)
            qr(w, 0, 5, 10, 15); qr(w, 1, 6, 11, 12); qr(w, 2, 7, 8, 13); qr(w, 3, 4, 9, 14)
        }
        val out = ByteBuffer.allocate(64).order(java.nio.ByteOrder.LITTLE_ENDIAN)
        for (i in 0 until 16) out.putInt(w[i] + st[i])
        return out.array()
    }

    private fun qr(x: IntArray, a: Int, b: Int, c: Int, d: Int) {
        x[a] += x[b]; x[d] = (x[d] xor x[a]).rotateLeft(16)
        x[c] += x[d]; x[b] = (x[b] xor x[c]).rotateLeft(12)
        x[a] += x[b]; x[d] = (x[d] xor x[a]).rotateLeft(8)
        x[c] += x[d]; x[b] = (x[b] xor x[c]).rotateLeft(7)
    }
}
