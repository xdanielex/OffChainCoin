package dev.offchaincoin.pqdemo

import java.nio.ByteBuffer
import java.nio.ByteOrder
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Pins the sealed-file wire format shared with the validator server:
 * ChaCha20 initial counter 1 (app) with a legacy counter-0 fallback
 * for node endowments sealed by the first governance server build.
 * The ChaCha20 below is written independently in the test so a
 * counter change in Crypto fails loudly instead of silently
 * producing garbage plaintext under a valid MAC.
 * Plain-JVM main() checks (no JUnit in the offline toolchain).
 */
object CryptoSealedFormatTest {
    private var checks = 0
    private fun check(cond: Boolean, msg: String) {
        checks++; if (!cond) throw AssertionError("FAIL: $msg")
    }
    private fun assertArrayEquals(a: ByteArray, b: ByteArray?) =
        check(b != null && a.contentEquals(b), "byte arrays differ")
    private fun assertNull(b: ByteArray?) = check(b == null, "expected null")
    private fun assertTrue(c: Boolean) = check(c, "expected true")

    private fun hmac(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    private fun derive(ss: ByteArray, label: String): ByteArray =
        hmac(ss, "OFFCHAINCOIN-PQ-DEMO-V1|$label".toByteArray(Charsets.UTF_8))

    private fun chacha20(key: ByteArray, nonce: ByteArray, data: ByteArray,
                         initialCounter: Int): ByteArray {
        fun rot(v: Int, n: Int) = (v shl n) or (v ushr (32 - n))
        fun qr(x: IntArray, a: Int, b: Int, c: Int, d: Int) {
            x[a] += x[b]; x[d] = rot(x[d] xor x[a], 16)
            x[c] += x[d]; x[b] = rot(x[b] xor x[c], 12)
            x[a] += x[b]; x[d] = rot(x[d] xor x[a], 8)
            x[c] += x[d]; x[b] = rot(x[b] xor x[c], 7)
        }
        val out = ByteArray(data.size)
        var offset = 0
        var counter = initialCounter
        while (offset < data.size) {
            val st = IntArray(16)
            st[0] = 0x61707865; st[1] = 0x3320646e
            st[2] = 0x79622d32; st[3] = 0x6b206574
            val kb = ByteBuffer.wrap(key).order(ByteOrder.LITTLE_ENDIAN)
            for (i in 0 until 8) st[4 + i] = kb.getInt(i * 4)
            st[12] = counter++
            val nb = ByteBuffer.wrap(nonce).order(ByteOrder.LITTLE_ENDIAN)
            for (i in 0 until 3) st[13 + i] = nb.getInt(i * 4)
            val w = st.copyOf()
            repeat(10) {
                qr(w, 0, 4, 8, 12); qr(w, 1, 5, 9, 13)
                qr(w, 2, 6, 10, 14); qr(w, 3, 7, 11, 15)
                qr(w, 0, 5, 10, 15); qr(w, 1, 6, 11, 12)
                qr(w, 2, 7, 8, 13); qr(w, 3, 4, 9, 14)
            }
            val block = ByteBuffer.allocate(64).order(ByteOrder.LITTLE_ENDIAN)
            for (i in 0 until 16) block.putInt(w[i] + st[i])
            val ks = block.array()
            val n = minOf(64, data.size - offset)
            for (i in 0 until n)
                out[offset + i] = (data[offset + i].toInt() xor ks[i].toInt()).toByte()
            offset += n
        }
        return out
    }

    private fun sealWithCounter(ss: ByteArray, pt: ByteArray,
                                initialCounter: Int): ByteArray {
        val nonce = ByteArray(12) { (it * 7 + 1).toByte() }
        val ct = chacha20(derive(ss, "enc"), nonce, pt, initialCounter)
        val tag = hmac(derive(ss, "mac"), nonce + ct)
        return nonce + ct + tag
    }

    private fun appSealOpensAtCounter1() {
        val ss = ByteArray(32) { it.toByte() }
        val pt = "PK\u0003\u0004signed-package".toByteArray()
        assertArrayEquals(pt, Crypto.open(ss, sealWithCounter(ss, pt, 1)))
        assertArrayEquals(pt, Crypto.open(ss, Crypto.seal(ss, pt)))
    }

    private fun legacyCounter0SealNeedsFallback() {
        val ss = ByteArray(32) { (it * 3).toByte() }
        val pt = ByteArray(5000) { (it % 251).toByte() }
        pt[0] = 'P'.code.toByte(); pt[1] = 'K'.code.toByte()
        pt[2] = 3; pt[3] = 4
        val sealed = sealWithCounter(ss, pt, 0)
        // MAC verifies either way; counter 1 plaintext is garbage,
        // the legacy counter-0 fallback recovers the ZIP.
        val wrong = Crypto.open(ss, sealed)
        assertTrue(wrong != null && !wrong.contentEquals(pt))
        assertArrayEquals(pt, Crypto.openLegacyCounter0(ss, sealed))
    }

    private fun tamperedSealFailsMacAtBothCounters() {
        val ss = ByteArray(32) { it.toByte() }
        val sealed = sealWithCounter(ss, "hello".toByteArray(), 0)
        sealed[20] = (sealed[20].toInt() xor 1).toByte()
        assertNull(Crypto.open(ss, sealed))
        assertNull(Crypto.openLegacyCounter0(ss, sealed))
    }

    private fun diagnosticTestSealMarkerIsDistinct() {
        // Governance test-seal plaintext reaches openSignedPackage only
        // after decryptKem authentication passes; the error must say so
        // explicitly, never look like an authentication failure.
        val marker = (Wallet.DIAGNOSTIC_TEST_SEAL_MARKER +
            "\nfile 1 of 5\ndiagnostic only: no coins in this file\n")
            .toByteArray(Charsets.US_ASCII)
        val message = try {
            Wallet.openSignedPackage(marker); null
        } catch (e: IllegalArgumentException) { e.message }
        check(message == "diagnostic test seal OK: authentication " +
            "passed, no coins in this file") {
            "unexpected diagnostic marker message: $message" }
    }

    @JvmStatic
    fun main(args: Array<String>) {
        appSealOpensAtCounter1()
        legacyCounter0SealNeedsFallback()
        tamperedSealFailsMacAtBothCounters()
        diagnosticTestSealMarkerIsDistinct()
        println("ALL CRYPTO SEALED FORMAT TESTS PASSED ($checks checks)")
    }
}
