package dev.offchaincoin.pqdemo

/** Signed delivery receipt logic tests with deterministic fake signer:
 *  native PQ sign/verify is exercised by app/device tests; here the
 *  canonical binding, parsing, matching and reclaim delay are checked. */
object DeliveryReceiptTest {
    @JvmStatic fun main(args: Array<String>) {
        var checks = 0
        fun check(cond: Boolean, msg: String) { check(cond) { msg }; checks++ }
        fun fails(block: () -> Unit): Boolean =
            try { block(); false } catch (_: Exception) { true }

        val signPk = ByteArray(2080) { (it % 251).toByte() }
        val identityFp = Crypto.fingerprint(signPk)
        val paymentFp = "aa67ad6c92270442"
        val batch = "123e4567-e89b-12d3-a456-426614174000"
        val pkgHash = Crypto.sha512Hex("signed-package".toByteArray())
        val created = 1_800_000_000L
        fun fakeSign(msg: ByteArray): ByteArray =
            Crypto.sha512(msg + signPk) + Crypto.sha512(signPk + msg)
        fun fakeVerify(pk: ByteArray, msg: ByteArray, sig: ByteArray): Boolean =
            sig.contentEquals(Crypto.sha512(msg + pk) + Crypto.sha512(pk + msg))

        val receipt = DeliveryReceiptLogic.create(batch, "file", pkgHash,
            listOf(9, 3, 7), paymentFp, identityFp, created + 60, signPk,
            ::fakeSign)
        check(receipt.coinIds == listOf(3L, 7L, 9L), "ids sorted")
        val encoded = DeliveryReceiptLogic.encode(receipt)
        val text = String(encoded)
        check(!text.contains("seed"), "receipt contains no seeds")
        val parsed = DeliveryReceiptLogic.parse(encoded)
        DeliveryReceiptLogic.verifySignature(parsed, ::fakeVerify)
        check(parsed.batch == batch && parsed.count == 3, "roundtrip")
        DeliveryReceiptLogic.validateAgainst(parsed, "file", listOf(7, 9, 3),
            pkgHash, paymentFp, created, created + 120)
        checks++

        // Tamper / mismatch cases must fail closed.
        val tampered = String(encoded).replace("\"count\":3", "\"count\":4")
        check(fails { DeliveryReceiptLogic.parse(tampered.toByteArray()) },
            "count tamper rejected")
        val badSig = parsed.copy(signature = parsed.signature.clone()
            .also { it[0] = (it[0] + 1).toByte() })
        check(fails { DeliveryReceiptLogic.verifySignature(badSig, ::fakeVerify) },
            "signature tamper rejected")
        check(fails { DeliveryReceiptLogic.validateAgainst(parsed, "qr",
            listOf(3, 7, 9), pkgHash, paymentFp, created, created + 120) },
            "kind mismatch rejected")
        check(fails { DeliveryReceiptLogic.validateAgainst(parsed, "file",
            listOf(3, 7, 10), pkgHash, paymentFp, created, created + 120) },
            "coin id mismatch rejected")
        check(fails { DeliveryReceiptLogic.validateAgainst(parsed, "file",
            listOf(3, 7, 9), Crypto.sha512Hex("other".toByteArray()),
            paymentFp, created, created + 120) }, "package hash mismatch")
        check(fails { DeliveryReceiptLogic.validateAgainst(parsed, "file",
            listOf(3, 7, 9), pkgHash, "70822522be9cfb64",
            created, created + 120) }, "recipient payment mismatch")
        check(fails { DeliveryReceiptLogic.validateAgainst(parsed, "file",
            listOf(3, 7, 9), pkgHash, paymentFp, created,
            created - 2 * 24 * 3600) }, "future timestamp rejected")

        // Legacy pre-v33 batch: empty package/recipient expectations
        // still bind exact batch kind + coin ids.
        DeliveryReceiptLogic.validateAgainst(parsed, "file", listOf(3, 7, 9),
            "", "", 0, created + 120); checks++

        // Conservative reclaim delay: exactly 7 days.
        check(!DeliveryReceiptLogic.reclaimAllowed(created,
            created + DeliveryReceiptLogic.RECLAIM_DELAY_SECONDS - 1),
            "reclaim blocked before 7 days")
        check(DeliveryReceiptLogic.reclaimAllowed(created,
            created + DeliveryReceiptLogic.RECLAIM_DELAY_SECONDS),
            "reclaim allowed at 7 days")

        println("DeliveryReceipt checks passed: $checks")
    }
}
