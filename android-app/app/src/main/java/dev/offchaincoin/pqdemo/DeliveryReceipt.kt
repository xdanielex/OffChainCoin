package dev.offchaincoin.pqdemo

import java.util.Base64

/**
 * v33 signed delivery receipt for offline file/QR payments.
 *
 * Threat: recipient accepts a coin file/QR offline; sender reclaims
 * the reserved batch and Verify-rotates first, so recipient's later
 * Verify is rejected. A receipt returned to sender confirms delivery
 * and removes the batch, making reclaim impossible in the sender app.
 * It cannot undo a reclaim already done before the receipt returns:
 * reclaim is therefore delayed (see RECLAIM_DELAY_SECONDS) and the
 * payment is final only after recipient Verify succeeds or sender
 * confirms this receipt.
 *
 * Receipt contains no seeds. It binds batch, kind, signed-package /
 * QR-payload hash, exact coin ids, recipient payment fingerprint,
 * recipient PQ identity fingerprint/public key and timestamp. The
 * payment key is a KEM key and cannot sign, so the recipient PQ
 * identity signs; for sealed exports sender also checks the payment
 * fingerprint equals the intended recipient.
 */
object DeliveryReceiptLogic {
    const val FORMAT = "OCCPQ-DELIVERY-RECEIPT/1"
    const val RECLAIM_DELAY_SECONDS = 7L * 24 * 60 * 60
    const val MAX_CLOCK_SKEW_SECONDS = 24L * 60 * 60

    data class Receipt(
        val batch: String,
        val kind: String,
        val packageHash: String,
        val coinIds: List<Long>,
        val recipientPaymentFingerprint: String,
        val recipientIdentityFingerprint: String,
        val timestamp: Long,
        val signPk: ByteArray,
        val signature: ByteArray
    ) {
        val count: Int get() = coinIds.size
        val coinIdsHash: String get() = idsHash(coinIds)
    }

    fun idsHash(ids: List<Long>): String =
        Crypto.sha512Hex(ids.sorted().joinToString(",").toByteArray(Charsets.US_ASCII))

    fun reclaimNotBefore(createdAt: Long): Long = createdAt + RECLAIM_DELAY_SECONDS
    fun reclaimAllowed(createdAt: Long, now: Long): Boolean =
        now >= reclaimNotBefore(createdAt)

    private fun validateFields(batch: String, kind: String, packageHash: String,
                               ids: List<Long>, paymentFp: String,
                               identityFp: String, timestamp: Long) {
        require(batch.matches(Regex("[A-Za-z0-9-]{8,64}"))) { "invalid receipt batch" }
        require(kind in setOf("file", "qr")) { "invalid receipt kind" }
        require(packageHash.matches(Regex("[0-9a-f]{128}"))) { "invalid package hash" }
        require(ids.isNotEmpty() && ids.size <= 50_000 && ids.all { it > 0 } &&
            ids.toSet().size == ids.size) { "invalid receipt coin ids" }
        require(paymentFp.matches(Regex("[0-9a-f]{16}"))) {
            "invalid recipient payment fingerprint" }
        require(identityFp.matches(Regex("[0-9a-f]{16}"))) {
            "invalid recipient identity fingerprint" }
        require(timestamp > 0) { "invalid receipt timestamp" }
    }

    fun canonical(batch: String, kind: String, packageHash: String,
                  ids: List<Long>, paymentFp: String, identityFp: String,
                  timestamp: Long): ByteArray {
        val sorted = ids.sorted()
        validateFields(batch, kind, packageHash, sorted, paymentFp, identityFp, timestamp)
        return ("$FORMAT|$batch|$kind|$packageHash|${idsHash(sorted)}|" +
            "${sorted.size}|${sorted.joinToString(",")}|$paymentFp|$identityFp|$timestamp")
            .toByteArray(Charsets.US_ASCII)
    }

    fun create(batch: String, kind: String, packageHash: String,
               ids: List<Long>, paymentFp: String, identityFp: String,
               timestamp: Long, signPk: ByteArray,
               signer: (ByteArray) -> ByteArray): Receipt {
        require(Crypto.fingerprint(signPk) == identityFp) {
            "receipt identity fingerprint mismatch" }
        val sorted = ids.sorted()
        val sig = signer(canonical(batch, kind, packageHash, sorted,
            paymentFp, identityFp, timestamp))
        return Receipt(batch, kind, packageHash, sorted, paymentFp,
            identityFp, timestamp, signPk.copyOf(), sig.copyOf())
    }

    private fun b64(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    private fun unb64(text: String): ByteArray =
        Base64.getUrlDecoder().decode(text)

    fun encode(receipt: Receipt): ByteArray {
        validateFields(receipt.batch, receipt.kind, receipt.packageHash,
            receipt.coinIds, receipt.recipientPaymentFingerprint,
            receipt.recipientIdentityFingerprint, receipt.timestamp)
        val json = "{" +
            "\"format\":\"$FORMAT\"," +
            "\"batch\":\"${receipt.batch}\"," +
            "\"kind\":\"${receipt.kind}\"," +
            "\"package_sha512\":\"${receipt.packageHash}\"," +
            "\"coin_ids_sha512\":\"${receipt.coinIdsHash}\"," +
            "\"count\":${receipt.count}," +
            "\"coin_ids\":[${receipt.coinIds.sorted().joinToString(",")}]," +
            "\"recipient_payment_fingerprint\":\"${receipt.recipientPaymentFingerprint}\"," +
            "\"recipient_identity_fingerprint\":\"${receipt.recipientIdentityFingerprint}\"," +
            "\"timestamp\":${receipt.timestamp}," +
            "\"sign_pk_b64url\":\"${b64(receipt.signPk)}\"," +
            "\"signature_b64url\":\"${b64(receipt.signature)}\"" +
            "}\n"
        return json.toByteArray(Charsets.UTF_8)
    }

    fun parse(bytes: ByteArray): Receipt {
        require(bytes.isNotEmpty() && bytes.size <= 2_000_000) {
            "invalid delivery receipt size" }
        val text = String(bytes, Charsets.UTF_8).trim()
        fun str(key: String): String {
            val m = Regex("\"$key\"\\s*:\\s*\"([^\"]*)\"").find(text)
                ?: throw IllegalArgumentException("receipt missing $key")
            return m.groupValues[1]
        }
        fun num(key: String): Long {
            val m = Regex("\"$key\"\\s*:\\s*([0-9]+)").find(text)
                ?: throw IllegalArgumentException("receipt missing $key")
            return m.groupValues[1].toLong()
        }
        require(str("format") == FORMAT) { "unsupported delivery receipt" }
        val idsText = Regex("\"coin_ids\"\\s*:\\s*\\[([0-9,\\s]*)\\]")
            .find(text)?.groupValues?.get(1)
            ?: throw IllegalArgumentException("receipt missing coin_ids")
        val ids = idsText.split(",").map { it.trim() }
            .filter { it.isNotEmpty() }.map { it.toLong() }
        val receipt = Receipt(
            batch = str("batch"), kind = str("kind"),
            packageHash = str("package_sha512"), coinIds = ids.sorted(),
            recipientPaymentFingerprint = str("recipient_payment_fingerprint"),
            recipientIdentityFingerprint = str("recipient_identity_fingerprint"),
            timestamp = num("timestamp"),
            signPk = unb64(str("sign_pk_b64url")),
            signature = unb64(str("signature_b64url")))
        validateFields(receipt.batch, receipt.kind, receipt.packageHash,
            receipt.coinIds, receipt.recipientPaymentFingerprint,
            receipt.recipientIdentityFingerprint, receipt.timestamp)
        require(num("count") == receipt.count.toLong()) { "receipt count mismatch" }
        require(str("coin_ids_sha512") == receipt.coinIdsHash) {
            "receipt coin ids hash mismatch" }
        require(Crypto.fingerprint(receipt.signPk) ==
            receipt.recipientIdentityFingerprint) {
            "receipt identity fingerprint mismatch" }
        return receipt
    }

    fun verifySignature(receipt: Receipt,
                        verifier: (ByteArray, ByteArray, ByteArray) -> Boolean) {
        val msg = canonical(receipt.batch, receipt.kind, receipt.packageHash,
            receipt.coinIds, receipt.recipientPaymentFingerprint,
            receipt.recipientIdentityFingerprint, receipt.timestamp)
        require(verifier(receipt.signPk, msg, receipt.signature)) {
            "invalid delivery receipt signature" }
    }

    /**
     * Match a verified receipt to a sender reserved batch. Empty
     * expected package hash / recipient fingerprint are legacy batches
     * created before v33: exact batch + coin ids still bind delivery.
     */
    fun validateAgainst(receipt: Receipt, expectedKind: String,
                        expectedCoinIds: List<Long>,
                        expectedPackageHash: String,
                        expectedRecipientPaymentFingerprint: String,
                        batchCreatedAt: Long, now: Long) {
        require(receipt.kind == expectedKind) { "receipt kind mismatch" }
        require(receipt.coinIds.sorted() == expectedCoinIds.sorted()) {
            "receipt coin ids do not match reserved batch" }
        if (expectedPackageHash.isNotEmpty())
            require(receipt.packageHash == expectedPackageHash) {
                "receipt package hash mismatch" }
        if (expectedRecipientPaymentFingerprint.isNotEmpty())
            require(receipt.recipientPaymentFingerprint ==
                expectedRecipientPaymentFingerprint) {
                "receipt recipient payment fingerprint mismatch" }
        require(receipt.timestamp <= now + MAX_CLOCK_SKEW_SECONDS) {
            "receipt timestamp is in the future" }
        if (batchCreatedAt > 0)
            require(receipt.timestamp >= batchCreatedAt - MAX_CLOCK_SKEW_SECONDS) {
                "receipt predates export batch" }
    }
}
