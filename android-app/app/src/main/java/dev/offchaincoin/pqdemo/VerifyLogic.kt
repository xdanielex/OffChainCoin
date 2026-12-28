package dev.offchaincoin.pqdemo

/**
 * Classification of validator redemption failures (v23, Daniele field
 * bug 2026-12-20): a QR payment reclaimed after the recipient had
 * already scanned and verified it went to pending, Verify answered
 * KO, and the false coins stayed pending forever.
 *
 * Definitive rejection = the validator's registry proves this coin
 * can never be rotated from the seed we hold (already redeemed by
 * someone else, seed mismatch, unknown or not-valid coin). Those
 * pending coins are removed: no false coins stuck in the wallet.
 *
 * Everything else (network down, timeout, HTTP 5xx, malformed or
 * generic server error) is transient: pending coins stay pending
 * and Verify can be retried.
 */
object VerifyLogic {
    private val DEFINITIVE = Regex(
        "(seed_mismatch_or_already_redeemed|already_redeemed|seed_mismatch|" +
            "unknown_coin|coin_not_valid|invalid_coin)" +
            "(?:\\s*[:#]\\s*([0-9]+))?",
        RegexOption.IGNORE_CASE)

    /** True if [error] is a definitive registry rejection. */
    fun isDefinitive(error: String?): Boolean =
        !error.isNullOrBlank() && DEFINITIVE.containsMatchIn(error)

    /**
     * Id of the definitively rejected coin, or null if the failure is
     * transient / not attributable to one submitted coin. The node
     * redeems all-or-nothing and names the first bad coin
     * ("seed_mismatch_or_already_redeemed:<id>"), so the caller
     * removes that coin and retries the rest of the batch: good
     * coins in a mixed batch still verify in the same run. An id
     * that was not submitted is never deleted. A definitive error
     * without an id is only attributed when a single coin was
     * submitted.
     */
    fun rejectedCoinId(error: String?, submittedIds: List<Long>): Long? {
        if (error.isNullOrBlank() || submittedIds.isEmpty()) return null
        val m = DEFINITIVE.find(error) ?: return null
        val id = m.groupValues.getOrNull(2)?.toLongOrNull()
        return when {
            id != null -> id.takeIf { it in submittedIds }
            submittedIds.size == 1 -> submittedIds[0]
            else -> null
        }
    }
}
