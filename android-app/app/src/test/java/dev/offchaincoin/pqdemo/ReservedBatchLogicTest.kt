package dev.offchaincoin.pqdemo

/** Plain-JVM checks for v34 duplicate reserved-batch rendering. */
object ReservedBatchLogicTest {
    @JvmStatic fun main(args: Array<String>) {
        var checks = 0
        fun check(cond: Boolean, msg: String) { check(cond) { msg }; checks++ }
        fun e(batch: String, id: Long) =
            ReservedBatchLogic.Entry(batch, id, id)

        // Screenshot regression: the same 1-coin batch must render once,
        // even if duplicate rows reached the UI model.
        val duplicate = ReservedBatchLogic.groups(
            listOf(e("batch-a", 1), e("batch-a", 1)), currentBatch = "batch-a")
        check(duplicate.size == 1, "same batch rendered once")
        check(duplicate.single().values == listOf(1L), "duplicate coin collapsed")

        // Distinct batches with equal counts are legitimate and remain
        // separate; current QR batch is first, next to its preview.
        val distinct = ReservedBatchLogic.groups(
            listOf(e("old", 2), e("current", 3), e("old", 2), e("current", 3)),
            currentBatch = "current")
        check(distinct.map { it.batch } == listOf("current", "old"),
            "current batch first, distinct batches preserved")
        check(distinct.all { it.values.size == 1 }, "each distinct batch one coin")

        val multi = ReservedBatchLogic.groups(
            listOf(e("a", 1), e("a", 2), e("a", 1), e("b", 3)))
        check(multi.map { it.values } == listOf(listOf(1L, 2L), listOf(3L)),
            "multi-coin batch deduplicated by coin id")
        check(ReservedBatchLogic.groups<Long>(emptyList()).isEmpty(), "empty stays empty")

        println("ReservedBatchLogic checks passed: $checks")
    }
}
