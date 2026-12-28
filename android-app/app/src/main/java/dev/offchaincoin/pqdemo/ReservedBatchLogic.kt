package dev.offchaincoin.pqdemo

/** v34 reserved-batch rendering model.
 *
 * A batch is rendered exactly once, keyed by batch id. Duplicate
 * persisted rows for the same coin in the same batch collapse to one
 * coin; distinct batches remain distinct even when their counts match.
 * The currently displayed QR batch, when present, is ordered first so
 * its preview and its single control group stay together. This is a
 * presentation-only deduplication: wallet state, receipt matching and
 * the 7-day reclaim policy are unchanged. */
object ReservedBatchLogic {
    data class Entry<T>(val batch: String, val coinId: Long, val value: T)
    data class Group<T>(val batch: String, val values: List<T>)

    fun <T> groups(entries: List<Entry<T>>, currentBatch: String? = null): List<Group<T>> {
        val byBatch = linkedMapOf<String, LinkedHashMap<Long, T>>()
        for (entry in entries) {
            val coins = byBatch.getOrPut(entry.batch) { linkedMapOf() }
            if (!coins.containsKey(entry.coinId)) coins[entry.coinId] = entry.value
        }
        val orderedBatches = byBatch.keys.sortedWith(compareBy<String> {
            if (it == currentBatch) 0 else 1
        })
        return orderedBatches.map { batch ->
            Group(batch, byBatch.getValue(batch).values.toList())
        }
    }
}
