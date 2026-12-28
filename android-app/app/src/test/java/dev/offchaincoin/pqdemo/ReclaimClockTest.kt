package dev.offchaincoin.pqdemo

/** v38 reclaim clock: wall-clock jumps never unlock; monotonic
 *  accumulation and pre-creation trusted server anchor do. */
object ReclaimClockTest {
    @JvmStatic fun main(args: Array<String>) {
        var n = 0
        fun check(cond: Boolean, msg: String) {
            n++; if (!cond) throw AssertionError(msg)
        }
        val day = 24L * 60 * 60 * 1000
        // Wall clock advanced 30 days, monotonic only 1 hour: blocked.
        val a = ReclaimClockLogic.Anchors()
        ReclaimClockLogic.observe(a, 1_000_000, 5, 1_700_000_000)
        ReclaimClockLogic.observe(a, 1_000_000 + 3_600_000, 5,
            1_700_000_000 + 30 * 24 * 3600)
        check(!ReclaimClockLogic.allowed(a), "wall jump must not unlock")
        check(a.accumulatedMs == 3_600_000L, "monotonic delta credited")
        // 7 monotonic days: allowed.
        ReclaimClockLogic.observe(a, 1_000_000 + 7 * day, 5, 1_700_000_000)
        check(ReclaimClockLogic.allowed(a), "7 monotonic days unlock")
        // Reboot: powered-off interval not credited.
        val b = ReclaimClockLogic.Anchors()
        ReclaimClockLogic.observe(b, 6 * day, 5, 1_700_000_000)
        ReclaimClockLogic.observe(b, 6 * day + 3_600_000, 5, 1_700_003_600)
        ReclaimClockLogic.observe(b, 60_000, 6, 1_700_000_000 + 30 * 24 * 3600)
        check(b.accumulatedMs == 3_600_000L, "reboot interval not credited")
        check(!ReclaimClockLogic.allowed(b), "reboot+wall jump blocked")
        ReclaimClockLogic.observe(b, 60_000 + 7 * day, 6, 1_700_000_000)
        check(ReclaimClockLogic.allowed(b), "accumulation across boots unlocks")
        // Trusted anchor before creation + later signed time: allowed.
        val c = ReclaimClockLogic.Anchors(createdTrustedAtSec = 1_700_000_000)
        ReclaimClockLogic.observe(c, 0, 1, 1_700_000_000)
        check(!ReclaimClockLogic.allowed(c, 1_700_000_000 + 6 * 24 * 3600),
            "trusted 6 days blocked")
        check(ReclaimClockLogic.allowed(c, 1_700_000_000 + 7 * 24 * 3600),
            "trusted 7 days unlock")
        // No pre-creation anchor: later server time cannot unlock
        // (wall clock may have been set back at creation).
        val d = ReclaimClockLogic.Anchors()
        ReclaimClockLogic.observe(d, 0, 1, 1_600_000_000)
        check(!ReclaimClockLogic.allowed(d, 1_800_000_000),
            "post-creation server time alone blocked")
        // Rollback diagnostics recorded, no credit change.
        val e = ReclaimClockLogic.Anchors()
        ReclaimClockLogic.observe(e, 1000, 1, 1_700_000_000)
        ReclaimClockLogic.observe(e, 2000, 1, 1_600_000_000)
        check(e.accumulatedMs == 1000L && e.lastWallSec == 1_600_000_000L,
            "rollback recorded, monotonic only")
        // v39 regression: /time signed core must byte-match node
        // canon (sorted keys, esito included) or Verify stalls.
        check(Online.timeCore("abc", 1700000000, "PK") ==
            "{\"esito\":\"OK\",\"node\":\"abc\"," +
            "\"server_time\":1700000000,\"sign_pk\":\"PK\"}",
            "time core canon")
        println("ReclaimClockTest: $n checks passed")
    }
}
