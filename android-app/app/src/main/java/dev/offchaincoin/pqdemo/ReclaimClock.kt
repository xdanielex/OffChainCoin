package dev.offchaincoin.pqdemo

/**
 * v38 reclaim clock (2026-12-25, Daniele): the 7-day reclaim delay
 * must not be bypassable by advancing the device wall clock.
 *
 * Wall-clock time alone NEVER unlocks reclaim. Elapsed real time is
 * proven two ways, either is sufficient:
 *  1. Monotonic accumulation: Android elapsedRealtime deltas observed
 *     while the app runs, persisted in the wallet. Same-boot deltas
 *     are exact; a reboot credits only uptime observed after it
 *     (powered-off time is unprovable offline, so it is not credited:
 *     conservative, never early).
 *  2. Trusted server time: a PQ-signed validator timestamp obtained
 *     BEFORE the batch was created anchors its real creation time;
 *     a later signed timestamp (or the same anchor extrapolated by
 *     monotonic accumulation) proves 7 real days. A server timestamp
 *     first obtained after creation cannot unlock, because the wall
 *     clock may have been set back at creation time.
 */
object ReclaimClockLogic {
    const val DELAY_MS = 7L * 24 * 60 * 60 * 1000

    /** Persisted per-batch clock anchors. */
    data class Anchors(
        var accumulatedMs: Long = 0,
        var lastElapsedMs: Long = -1,
        var lastBootCount: Int = -1,
        var createdTrustedAtSec: Long = 0,
        var lastWallSec: Long = 0)

    /**
     * Observe the clocks; returns true if anchors changed (persist).
     * [elapsedMs] is SystemClock.elapsedRealtime, [bootCount] is
     * Settings.Global.BOOT_COUNT (-1 if unavailable), [wallSec] is
     * untrusted wall time, recorded only for rollback diagnostics.
     */
    fun observe(a: Anchors, elapsedMs: Long, bootCount: Int,
                wallSec: Long): Boolean {
        var changed = false
        if (a.lastElapsedMs < 0) {
            a.lastElapsedMs = elapsedMs; a.lastBootCount = bootCount
            changed = true
        } else if (bootCount >= 0 && a.lastBootCount >= 0 &&
            bootCount != a.lastBootCount) {
            // Reboot: elapsedRealtime restarted. Credit nothing for
            // the powered-off interval; restart the anchor.
            a.lastElapsedMs = elapsedMs; a.lastBootCount = bootCount
            changed = true
        } else if (elapsedMs >= a.lastElapsedMs) {
            val delta = elapsedMs - a.lastElapsedMs
            if (delta > 0) { a.accumulatedMs += delta; changed = true }
            a.lastElapsedMs = elapsedMs
            if (a.lastBootCount < 0 && bootCount >= 0) {
                a.lastBootCount = bootCount; changed = true
            }
        } else {
            // elapsedRealtime went backwards without a boot-count
            // change (boot count unavailable): treat as reboot,
            // credit nothing.
            a.lastElapsedMs = elapsedMs; changed = true
        }
        if (wallSec != a.lastWallSec) { a.lastWallSec = wallSec; changed = true }
        return changed
    }

    /**
     * Is reclaim allowed? [trustedNowSec] is a signed server time
     * obtained now (0 if offline/unavailable). Wall time is not an
     * input on purpose.
     */
    fun allowed(a: Anchors, trustedNowSec: Long = 0): Boolean {
        if (a.accumulatedMs >= DELAY_MS) return true
        if (a.createdTrustedAtSec > 0 && trustedNowSec > 0 &&
            trustedNowSec >= a.createdTrustedAtSec + DELAY_MS / 1000)
            return true
        return false
    }

    /** Remaining monotonic milliseconds (for UI wording). */
    fun remainingMs(a: Anchors): Long =
        maxOf(0L, DELAY_MS - a.accumulatedMs)
}
