package dev.offchaincoin.pqdemo

/** v42 hardware state anchor: alias codec, startup decision table
 *  (rollback / tamper / crash recovery / migration / other phone),
 *  and canonical-state hash sensitivity. Android Keystore itself is
 *  exercised on real phones; everything decidable without it is
 *  proven here. */
object StateAnchorTest {
    @JvmStatic fun main(args: Array<String>) {
        var n = 0
        fun check(cond: Boolean, msg: String) {
            n++; if (!cond) throw AssertionError(msg)
        }
        fun hashOf(body: String) = Crypto.sha512Hex(
            ("OCCPQ-STATE-ANCHOR/1\n" + body + "\n--external--\nx")
                .toByteArray())
        val seedA = "aa".repeat(32); val seedB = "bb".repeat(32)
        fun body(valid: List<Coin> = listOf(Coin(1, seedA), Coin(2, seedB)),
                 pending: List<PendingCoin> = emptyList(),
                 reserved: Set<Long> = emptySet(),
                 qrOut: List<QrOutCoin> = emptyList(),
                 receipts: Map<String, Pair<Int, String>> = emptyMap(),
                 mayReach: Boolean = false) = WalletCanonical.body(
            valid, pending, reserved, qrOut, emptyList(), "", mayReach,
            "", receipts, null, null, null, 0, "", "", "", 0, -1, -1,
            emptyMap())

        // Canonical form: order-independent, marker present.
        val b1 = body()
        check(b1.startsWith("stateanchor=1\n"), "anchor marker first line")
        check(body(valid = listOf(Coin(2, seedB), Coin(1, seedA))) == b1,
            "coin order does not change canonical body")
        // Single-field tamper sensitivity: every mutation class the
        // anchor must catch changes the hash.
        val h1 = hashOf(b1)
        check(hashOf(body(valid = listOf(Coin(1, seedA)))) != h1,
            "coin removed (spent) changes hash")
        check(hashOf(body(valid = listOf(Coin(1, seedB), Coin(2, seedB)))) != h1,
            "seed swapped changes hash")
        check(hashOf(body(pending = listOf(
            PendingCoin(3, seedA, seedB, "cc".repeat(64))))) != h1,
            "pending coin changes hash")
        check(hashOf(body(reserved = setOf(1L))) != h1,
            "BT reservation changes hash")
        check(hashOf(body(qrOut = listOf(
            QrOutCoin("batch-1234", Coin(9, seedA))))) != h1,
            "QR reservation changes hash")
        check(hashOf(body(receipts = mapOf("t1" to (1 to "dd".repeat(64))))) != h1,
            "receipt changes hash")
        check(hashOf(body(mayReach = true)) != h1,
            "may-have-reached-peer changes hash")

        // Alias codec round trip and rejection of non-canonical forms.
        val alias = StateAnchorLogic.aliasOf(42, h1)
        val parsed = StateAnchorLogic.parseAlias(alias)
        check(parsed != null && parsed.counter == 42L &&
            parsed.hashHex == h1, "alias round trip")
        check(StateAnchorLogic.parseAlias("occ-attest-key") == null,
            "foreign alias ignored")
        check(StateAnchorLogic.parseAlias(
            StateAnchorLogic.ALIAS_PREFIX + "0-AAAA") == null,
            "counter zero rejected")
        check(StateAnchorLogic.parseAlias(alias + "A") == null,
            "overlong digest rejected")

        val h2 = hashOf(body(valid = listOf(Coin(1, seedA))))
        val a1 = StateAnchorLogic.Anchor(7, h1)
        val a2 = StateAnchorLogic.Anchor(8, h2)

        // Normal startup: database matches the only anchor.
        var d = StateAnchorLogic.decide(listOf(a1), h1, true)
        check(d is StateAnchorLogic.Decision.Ok && d.counter == 7L &&
            d.deleteAliases.isEmpty(), "matching anchor ok")
        // THE Daniele scenario: backup DB, spend (anchor advances to
        // a2, a1 deleted), restore old DB -> no anchor matches.
        d = StateAnchorLogic.decide(listOf(a2), h1, true)
        check(d is StateAnchorLogic.Decision.Tamper,
            "rolled-back database rejected")
        // Tampered database (one field edited, sha512 line fixed by
        // the attacker) still matches no anchor.
        d = StateAnchorLogic.decide(listOf(a1), h2, true)
        check(d is StateAnchorLogic.Decision.Tamper,
            "tampered database rejected")
        // Crash after anchor creation, before DB commit: two anchors,
        // DB at old hash -> recover old, delete pending.
        d = StateAnchorLogic.decide(listOf(a1, a2), h1, true)
        check(d is StateAnchorLogic.Decision.Ok && d.counter == 7L &&
            d.deleteAliases == listOf(a2.alias),
            "crash before commit recovers old state")
        // Crash after DB commit, before old-anchor deletion.
        d = StateAnchorLogic.decide(listOf(a1, a2), h2, true)
        check(d is StateAnchorLogic.Decision.Ok && d.counter == 8L &&
            d.deleteAliases == listOf(a1.alias),
            "crash after commit recovers new state")
        // Rollback to a state older than both anchors: rejected even
        // in the two-anchor window.
        val h0 = hashOf(body(valid = emptyList()))
        d = StateAnchorLogic.decide(listOf(a1, a2), h0, true)
        check(d is StateAnchorLogic.Decision.Tamper,
            "older-than-both rollback rejected")
        // Duplicate counter (forked anchor) is tampering.
        d = StateAnchorLogic.decide(
            listOf(a1, StateAnchorLogic.Anchor(7, h2)), h1, true)
        check(d is StateAnchorLogic.Decision.Tamper,
            "duplicate counter rejected")
        // v41 migration: no anchor, pre-anchor format -> migrate
        // (trust-on-first-use, declared).
        d = StateAnchorLogic.decide(emptyList(), h1, false)
        check(d is StateAnchorLogic.Decision.Migrate, "v41 state migrates")
        // Anchored database on another phone / anchor deleted: the
        // TEE anchor key cannot be copied, so no anchor exists and
        // the restored database is blocked, never silently re-anchored.
        d = StateAnchorLogic.decide(emptyList(), h1, true)
        check(d is StateAnchorLogic.Decision.Tamper,
            "anchored DB without TEE anchor blocked (other phone)")
        // Counter monotonicity across a mutation chain: each save
        // creates counter+1 and deletes the previous, so only the
        // newest state ever verifies.
        var anchors = listOf(StateAnchorLogic.Anchor(1, h1))
        val chain = listOf(h2, h0, h1)
        for ((i, h) in chain.withIndex()) {
            val next = StateAnchorLogic.Anchor(2L + i, h)
            anchors = listOf(next) // old deleted by completed save
            check(StateAnchorLogic.decide(anchors, h, true)
                is StateAnchorLogic.Decision.Ok,
                "chain step ${i + 2} verifies")
            check(StateAnchorLogic.decide(anchors, h1, true)
                is StateAnchorLogic.Decision.Tamper || h == h1,
                "chain step ${i + 2} rejects the original state")
        }
        println("StateAnchorTest: all $n checks passed")
    }
}
