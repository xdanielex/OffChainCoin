package dev.offchaincoin.pqdemo

import java.security.SecureRandom

/**
 * Plain-JVM checks for the v27 quorum pure logic (no JUnit in the
 * offline toolchain cache): run main() and any failure throws.
 * Compile together with Crypto.kt, VerifyLogic.kt, QuorumLogic.kt.
 */
fun main() {
    var checks = 0
    fun check(cond: Boolean, msg: String) {
        checks++; if (!cond) throw AssertionError("FAIL: $msg")
    }
    fun checkThrows(msg: String, block: () -> Unit) {
        checks++
        try { block() } catch (e: Exception) { return }
        throw AssertionError("FAIL (no throw): $msg")
    }

    // Quorum size: all when N<=3, strict majority above.
    check(QuorumLogic.quorumSize(1) == 1, "N=1 quorum 1")
    check(QuorumLogic.quorumSize(2) == 2, "N=2 quorum 2")
    check(QuorumLogic.quorumSize(3) == 3, "N=3 quorum 3")
    check(QuorumLogic.quorumSize(4) == 3, "N=4 quorum 3")
    check(QuorumLogic.quorumSize(5) == 3, "N=5 quorum 3")
    check(QuorumLogic.quorumSize(6) == 4, "N=6 quorum 4")
    check(QuorumLogic.quorumSize(7) == 4, "N=7 quorum 4")
    checkThrows("N=0 rejected") { QuorumLogic.quorumSize(0) }

    fun validator(i: Int) = QuorumLogic.Validator(
        "node$i", "https://node$i.example.com", "fp%08d".format(i),
        "s".repeat(64), "k".repeat(64))

    // Selection: all for N<=3; distinct majority members above.
    val three = (1..3).map { validator(it) }
    check(QuorumLogic.selectQuorum(three).toSet() == three.toSet(), "N=3 selects all")
    val seven = (1..7).map { validator(it) }
    repeat(50) {
        val q = QuorumLogic.selectQuorum(seven, SecureRandom())
        check(q.size == 4 && q.distinct().size == 4 && q.all { it in seven },
            "N=7 selects 4 distinct members")
    }

    // Validator list validation + dedupe.
    check(QuorumLogic.validateValidators(three + three[0]).size == 3,
        "exact duplicate deduped")
    checkThrows("same fingerprint, two urls") {
        QuorumLogic.validateValidators(
            listOf(three[0], three[0].copy(url = "https://other.example.com"))) }
    checkThrows("same url, two fingerprints") {
        QuorumLogic.validateValidators(
            listOf(three[0], three[1].copy(url = three[0].url))) }
    checkThrows("bad fingerprint") {
        QuorumLogic.validateValidators(listOf(three[0].copy(fingerprint = "a b"))) }
    checkThrows("url with path") {
        QuorumLogic.validateValidators(
            listOf(three[0].copy(url = "https://node1.example.com/x"))) }
    checkThrows("missing kem_pk") {
        QuorumLogic.validateValidators(listOf(three[0].copy(kemPk = ""))) }
    checkThrows("empty list") { QuorumLogic.validateValidators(emptyList()) }

    // Canonical payload: sorted by id (numeric, not lexicographic).
    val a = "a".repeat(64); val b = "b".repeat(128)
    val c = "c".repeat(64); val d = "d".repeat(128)
    val coins = listOf(Triple(10L, c, d), Triple(2L, a, b))
    val payload = QuorumLogic.canonicalPayload(coins)
    check(payload == "2//$a//$b\n10//$c//$d", "canonical payload sorted, no trailing NL")
    checkThrows("duplicate coin id") {
        QuorumLogic.canonicalPayload(listOf(Triple(2L, a, b), Triple(2L, c, d))) }

    // Canonical hash + payload digest: independent vectors (Python hashlib).
    val rid = "11111111-2222-3333-4444-555555555555"
    check(QuorumLogic.canonicalHash(rid, listOf("fpB", "fpA"), payload) ==
        "00d0fa4a2318ebe67c598b71e4a9b2173b80e50a3b5e0866d0f790032d0ec44" +
        "dc3b92c07e713b4bf292064b635ea9270edc8b241bbbdfd809c6a445dc1aa0b1e",
        "canonical hash vector, participants sorted")
    check(QuorumLogic.payloadDigest(payload) ==
        "cefb37dbdee9c15b1f0a711c9c4e3460fb83279204f79364fd9837992854d9808cf" +
        "4e78c4ac10749f04da18212f42be9fe355f3dc13eb5aa21b1288801eb9894",
        "payload digest vector")

    // Attempt: creation, wallet-line round trip, matching rules.
    val participants = listOf(
        QuorumLogic.Participant("fpBBBBBB02", "https://b.example.com"),
        QuorumLogic.Participant("fpAAAAAA01", "https://a.example.com"))
    val attempt = QuorumLogic.newAttempt(participants, coins, rid)
    check(attempt.coinIds == listOf(2L, 10L), "attempt coin ids sorted")
    check(QuorumLogic.decodeAttempt(QuorumLogic.encodeAttempt(attempt)) == attempt,
        "attempt wallet line round trip")
    checkThrows("malformed attempt line") {
        QuorumLogic.decodeAttempt("quorumattempt=garbage") }
    check(QuorumLogic.attemptMatches(attempt, coins), "attempt matches its coins")
    check(QuorumLogic.attemptMatches(attempt, coins + Triple(99L, a, b)),
        "extra pending coin does not invalidate attempt subset")
    check(!QuorumLogic.attemptMatches(attempt, coins.drop(1)),
        "removed attempt coin makes attempt stale")
    check(!QuorumLogic.attemptMatches(attempt,
        listOf(Triple(10L, c, d), Triple(2L, c, b))),
        "changed seed makes attempt stale")

    // Receipt validation: exact echo required.
    check(QuorumLogic.receiptMatches("OK", rid, attempt.canonicalHash,
        listOf("fpAAAAAA01", "fpBBBBBB02"), listOf(10L, 2L), attempt), "exact receipt accepted")
    check(!QuorumLogic.receiptMatches("KO", rid, attempt.canonicalHash,
        listOf("fpAAAAAA01", "fpBBBBBB02"), listOf(2L, 10L), attempt), "KO receipt rejected")
    check(!QuorumLogic.receiptMatches("OK", "other", attempt.canonicalHash,
        listOf("fpAAAAAA01", "fpBBBBBB02"), listOf(2L, 10L), attempt), "wrong request_id rejected")
    check(!QuorumLogic.receiptMatches("OK", rid, "0".repeat(128),
        listOf("fpAAAAAA01", "fpBBBBBB02"), listOf(2L, 10L), attempt), "wrong hash rejected")
    check(!QuorumLogic.receiptMatches("OK", rid, attempt.canonicalHash,
        listOf("fpAAAAAA01"), listOf(2L, 10L), attempt), "participant subset rejected")
    check(!QuorumLogic.receiptMatches("OK", rid, attempt.canonicalHash,
        listOf("fpAAAAAA01", "fpBBBBBB02"), listOf(2L), attempt), "coin subset rejected")
    check(!QuorumLogic.receiptMatches("OK", rid, attempt.canonicalHash,
        null, listOf(2L, 10L), attempt), "missing participants rejected")
    check(!QuorumLogic.receiptMatches("OK", rid, attempt.canonicalHash,
        listOf("fpAAAAAA01", "fpBBBBBB02"), null, attempt), "missing coin_ids rejected")

    // Definitive vs transient classification (v23 semantics kept).
    check(VerifyLogic.rejectedCoinId("unknown_coin:10", listOf(2L, 10L)) == 10L,
        "unknown_coin definitive")
    check(VerifyLogic.rejectedCoinId("coin_not_valid:2", listOf(2L, 10L)) == 2L,
        "coin_not_valid definitive")
    check(VerifyLogic.rejectedCoinId(
        "seed_mismatch_or_already_redeemed:10", listOf(2L, 10L)) == 10L,
        "seed mismatch definitive")
    check(VerifyLogic.rejectedCoinId("commit_incomplete", listOf(2L, 10L)) == null,
        "commit_incomplete transient")
    check(VerifyLogic.rejectedCoinId("unknown_coin:777", listOf(2L, 10L)) == null,
        "unsubmitted coin never deleted")
    check(VerifyLogic.rejectedCoinId(null, listOf(2L)) == null, "no error transient")

    // Membership invalidation + bootstrap resilience.
    check(QuorumLogic.isMembershipError("unknown_participant"), "excluded participant definitive membership")
    check(QuorumLogic.isMembershipError("bad_quorum_size"), "quorum size membership")
    check(QuorumLogic.isMembershipError("bad_quorum"), "bad quorum membership")
    check(!QuorumLogic.isMembershipError("commit_incomplete"), "commit incomplete not membership")
    check(!QuorumLogic.isMembershipError("coin_reserved:2"), "reservation transient not membership")
    val learned = QuorumLogic.LearnedTable(7, participants)
    check(QuorumLogic.decodeLearned(QuorumLogic.encodeLearned(learned)) == learned,
        "learned validators wallet round trip survives restart")
    check(QuorumLogic.bootstrapCandidates(
        listOf("https://a.example.com", "https://user.example.com"), learned) ==
        listOf("https://a.example.com", "https://user.example.com",
            "https://b.example.com", QuorumLogic.ANCHOR_URL),
        "user slots first, learned appended, pinned anchor last")
    check(!QuorumLogic.acceptEpoch(6, 7), "stale epoch rollback rejected")
    check(QuorumLogic.acceptEpoch(7, 7), "equal epoch accepted")
    check(QuorumLogic.acceptEpoch(8, 7), "newer epoch accepted")
    // Simulated excluded participant: old attempt has A+B, fresh table
    // after exclusion has A+C at higher epoch; old is incompatible,
    // fresh quorum attempt is compatible and covers same pending coins.
    val fresh = listOf(validator(1).copy(fingerprint = "fpAAAAAA01", url = "https://a.example.com"),
                       validator(3).copy(fingerprint = "fpCCCCCC03", url = "https://c.example.com"))
    check(!QuorumLogic.attemptCompatibleWithValidators(attempt, fresh),
        "attempt with excluded participant incompatible with fresh table")
    val retry = QuorumLogic.newAttempt(
        fresh.map { QuorumLogic.Participant(it.fingerprint, it.url) }, coins,
        "22222222-3333-4444-5555-666666666666")
    check(QuorumLogic.attemptCompatibleWithValidators(retry, fresh),
        "retry attempt compatible with refreshed quorum")
    check(retry.coinIds == attempt.coinIds && retry.requestId != attempt.requestId,
        "retry keeps pending coins under new request")

    // Signed, anchored /servers (v41): pinned anchor self-consistency.
    val anchorPkBytes = java.util.Base64.getDecoder()
        .decode(QuorumLogic.ANCHOR_SIGN_PK)
    check(anchorPkBytes.size == 2080, "anchor sign_pk is 2080 bytes")
    check(Crypto.sha512Hex(anchorPkBytes).take(32) == QuorumLogic.ANCHOR_FP,
        "anchor fingerprint is SHA512(anchor sign_pk)[:32]")
    // Synthetic anchor for acceptance-rule checks.
    val anchorV = QuorumLogic.Validator("anchor", "https://anchor.example.com",
        "fpANCHOR01", "A".repeat(64), "k".repeat(64))
    val otherV = QuorumLogic.Validator("other", "https://other.example.com",
        "fpOTHER001", "B".repeat(64), "k".repeat(64))
    val nowSec = 1_800_000_000L
    fun rejection(validators: List<QuorumLogic.Validator>, signer: String,
                  epoch: Long, issued: Long = nowSec - 60,
                  expires: Long = nowSec + 3540,
                  learnedTable: QuorumLogic.LearnedTable? = null) =
        QuorumLogic.signedTableRejection(validators, signer, epoch, issued,
            expires, nowSec, learnedTable, "fpANCHOR01", "A".repeat(64))
    check(rejection(listOf(anchorV), "fpANCHOR01", 7) == null,
        "fresh anchor-signed table accepted on first contact")
    check(rejection(listOf(otherV), "fpOTHER001", 7) != null,
        "lying first-contact bootstrap (unanchored signer) rejected")
    check(rejection(listOf(anchorV.copy(signPk = "C".repeat(64))),
        "fpANCHOR01", 7) != null,
        "anchor fingerprint with substituted sign_pk rejected")
    check(rejection(listOf(anchorV), "fpANCHOR01", 7,
        issued = nowSec - 7200, expires = nowSec - 3600) != null,
        "expired replayed table rejected")
    check(rejection(listOf(anchorV), "fpANCHOR01", 7,
        issued = nowSec + 3600, expires = nowSec + 7200) != null,
        "future-issued table rejected")
    check(rejection(listOf(anchorV), "fpMISSING1", 7) != null,
        "signer outside table rejected")
    // Continuity: learned validator signs next epoch after anchor exit.
    val learnedV41 = QuorumLogic.LearnedTable(7, listOf(
        QuorumLogic.Participant("fpOTHER001", "https://other.example.com",
            "k".repeat(64), "B".repeat(64))))
    check(QuorumLogic.decodeLearned(QuorumLogic.encodeLearned(learnedV41)) == learnedV41,
        "learned table with sign_pk round trips (v41 continuity)")
    check(rejection(listOf(otherV), "fpOTHER001", 8,
        learnedTable = learnedV41) == null,
        "learned validator signs next epoch (continuity)")
    check(rejection(listOf(otherV), "fpOTHER001", 6,
        learnedTable = learnedV41) != null,
        "epoch rollback rejected even from learned signer")
    check(rejection(listOf(otherV.copy(url = "https://evil.example.com")),
        "fpOTHER001", 7, learnedTable = learnedV41) != null,
        "same-epoch validator substitution rejected")
    check(rejection(listOf(otherV), "fpOTHER001", 7,
        learnedTable = learnedV41) == null,
        "same-epoch identical table accepted")

    println("QuorumLogicTest: all $checks checks passed")
}
