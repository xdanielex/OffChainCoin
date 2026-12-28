package dev.offchaincoin.pqdemo

import java.net.URL
import java.security.SecureRandom
import java.util.UUID

/**
 * v27 quorum redemption, pure logic (no Android, no JSON, no network)
 * so it is unit-testable on a plain JVM.
 *
 * Protocol (client side):
 *  - GET bootstrap /servers -> validator list + quorum_size/policy/epoch.
 *  - Quorum: every validator when N <= 3, otherwise a random majority
 *    floor(N/2)+1 chosen with SecureRandom. Never a single node out of
 *    many, never a server-dictated smaller quorum.
 *  - The attempt (request UUID, participant fingerprints+urls, coin
 *    ids, canonical hash, payload digest) is persisted in the wallet
 *    BEFORE any validator is contacted for prepare/commit, and reused
 *    verbatim on retry, so a lost response can never turn into a
 *    second, different redemption of the same coins.
 *  - Canonical payload: lines "id//oldSeed//hashNew" sorted by id,
 *    joined with "\n" (no trailing newline).
 *    canonical_hash = SHA512 hex of UTF-8
 *    "OCCPQ_PREPARE_V2|request_id|participants_sorted_csv|payload".
 */
object QuorumLogic {
    data class Validator(
        val name: String, val url: String, val fingerprint: String,
        val signPk: String, val kemPk: String)

    data class Participant(val fingerprint: String, val url: String,
        /** Validator loop-KEM public key (base64) for sealing the
         *  Verify payload (v38). Empty only in pre-v38 persisted
         *  attempts/learned tables: refreshed from /servers before
         *  any payload is sent, never sent plaintext. */
        val kemPk: String = "",
        /** Validator signature public key (base64, v41): lets a
         *  learned table authorise the next epoch's signed table
         *  (continuity) even if the pinned anchor is later excluded.
         *  Empty in pre-v41 persisted tables: anchor path still works. */
        val signPk: String = "")

    /** Learned active-validator table persisted in wallet. */
    data class LearnedTable(val epoch: Long, val participants: List<Participant>)

    /** One persisted quorum attempt. [coinIds] sorted ascending. */
    data class Attempt(
        val requestId: String,
        val participants: List<Participant>,
        val coinIds: List<Long>,
        val canonicalHash: String,
        val payloadDigest: String) {
        val participantFingerprints: List<String>
            get() = participants.map { it.fingerprint }
    }


    // ---- Signed, anchored /servers bootstrap (v41, 2026-12-25) ----
    // Genesis trust root pinned in the signed release: node0's
    // fingerprint and signature public key (fingerprint is
    // SHA512(sign_pk)[:32], checked in tests). A validator table is
    // accepted only when PQ-signed (OCCPQ_SERVERS_V1, verified in
    // Online) by this anchor or by a validator learned from an
    // earlier anchored table. A lying first-contact bootstrap cannot
    // invent a validator set without the anchor secret key; it can
    // only replay a genuine table within its 1 h TTL, and epoch
    // anti-rollback + same-epoch set equality bound that further.
    // If the anchor is ever excluded by governance, existing wallets
    // follow continuity through learned sign_pks; a fresh wallet then
    // needs a release pinning the new anchor set (fail closed).
    const val ANCHOR_FP = "a29372c93c6e8da15f3947a7f748cb57"
    const val ANCHOR_URL = "https://offchaincoin-node0.duckdns.org"
    const val ANCHOR_SIGN_PK =
            "ItVYqtw29kc0DYxEQPcPOzfan1S6qP0wVF4qt2T7qgwIPghe7wcE8uzM6RPqL/k+8bj1iA+m" +
            "Ahb5qev56urrsv3ECRnt8v9XAiHwnfrrBl/2I/sFD1XuJBHz/pgBAOi595P/wel27zX6wBCj" +
            "FMHwyhYlB0jyXeoW9nPpYBMFAfLpaRMvDJEMDxWQFrQOEBZQEt0HGAnbDakEc+tG6qYQHwUU" +
            "9rUBBhab6N8B8wtd8srzDQoNDyAL3wpx+yrvKhUp6OcSHw6S77EF8xIICYAQRwhz6WvsUveA" +
            "ECcGIgJAAqsVEwedEKXvG/2xFToXxg6zAoLxxhO/E+4NAQf0CkkNw+1n6p8K0exREIX+/ABN" +
            "FCTw8unbEpPvO/W/D+3zCAtfEFHv3APyEnzr8P84EQHsivXo/UUCTfgd78MAZBKpFEkQS/pc" +
            "8swFlwpDAQXxAg0e8h4Swv6EAfURv/arA9wT8BZ3Dbf8YPzI+K0W8wQyAQ8RK/foC+8S1xL7" +
            "/g3/ggM48Or1yPfa8Sb38RVoFl0M4hR8C2UUv/6AE+YCBw7W7drv+At48eb6yuyy6x//yRP7" +
            "E/jvtvLBANfyaxOY/8MQsPV685YW3wicB8UDMw1rEqAERvnaByEQ1ulLCc8N2ALu87XzOxUH" +
            "/ssWAwwQAVENNwxJ8VUXRulBD9YWWQM5CuEF4/o4E9gDFRKu76kUiP+L9TcXKQP/FJcCl/JH" +
            "/vTzjvHVBCPrthMJ8KEEPADKAIPoDxObEB4XBPa79DT/PgzZ9BHxRQqAAEIWYQ0RC7j4Qwo1" +
            "EOX8Fv219cYSB+sD9UPyOAaVBJ//JPE2FBD7/+1i/CoA7hBn+zT7zP8P75v0xfE7+FwXygqJ" +
            "+gb0ZA807RcXkf/Y+ZYRN/XE7RTtufhZAsEITACTCOYWhe8kEUQQaArv6M39twSqEYzruwbA" +
            "8Q4Uye/W8jkMfAcq6mcE5PZh7GIDc/Hy6zf4i/jV/fT3BvxmEkzqgOkMBlz1fgHQANQQ2uwC" +
            "7RL0WRQU7a4Ir//Q9Bf8GQK5DQUK/gP+9+4NHOxcEIsHrgoMFFr47hTBEcf0Gu3rCyAEggbq" +
            "9ikN2wSb9DX6JRTW7doN0PWiDdH7+xN5/0vutO6sEsIFLv7PD6H66g4FF58Q9BW49ZLq6v3S" +
            "DkgKyA3K6q4C0QfOBB/z4/RzEOL38fRpC3D3ihE9FED30Q0EDVrvhAeF943o5e4FFZkQh+5H" +
            "8ebt1ulK+nvuufxt8HDqExFq7eTuTvTlBv//Wfvm7T4HqxUI6LnvIu8CE0gIhQ6b6bX+tv31" +
            "EAMEow2B6jUSXQfP/eLvDwz1/bIT8env/jIKlwP3+ewJdv8k82H6GwzmDl3rj/Oc/SvvehNi" +
            "E1UAsAJjAtARfBfKBiLrnvnI64AD2fUK7hzo0gT7AhHtdfzwBkD9ovNzA5PoevXrCbMS5QZ3" +
            "C8kR+f/N//YBf+zYDoTw2/ZN9WcBvxXD/5kLEfwyDU4VSxPk9U4CYxHsBqDruAFJ8v0HWQQz" +
            "D/YN2gFT8pjuvu+n7CEQiPUj6cv4rBFS6tgOwvnS60fzJxY0AjAFSg2E8SARJf+O+ZAXbwJm" +
            "BXvvfO6E6CX1mu+1AqLrx/sz+Vrus+s1DMAK1vkd9fgVBRMH8/7wHf0G7Dfvshb79vgL6hGa" +
            "Au0KQwpiDeH6xAWcDq4BWvf8F60VFAzrBBzwDPYw90QR1hanF8oNrRUECOMHAv0iALQGswdj" +
            "6GgRj+q9A18ISAc9ALXr7fNp8IMGawCX+5UQPAj47Rb+OwQu/kDouuvfCzvzbvsm6CESRxOF" +
            "F731e/mZ//bonAIQ6WsJ6AQWAhv8qQqKD64TFus3+WsDEvkbAsoDaxFz+9EPAwaBEuUOD/jj" +
            "9sABHun36FEIxPGIDLv2CPs1FVXrC/Kh9xD11gbFCxABv+lk/7f3xROLDID/LxGUCTD4kOvx" +
            "Af3rBhS6BOoLsegmDugI8umEEmoGv/OH/DIBJAIeB34JffHLD/T/Pu23AyvyW/qc9WT20QpA" +
            "C0sL0BVhDaYC1xAB7S0IxhLp954SA+yHBkvoB+iZ7wQR1/QE/qwGkwe69e4GaBNxFxjrpvcW" +
            "8bAEPAPK/+P5lPWVC74CMfvk6H7yMwlv/6rywPd7+QHwIQ5P94EX5wWqD7MOtxOpAUoMx/yA" +
            "B/Xv1QCBF7oFpuzeAnkVBupHDTMLhgIm9Iv1MPzbCrPuAwSR8KfsGutz+h37aAS2AgECcw64" +
            "Atv3KRPSF7bqqQwaCdEHYACIF433awkNAzL1pw3k/UcTYQvLF4sJLu9K6nLrgBTp853t3BbW" +
            "ASgD0AHn+XEUHwbxDKTwSRQRB3gN0/Mu9Gvy7BW6/rIKiALU6dT3PBIjE4EQPveh+c7ulBGZ" +
            "AfQKjgr68Abz0PRJ8AYVJgNcC08FKBMS+ez13hbxELIKo/AxCt3+Iv0f8gcKngt47ScFhQlu" +
            "AxkH4QIU/ADufQgP9TP5jwsdCkwI1fwDCeUPPRFe8PYP1fJH8bYRMw/f9c0TQ/cM6fkJbw3w" +
            "9J0ICOtvFxTsKOhjEKn5gASUFN36Ifqn/Nf44PCz/bAGqg/M6+/3a/Gi6l8SdPedD1nqqBNr" +
            "D5nuV/Fx+w/xOgNf95EJlxMECIQXcAe5C9H8rvdP75r6Mgn5FgEVNxRaAJQAAxFR9azpOfNv" +
            "7Izq6waQCsTxtwyG8GP2VO0vDTMFzxIx/fEKBf6EEUz/+/veD7PpXvTc8icMRuseCn4Bf/8j" +
            "6arthOyoC4juJfbO8pTtGxT/7Rz2MPhq67MIng=="
    const val SERVERS_TTL_SECONDS = 3600L

    /**
     * Pure acceptance rules for a signed /servers table whose PQ
     * signature Online has already verified. Returns null to accept,
     * else the rejection reason. [anchorFp]/[anchorSignPk] are
     * parameters so unit tests can use a synthetic anchor.
     */
    fun signedTableRejection(validators: List<Validator>, signerFp: String,
                             epoch: Long, issuedAt: Long, expiresAt: Long,
                             nowSec: Long, learned: LearnedTable?,
                             anchorFp: String = ANCHOR_FP,
                             anchorSignPk: String = ANCHOR_SIGN_PK): String? {
        if (epoch < 1) return "invalid membership epoch"
        if (expiresAt <= issuedAt ||
            expiresAt - issuedAt > SERVERS_TTL_SECONDS)
            return "validator table validity window invalid"
        if (issuedAt > nowSec + 300) return "validator table issued in the future"
        if (expiresAt < nowSec - 300) return "validator table expired"
        val signer = validators.firstOrNull { it.fingerprint == signerFp }
            ?: return "validator table signer is not a table member"
        val anchored = signerFp == anchorFp && signer.signPk == anchorSignPk
        val continuity = learned?.participants?.any {
            it.fingerprint == signerFp && it.signPk.isNotBlank() &&
                it.signPk == signer.signPk } == true
        if (!anchored && !continuity)
            return "validator table signer is not the pinned anchor " +
                "or a previously learned validator"
        if (learned != null) {
            if (epoch < learned.epoch)
                return "stale validator table: membership epoch " +
                    "$epoch below ${learned.epoch}"
            if (epoch == learned.epoch) {
                // Same epoch must mean the same validator set: a
                // same-epoch substitution is a lying bootstrap.
                val byFp = validators.associateBy { it.fingerprint }
                val same = validators.size == learned.participants.size &&
                    learned.participants.all { p ->
                        val v = byFp[p.fingerprint]
                        v != null && v.url == p.url &&
                            (p.kemPk.isBlank() || v.kemPk == p.kemPk) &&
                            (p.signPk.isBlank() || v.signPk == p.signPk) }
                if (!same)
                    return "validator table changed within epoch $epoch"
            }
        }
        return null
    }

    /** Base URL rules shared by bootstrap slots and validator urls:
     *  http(s), a host, no credentials, path, query or fragment.
     *  Returns the trimmed url without trailing slash. */
    fun validateBaseUrl(raw: String): String {
        val u = raw.trim().trimEnd('/')
        if (u.isEmpty()) return ""
        val url = URL(u)
        require(url.protocol == "http" || url.protocol == "https") {
            "URL must start with http:// or https://" }
        require(!url.host.isNullOrEmpty() && url.userInfo == null &&
            (url.path.isEmpty() || url.path == "/") && url.query == null &&
            url.ref == null) { "Invalid base URL (no credentials, path or query)" }
        // No characters that would break the wallet attempt line.
        require(u.none { it == '|' || it == ';' || it == '=' || it.isWhitespace() }) {
            "Invalid base URL" }
        return u
    }

    /** Fingerprint sanity: an opaque token, safe in csv / wallet line. */
    fun validateFingerprint(raw: String): String {
        val fp = raw.trim()
        require(fp.matches(Regex("[A-Za-z0-9._-]{8,128}"))) { "invalid fingerprint" }
        return fp
    }

    /**
     * Validate + dedupe a /servers list. Any malformed entry, or the
     * same fingerprint at two urls / same url under two fingerprints,
     * rejects the WHOLE list: silently dropping a validator would
     * shrink N and weaken the quorum. Exact duplicates are deduped.
     */
    fun validateValidators(raw: List<Validator>): List<Validator> {
        require(raw.isNotEmpty()) { "empty validator list" }
        val out = mutableListOf<Validator>()
        for (v in raw) {
            val url = validateBaseUrl(v.url)
            require(url.isNotEmpty()) { "validator url missing" }
            val fp = validateFingerprint(v.fingerprint)
            require(v.signPk.isNotBlank() && v.signPk.length >= 16) { "sign_pk missing" }
            require(v.kemPk.isNotBlank() && v.kemPk.length >= 16) { "kem_pk missing" }
            val clean = v.copy(url = url, fingerprint = fp)
            val sameFp = out.firstOrNull { it.fingerprint == fp }
            val sameUrl = out.firstOrNull { it.url == url }
            when {
                sameFp != null && sameFp.url != url ->
                    throw IllegalArgumentException("fingerprint at two urls")
                sameUrl != null && sameUrl.fingerprint != fp ->
                    throw IllegalArgumentException("url under two fingerprints")
                sameFp == null -> out += clean // exact duplicate: dedupe
            }
        }
        require(out.isNotEmpty()) { "empty validator list" }
        return out
    }

    /** All validators when N <= 3, else a strict majority. */
    fun quorumSize(n: Int): Int {
        require(n >= 1) { "no validators" }
        return if (n <= 3) n else n / 2 + 1
    }

    /** Random majority via SecureRandom shuffle (all when N <= 3). */
    fun selectQuorum(validators: List<Validator>,
                     random: SecureRandom = SecureRandom()): List<Validator> {
        val size = quorumSize(validators.size)
        if (size == validators.size) return validators.toList()
        val shuffled = validators.toMutableList()
        for (i in shuffled.lastIndex downTo 1) {
            val j = random.nextInt(i + 1)
            val t = shuffled[i]; shuffled[i] = shuffled[j]; shuffled[j] = t
        }
        return shuffled.take(size)
    }

    /** Canonical payload from (id, oldSeed, hashNew) triples. */
    fun canonicalPayload(coins: List<Triple<Long, String, String>>): String {
        require(coins.isNotEmpty()) { "no coins" }
        require(coins.map { it.first }.distinct().size == coins.size) { "duplicate coin id" }
        return coins.sortedBy { it.first }
            .joinToString("\n") { "${it.first}//${it.second}//${it.third}" }
    }

    fun payloadDigest(payload: String): String =
        Crypto.sha512Hex(payload.toByteArray(Charsets.UTF_8))

    fun canonicalHash(requestId: String, participantFingerprints: List<String>,
                      payload: String): String {
        val csv = participantFingerprints.sorted().joinToString(",")
        return Crypto.sha512Hex(
            "OCCPQ_PREPARE_V2|$requestId|$csv|$payload".toByteArray(Charsets.UTF_8))
    }

    fun newAttempt(participants: List<Participant>,
                   coins: List<Triple<Long, String, String>>,
                   requestId: String = UUID.randomUUID().toString()): Attempt {
        require(participants.isNotEmpty()) { "no participants" }
        require(participants.map { it.fingerprint }.distinct().size == participants.size) {
            "duplicate participant" }
        val payload = canonicalPayload(coins)
        return Attempt(
            requestId = requestId,
            participants = participants,
            coinIds = coins.map { it.first }.sorted(),
            canonicalHash = canonicalHash(
                requestId, participants.map { it.fingerprint }, payload),
            payloadDigest = payloadDigest(payload))
    }

    /**
     * Does [attempt] still describe exactly these pending coins?
     * True only when every attempt coin is still pending with the same
     * oldSeed/hashNew (payload digest + canonical hash recompute
     * match). Extra pending coins do not invalidate the attempt: it is
     * completed first for its own subset, the rest get a new attempt.
     * A missing/changed attempt coin (e.g. a definitively rejected
     * coin was removed) makes it stale: caller starts a new attempt
     * for the remaining coins.
     */
    /** Definitive membership/quorum errors: the persisted attempt's
     *  participant set can never commit under current membership
     *  (e.g. a participant was excluded). Distinct from transient
     *  network/commit_incomplete and from per-coin rejection. */
    fun isMembershipError(error: String?): Boolean {
        val e = error?.trim()?.lowercase() ?: return false
        return e == "unknown_participant" || e == "bad_quorum_size" ||
            e == "bad_quorum" || e == "self_not_in_quorum" ||
            e == "preparation_aborted"
    }

    /** Is a persisted attempt still compatible with a fresh
     *  /servers table? Every participant must still be active at
     *  the same URL and the participant count must equal the
     *  current quorum size. */
    fun attemptCompatibleWithValidators(
        attempt: Attempt, validators: List<Validator>): Boolean {
        if (attempt.participants.size != quorumSize(validators.size)) return false
        val byFp = validators.associateBy { it.fingerprint }
        return attempt.participants.all { byFp[it.fingerprint]?.url == it.url }
    }

    fun attemptMatches(attempt: Attempt,
                       pending: List<Triple<Long, String, String>>): Boolean {
        val byId = pending.associateBy { it.first }
        val subset = attempt.coinIds.map { byId[it] ?: return false }
        val payload = canonicalPayload(subset)
        return payloadDigest(payload) == attempt.payloadDigest &&
            canonicalHash(attempt.requestId, attempt.participantFingerprints,
                payload) == attempt.canonicalHash
    }

    /**
     * A commit receipt is trusted only when it echoes this exact
     * attempt: esito OK, same request_id, same canonical_hash, same
     * participant set, same coin id set. Anything else must not
     * promote pending coins to valid.
     */
    fun receiptMatches(esito: String?, requestId: String?, canonicalHash: String?,
                       participants: Collection<String>?,
                       coinIds: Collection<Long>?, attempt: Attempt): Boolean =
        esito.equals("OK", ignoreCase = true) &&
            requestId == attempt.requestId &&
            canonicalHash == attempt.canonicalHash &&
            participants != null &&
            participants.toSet() == attempt.participantFingerprints.toSet() &&
            participants.size == attempt.participants.size &&
            coinIds != null &&
            coinIds.toSet() == attempt.coinIds.toSet() &&
            coinIds.size == attempt.coinIds.size


    /** Bootstrap candidates: user slots first (preserved verbatim),
     *  then learned active URLs, then the pinned anchor URL last so a
     *  fresh wallet with no settings can still reach the genuine
     *  network — and only an anchor-signed table is accepted from it. */
    fun bootstrapCandidates(userSlots: List<String>,
                            learned: LearnedTable?): List<String> {
        val out = mutableListOf<String>()
        for (raw in userSlots) {
            val url = try { validateBaseUrl(raw) } catch (e: Exception) { "" }
            if (url.isNotEmpty() && url !in out) out += url
        }
        for (participant in learned?.participants.orEmpty()) {
            if (participant.url !in out) out += participant.url
        }
        if (ANCHOR_URL !in out) out += ANCHOR_URL
        return out
    }

    /** Epoch rollback/stale-table guard. Equal epoch is accepted
     *  (same membership), lower epoch never replaces learned state. */
    fun acceptEpoch(epoch: Long, highestSeen: Long): Boolean =
        epoch >= 1 && epoch >= highestSeen

    private fun kemField(kemPk: String): String =
        kemPk.replace('+', '-').replace('/', '_').trimEnd('=')
    private fun kemUnfield(field: String): String {
        if (field.isEmpty()) return ""
        var b = field.replace('-', '+').replace('_', '/')
        while (b.length % 4 != 0) b += "="
        return b
    }
    private fun encodeParticipant(it: Participant): String =
        "${it.fingerprint}=${it.url}~${kemField(it.kemPk)}" +
            if (it.signPk.isNotBlank()) "^${kemField(it.signPk)}" else ""
    private fun decodeParticipant(entry: String): Participant {
        val eq = entry.indexOf('=')
        require(eq > 0) { "invalid participant" }
        val rest = entry.substring(eq + 1)
        val tilde = rest.indexOf('~')
        val url = if (tilde >= 0) rest.substring(0, tilde) else rest
        val keys = if (tilde >= 0) rest.substring(tilde + 1) else ""
        val caret = keys.indexOf('^')
        val kem = kemUnfield(if (caret >= 0) keys.substring(0, caret) else keys)
        val sign = if (caret >= 0) kemUnfield(keys.substring(caret + 1)) else ""
        return Participant(validateFingerprint(entry.substring(0, eq)),
            validateBaseUrl(url).also {
                require(it.isNotEmpty()) { "invalid participant url" } }, kem, sign)
    }

    fun encodeLearned(table: LearnedTable): String {
        require(table.epoch >= 1 && table.participants.isNotEmpty()) { "invalid learned table" }
        val parts = table.participants.joinToString(";") { encodeParticipant(it) }
        return "learnedvalidators=${table.epoch}|$parts"
    }

    fun decodeLearned(line: String): LearnedTable {
        require(line.startsWith("learnedvalidators=")) { "not a learned validators line" }
        val f = line.removePrefix("learnedvalidators=").split("|")
        require(f.size == 2) { "invalid learned validators line" }
        val epoch = f[0].toLong(); require(epoch >= 1) { "invalid membership epoch" }
        val participants = f[1].split(";").map { decodeParticipant(it) }
        require(participants.isNotEmpty() &&
            participants.map { it.fingerprint }.distinct().size == participants.size &&
            participants.map { it.url }.distinct().size == participants.size) {
            "invalid learned participants" }
        return LearnedTable(epoch, participants)
    }

    // ---- Wallet persistence (additive line, backward compatible) ----
    // quorumattempt=<requestId>|<canonicalHash>|<payloadDigest>|
    //               <coinIds csv>|<fp=url;fp=url;...>
    // Old wallets simply have no such line (attempt = null). URLs are
    // validated base urls (no | ; = or whitespace), fingerprints are
    // validated tokens, so the delimiters cannot appear inside fields.

    fun encodeAttempt(a: Attempt): String {
        val parts = a.participants.joinToString(";") { encodeParticipant(it) }
        return "quorumattempt=${a.requestId}|${a.canonicalHash}|${a.payloadDigest}|" +
            "${a.coinIds.joinToString(",")}|$parts"
    }

    fun decodeAttempt(line: String): Attempt {
        require(line.startsWith("quorumattempt=")) { "not a quorum attempt line" }
        val f = line.removePrefix("quorumattempt=").split("|")
        require(f.size == 5) { "invalid quorum attempt line" }
        val requestId = f[0]
        require(UUID.fromString(requestId).toString() == requestId) { "invalid request id" }
        require(f[1].matches(Regex("[0-9a-f]{128}"))) { "invalid canonical hash" }
        require(f[2].matches(Regex("[0-9a-f]{128}"))) { "invalid payload digest" }
        val coinIds = f[3].split(",").map { it.toLong() }
        require(coinIds.isNotEmpty() && coinIds.all { it > 0 } &&
            coinIds == coinIds.sorted() && coinIds.distinct().size == coinIds.size) {
            "invalid attempt coin ids" }
        val participants = f[4].split(";").map { decodeParticipant(it) }
        require(participants.isNotEmpty() &&
            participants.map { it.fingerprint }.distinct().size == participants.size &&
            participants.map { it.url }.distinct().size == participants.size) {
            "invalid attempt participants" }
        return Attempt(requestId, participants, coinIds, f[1], f[2])
    }
}
