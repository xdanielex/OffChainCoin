package dev.offchaincoin.pqdemo

import org.json.JSONArray
import org.json.JSONObject
import android.util.Base64
import dev.offchaincoin.pq.PqIdentityHelper
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

/**
 * Online redemption client, v27 quorum protocol:
 *  - GET bootstrap /servers (bases tried in order) -> validator list.
 *  - Quorum: all validators when N <= 3, else a SecureRandom majority
 *    floor(N/2)+1 (N = 1 uses the same prepare/commit, quorum = 1).
 *    The legacy single-node /riscatta is never used, and a transient
 *    participant never causes a fallback to fewer validators.
 *  - The attempt (request UUID, participants, coin ids, canonical
 *    hash, payload digest) is persisted in the wallet BEFORE any
 *    validator is contacted; a retry reuses it verbatim while the
 *    pending coins it covers are unchanged.
 *  - POST /prepare (multipart) to EVERY quorum member, then
 *    POST /commit (JSON) to one coordinator, trying another member
 *    as coordinator on transient failure / commit_incomplete, always
 *    with the same request_id/quorum. Pending coins are promoted
 *    only on a receipt echoing request_id, canonical_hash,
 *    participants and coin_ids of this exact attempt.
 *
 * Bootstrap resilience: user slots plus learned active validator
 * URLs persisted in wallet, pinned anchor URL last. Since v41 the
 * /servers table must be PQ-signed (OCCPQ_SERVERS_V1 over the exact
 * core_b64 bytes) by the pinned genesis anchor or a previously
 * learned validator, fresh within its 1 h TTL, every fingerprint
 * bound to its sign_pk; unsigned/forged/stale tables are rejected
 * and the next candidate is tried. No unsigned downgrade. A persisted attempt incompatible with a fresh
 * table (excluded participant / quorum size changed), or a definitive
 * membership error, is aborted best-effort and replaced with a fresh
 * request/quorum; pending coins are never removed for membership.
 * Already-rotated coins converge via server already_committed.
 *
 * Definitive vs transient (v23 semantics, VerifyLogic): a definitive
 * per-coin registry rejection (unknown_coin / coin_not_valid /
 * seed_mismatch_or_already_redeemed, naming the coin) removes that
 * coin from pending, clears the attempt, and retries the remaining
 * coins under a new request/quorum. Everything else (network,
 * timeout, HTTP 5xx, generic KO, commit_incomplete, bad receipt)
 * keeps pending coins AND the persisted attempt for a later retry.
 */
object Online {
    fun validateBaseUrl(raw: String): String = QuorumLogic.validateBaseUrl(raw)

    private class HttpException(val code: Int, val body: String) :
        Exception("Server HTTP $code: ${body.take(200)}")

    private fun request(method: String, url: String, body: ByteArray? = null,
                        contentType: String? = null,
                        headers: Map<String, String> = emptyMap(),
                        connectTimeoutMs: Int = 15_000,
                        readTimeoutMs: Int = 30_000): String {
        val c = URL(url).openConnection() as HttpURLConnection
        c.requestMethod = method; c.connectTimeout = connectTimeoutMs
        c.readTimeout = readTimeoutMs
        for ((k, v) in headers) c.setRequestProperty(k, v)
        if (body != null) {
            c.doOutput = true
            if (contentType != null) c.setRequestProperty("Content-Type", contentType)
            c.outputStream.use { it.write(body) }
        }
        val code = c.responseCode
        val text = (if (code in 200..299) c.inputStream else c.errorStream)
            ?.bufferedReader()?.readText() ?: ""
        if (code !in 200..299) throw HttpException(code, text)
        return text
    }

    /** Validator list from the first bootstrap base that answers with
     *  a signed, anchored, fresh table; throws the last error when
     *  none does. Values are read ONLY from the signed core
     *  (core_b64); outer fields must match it. */
    private fun fetchValidators(bases: List<String>,
                                learned: QuorumLogic.LearnedTable?):
            Pair<List<QuorumLogic.Validator>, Long> {
        var lastError: Exception? = null
        for (base in bases) {
            try {
                val json = JSONObject(request("GET", "$base/servers",
                    connectTimeoutMs = 5_000, readTimeoutMs = 10_000))
                require(json.has("core_b64") && json.has("signature") &&
                    json.has("signer_fp")) {
                    "unsigned validator table rejected (update the node)" }
                val coreBytes = Base64.decode(
                    json.getString("core_b64"), Base64.DEFAULT)
                val core = JSONObject(String(coreBytes, Charsets.UTF_8))
                require(core.optString("esito") == "OK") { "validator table not OK" }
                val arr = core.optJSONArray("servers")
                    ?: throw IllegalArgumentException("no servers list")
                val raw = (0 until arr.length()).map { i ->
                    val o = arr.getJSONObject(i)
                    fun field(k: String): String {
                        require(o.has(k) && !o.isNull(k)) { "server entry missing $k" }
                        return o.getString(k)
                    }
                    QuorumLogic.Validator(
                        name = o.optString("name"), url = field("url"),
                        fingerprint = field("fingerprint"),
                        signPk = field("sign_pk"), kemPk = field("kem_pk"))
                }
                val validators = QuorumLogic.validateValidators(raw)
                // Fingerprint binding + key sizes: a table entry may
                // not claim another validator's fingerprint.
                for (v in validators) {
                    val signPk = Base64.decode(v.signPk, Base64.DEFAULT)
                    val kemPk = Base64.decode(v.kemPk, Base64.DEFAULT)
                    require(signPk.size == PqIdentityHelper.SIGN_PK_BYTES &&
                        kemPk.size == PqIdentityHelper.KEM_PK_BYTES) {
                        "validator key size invalid" }
                    require(Crypto.sha512Hex(signPk).take(32) == v.fingerprint) {
                        "validator fingerprint does not match sign_pk" }
                }
                // A server must not dictate a weaker quorum than the
                // client policy; a mismatched quorum_size rejects
                // this list (next bootstrap base is tried).
                require(core.getInt("quorum_size") ==
                    QuorumLogic.quorumSize(validators.size)) {
                    "quorum_size mismatch" }
                require(core.optString("quorum_policy") ==
                    "all_if_n_le_3_else_majority") { "quorum_policy mismatch" }
                val epoch = core.getLong("membership_epoch")
                if (json.has("membership_epoch") && !json.isNull("membership_epoch"))
                    require(json.getLong("membership_epoch") == epoch) {
                        "outer epoch does not match signed core" }
                val signerFp = json.getString("signer_fp")
                val rejection = QuorumLogic.signedTableRejection(
                    validators, signerFp, epoch,
                    core.getLong("issued_at"), core.getLong("expires_at"),
                    System.currentTimeMillis() / 1000, learned)
                require(rejection == null) { rejection ?: "validator table rejected" }
                val signer = validators.first { it.fingerprint == signerFp }
                val msg = "OCCPQ_SERVERS_V1|".toByteArray(Charsets.UTF_8) + coreBytes
                require(PqIdentityHelper.verify(
                    Base64.decode(signer.signPk, Base64.DEFAULT), msg,
                    Base64.decode(json.getString("signature"), Base64.DEFAULT))) {
                    "validator table signature invalid" }
                return validators to epoch
            } catch (e: Exception) { lastError = e }
        }
        throw lastError ?: IllegalStateException("no bootstrap server")
    }

    private fun participantsJson(attempt: QuorumLogic.Attempt): JSONArray =
        JSONArray(attempt.participantFingerprints.sorted())

    /** Seal bytes to a validator's loop-KEM public key (v38). Coin
     *  seeds never travel plaintext over TLS: recorded traffic must
     *  not yield them to a future quantum attacker. */
    private fun sealToValidator(kemPkB64: String, plaintext: ByteArray): ByteArray {
        require(kemPkB64.isNotBlank()) {
            "validator KEM key unknown: refresh the validator table, " +
            "payload not sent plaintext" }
        val kemPk = Base64.decode(kemPkB64, Base64.DEFAULT)
        require(kemPk.size == PqIdentityHelper.KEM_PK_BYTES) {
            "validator KEM key malformed: payload not sent" }
        return Wallet.encryptKem(plaintext, kemPk)
    }

    /** POST /prepare to one quorum member; payload loop-KEM sealed
     *  to that validator. Returns the parsed reply. */
    private fun prepareOnce(member: QuorumLogic.Participant,
                            attempt: QuorumLogic.Attempt,
                            payload: String): JSONObject {
        val sealed = sealToValidator(member.kemPk,
            payload.toByteArray(Charsets.UTF_8))
        val boundary = "----occ${System.currentTimeMillis()}"
        val body = java.io.ByteArrayOutputStream()
        fun part(s: String) = body.write(s.toByteArray(Charsets.UTF_8))
        fun field(name: String, value: String) =
            part("--$boundary\r\nContent-Disposition: form-data; " +
                "name=\"$name\"\r\n\r\n$value\r\n")
        field("request_id", attempt.requestId)
        field("participants", participantsJson(attempt).toString())
        field("canonical_hash", attempt.canonicalHash)
        part("--$boundary\r\nContent-Disposition: form-data; " +
            "name=\"sealed_payload\"; filename=\"sealed.bin\"\r\n" +
            "Content-Type: application/octet-stream\r\n\r\n")
        body.write(sealed); part("\r\n--$boundary--\r\n")
        val resp = request("POST", "${member.url}/prepare", body.toByteArray(),
            "multipart/form-data; boundary=$boundary",
            Attestation.headersFor(member.url, "/prepare", attempt.requestId,
                attempt.canonicalHash),
            connectTimeoutMs = 5_000, readTimeoutMs = 10_000)
        return JSONObject(resp)
    }

    /** POST /commit to one coordinator, body loop-KEM sealed to it;
     *  clear routing fields let attestation/cooldown run first. */
    private fun commitOnce(member: QuorumLogic.Participant,
                           attempt: QuorumLogic.Attempt): JSONObject {
        val inner = JSONObject()
            .put("request_id", attempt.requestId)
            .put("canonical_hash", attempt.canonicalHash)
            .put("participants", participantsJson(attempt))
        val sealed = sealToValidator(member.kemPk,
            inner.toString().toByteArray(Charsets.UTF_8))
        val body = JSONObject()
            .put("request_id", attempt.requestId)
            .put("canonical_hash", attempt.canonicalHash)
            .put("participants", participantsJson(attempt))
            .put("sealed_b64", Base64.encodeToString(sealed, Base64.NO_WRAP))
        val resp = request("POST", "${member.url}/commit",
            body.toString().toByteArray(Charsets.UTF_8), "application/json",
            Attestation.headersFor(member.url, "/commit", attempt.requestId,
                attempt.canonicalHash),
            connectTimeoutMs = 5_000, readTimeoutMs = 15_000)
        return JSONObject(resp)
    }

    /**
     * PQ-signed validator timestamp (v38 reclaim clock anchor).
     * Verified against the validator sign_pk from its /servers table;
     * returns epoch seconds or 0 when unreachable/unverifiable.
     */
    /** Canonical signed core of GET /time, byte-identical to the
     *  node signed() canon: sorted keys, esito included. v38 omitted
     *  esito, so verification always failed and every base was
     *  retried with long timeouts, stalling Verify at 10%. */
    internal fun timeCore(node: String, serverTime: Long, signPk: String): String =
        "{\"esito\":\"OK\",\"node\":\"$node\"," +
        "\"server_time\":$serverTime,\"sign_pk\":\"$signPk\"}"

    fun trustedServerTimeFrom(validators: List<QuorumLogic.Validator>): Long {
        for (v in validators) {
            try {
                val json = JSONObject(request("GET", "${v.url}/time",
                    connectTimeoutMs = 5_000, readTimeoutMs = 10_000))
                val serverTime = json.getLong("server_time")
                val node = json.getString("node")
                if (node != v.fingerprint) continue
                if (json.optString("sign_pk") != v.signPk) continue
                val msg = ("OCCPQ_TIME_V1|" +
                    timeCore(node, serverTime, v.signPk))
                    .toByteArray(Charsets.UTF_8)
                val ok = PqIdentityHelper.verify(
                    Base64.decode(v.signPk, Base64.DEFAULT), msg,
                    Base64.decode(json.getString("signature"), Base64.DEFAULT))
                if (ok && serverTime > 0) return serverTime
            } catch (e: Exception) { /* try next validator */ }
        }
        return 0L
    }

    fun trustedServerTime(bases: List<String>): Long {
        for (base in (bases + QuorumLogic.ANCHOR_URL).distinct()) {
            try {
                val (validators, _) = fetchValidators(listOf(base), null)
                val ordered = validators.sortedBy { it.url != base }
                val t = trustedServerTimeFrom(ordered)
                if (t > 0) return t
            } catch (e: Exception) { /* try next base */ }
        }
        return 0L
    }

    /** Best-effort abort of a stale attempt on every old participant.
     *  Releases reservations; committed preparations are not undone
     *  and later converge as already_committed. Failures are ignored:
     *  reservations also expire server-side. */
    private fun abortAttempt(attempt: QuorumLogic.Attempt, payload: String) {
        for (member in attempt.participants) {
            try {
                val inner = JSONObject()
                    .put("request_id", attempt.requestId)
                    .put("canonical_hash", attempt.canonicalHash)
                    .put("participants", participantsJson(attempt))
                    .put("payload", payload)
                val sealed = sealToValidator(member.kemPk,
                    inner.toString().toByteArray(Charsets.UTF_8))
                val body = JSONObject()
                    .put("request_id", attempt.requestId)
                    .put("canonical_hash", attempt.canonicalHash)
                    .put("participants", participantsJson(attempt))
                    .put("sealed_b64",
                        Base64.encodeToString(sealed, Base64.NO_WRAP))
                request("POST", "${member.url}/abort",
                    body.toString().toByteArray(Charsets.UTF_8), "application/json")
            } catch (e: Exception) { /* expiry is the fallback */ }
        }
    }

    /** Error text from a KO reply or an HTTP error body, if any. */
    private fun errorText(json: JSONObject?, http: HttpException?): String? {
        if (json != null) {
            val e = json.optString("error")
            if (e.isNotBlank()) return e
            val esito = json.optString("esito")
            if (esito.isNotBlank() && !esito.equals("OK", true)) return esito
            val status = json.optString("status")
            if (status.isNotBlank()) return status
            return null
        }
        if (http != null) {
            // A definitive rejection can also arrive as HTTP 400 with a
            // KO JSON body; 5xx / other statuses stay transient.
            if (http.code !in 400..499) return null
            return try {
                val j = JSONObject(http.body)
                j.optString("error").ifBlank { j.optString("esito") }
                    .ifBlank { j.optString("status") }
                    .takeIf { it.isNotBlank() }
            } catch (e: Exception) { http.body.takeIf { it.isNotBlank() } }
        }
        return null
    }

    /** True when a /prepare reply says prepared (or already
     *  prepared/committed) for THIS attempt. A reply naming a
     *  different request_id/canonical_hash is never accepted. */
    private fun isPrepared(json: JSONObject, attempt: QuorumLogic.Attempt): Boolean {
        val rid = json.optString("request_id")
        if (rid.isNotBlank() && rid != attempt.requestId) return false
        val hash = json.optString("canonical_hash")
        if (hash.isNotBlank() && hash != attempt.canonicalHash) return false
        if (json.optBoolean("prepared") || json.optBoolean("committed") ||
            json.optBoolean("already_prepared") ||
            json.optBoolean("already_committed")) return true
        val ok = setOf("ok", "prepared", "already_prepared",
            "committed", "already_committed")
        return json.optString("esito").lowercase() in ok ||
            json.optString("status").lowercase() in ok ||
            json.optString("state").lowercase() in ok
    }

    private fun stringList(json: JSONObject, key: String): List<String>? {
        val arr = json.optJSONArray(key) ?: return null
        return (0 until arr.length()).map { arr.getString(it) }
    }

    private fun longList(json: JSONObject, key: String): List<Long>? {
        val arr = json.optJSONArray(key) ?: return null
        return (0 until arr.length()).map {
            val v = arr.get(it)
            (v as? Number)?.toLong() ?: v.toString().toLong()
        }
    }

    /**
     * Returns status message; moves redeemed pending coins to valid
     * on a validated quorum receipt, removes definitively rejected
     * coins from pending, and keeps pending coins + the persisted
     * attempt on transient failure.
     */
    fun verifyPending(wallet: Wallet, bootstrap: List<String>,
                      @Suppress("UNUSED_PARAMETER") tmpDir: File,
                      progress: (Int, String) -> Unit = { _, _ -> }): String {
        require(wallet.integrityOk) {
            "wallet state anchor check failed: Verify blocked" }
        val totalPending = wallet.pending.size
        progress(2, "Verify: checking $totalPending pending coins\u2026")
        if (wallet.pending.isEmpty()) return "No coins pending verification"
        // Seed/hash check before contacting validators (Verifier rule).
        for (p in wallet.pending)
            require(Crypto.sha512Hex(p.newSeed.toByteArray()) == p.hashNew) {
                "Pending coins with invalid seed/hash: no request sent"
            }
        var membershipInvalidations = 0
        var verified = 0
        var removed = 0
        var saveWarning = ""
        fun persist() {
            try { wallet.save() } catch (e: Exception) {
                // In-memory state already reflects the validators'
                // answer; never resurrect rejected/redeemed coins.
                // (After a restart the persisted attempt, if any,
                // replays the same request and converges again.)
                saveWarning = " Warning: wallet save failed (${e.message})."
            }
        }
        fun summary(tail: String): String {
            val parts = mutableListOf<String>()
            if (verified > 0) parts += "Verified $verified coin"
            if (removed > 0) parts += "removed $removed rejected coin from pending " +
                "(already redeemed or invalid, no false coins remain)"
            if (tail.isNotBlank()) parts += tail
            return parts.joinToString("; ").replaceFirstChar { it.uppercase() } + saveWarning
        }
        fun triples(coins: List<PendingCoin>) =
            coins.map { Triple(it.id, it.oldSeed, it.hashNew) }
        fun retryLater(cause: Exception?) = summary(
            "quorum incomplete (${cause?.message}): " +
                "${wallet.pending.size} coin stay pending, retry Verify later")
        // Each pass either verifies the attempt subset, removes one
        // definitively rejected coin, or returns: it terminates.
        while (wallet.pending.isNotEmpty()) {
            val existing = wallet.quorumAttempt
            val bases = QuorumLogic.bootstrapCandidates(bootstrap, wallet.learnedValidators)
            var table: Pair<List<QuorumLogic.Validator>, Long>? = null
            var fetchError: Exception? = null
            if (bases.isNotEmpty()) {
                progress(10, "Verify: downloading validator table\u2026")
                try {
                    table = fetchValidators(bases, wallet.learnedValidators)
                    val (validators, epoch) = table
                    if (epoch >= 1) {
                        wallet.learnedValidators = QuorumLogic.LearnedTable(epoch,
                            validators.map { QuorumLogic.Participant(it.fingerprint, it.url, it.kemPk, it.signPk) })
                        try { wallet.save() } catch (e: Exception) {
                            saveWarning = " Warning: learned validator cache save failed (${e.message})."
                        }
                    }
                } catch (e: Exception) { fetchError = e }
                if (table != null) {
                    progress(15, "Verify: checking signed validator time\u2026")
                    val t = trustedServerTimeFrom(table.first)
                    if (t > 0) wallet.observeTrustedServerTime(t)
                }
            }
            val attempt: QuorumLogic.Attempt
            if (existing != null && QuorumLogic.attemptMatches(existing, triples(wallet.pending))) {
                if (table != null && !QuorumLogic.attemptCompatibleWithValidators(existing, table.first)) {
                    val oldSubmitted = wallet.pending.filter { it.id in existing.coinIds }.sortedBy { it.id }
                    abortAttempt(existing, QuorumLogic.canonicalPayload(triples(oldSubmitted)))
                    wallet.quorumAttempt = null; persist(); membershipInvalidations++
                    if (membershipInvalidations > 3) return summary(
                        "validator membership keeps changing: ${wallet.pending.size} coin stay pending, retry Verify later")
                    continue
                }
                // Pre-v38 attempt without validator KEM keys: refresh
                // them from the fresh table, same request/hash. Without
                // a table the payload is never sent plaintext.
                attempt = if (existing.participants.all { it.kemPk.isNotBlank() })
                    existing
                else if (table != null) {
                    val byFp = table.first.associateBy { it.fingerprint }
                    val refreshed = existing.copy(participants =
                        existing.participants.map { p ->
                            p.copy(kemPk = byFp[p.fingerprint]?.kemPk ?: "") })
                    if (refreshed.participants.all { it.kemPk.isNotBlank() }) {
                        wallet.quorumAttempt = refreshed; persist()
                    }
                    refreshed
                } else existing
                if (attempt.participants.any { it.kemPk.isBlank() })
                    return summary("validator KEM keys unavailable: " +
                        "${wallet.pending.size} coin stay pending, " +
                        "retry Verify when a validator is reachable " +
                        "(payload is never sent unsealed)")
            } else {
                if (table == null) return summary(
                    "no current validator list reachable (${fetchError?.message ?: "no bootstrap server configured"}): " +
                    "${wallet.pending.size} coin stay pending; update Bootstrap server settings with a current validator address")
                val quorum = QuorumLogic.selectQuorum(table.first)
                attempt = QuorumLogic.newAttempt(
                    quorum.map { QuorumLogic.Participant(it.fingerprint, it.url, it.kemPk, it.signPk) },
                    triples(wallet.pending))
                wallet.quorumAttempt = attempt
                try { wallet.save() } catch (e: Exception) {
                    wallet.quorumAttempt = existing
                    return summary("wallet save failed (${e.message}): " +
                        "no request sent, ${wallet.pending.size} coin stay pending")
                }
            }
            val submitted = wallet.pending.filter { it.id in attempt.coinIds }
                .sortedBy { it.id }
            check(submitted.map { it.id } == attempt.coinIds) { "attempt/pending mismatch" }
            val payload = QuorumLogic.canonicalPayload(triples(submitted))

            // Definitive rejection handling shared by prepare/commit:
            // remove the named coin, clear the attempt, retry the
            // remaining coins under a new request/quorum.
            fun handleRejection(rejected: Long) {
                wallet.pending.removeAll { it.id == rejected }; removed++
                wallet.quorumAttempt = null; persist()
            }

            // Prepare on EVERY quorum member. A transient member does
            // not stop the others being prepared, but commit waits
            // for a later retry with this same attempt: no fallback
            // to a smaller quorum or a single node, ever.
            progress(25, "Verify: preparing ${submitted.size} coins on " +
                "${attempt.participants.size} validators\u2026")
            var prepareError: Exception? = null
            var rejected: Long? = null
            var membershipError = false
            for ((index, member) in attempt.participants.withIndex()) {
                progress(25 + (45 * index / maxOf(1, attempt.participants.size)),
                    "Verify: validator ${index + 1}/${attempt.participants.size} preparing " +
                    "${submitted.size} coins\u2026")
                try {
                    val json = prepareOnce(member, attempt, payload)
                    if (isPrepared(json, attempt)) continue
                    if (QuorumLogic.isMembershipError(errorText(json, null))) {
                        membershipError = true; break
                    }
                    rejected = VerifyLogic.rejectedCoinId(
                        errorText(json, null), attempt.coinIds)
                    if (rejected != null) break
                    prepareError = IllegalStateException(
                        "validator ${member.fingerprint}: " +
                            (errorText(json, null) ?: "unexpected reply"))
                } catch (e: HttpException) {
                    if (errorText(null, e) == "verify_cooldown")
                        return summary("Verify temporarily blocked by " +
                            "validator cooldown after rejected attempts: " +
                            "${wallet.pending.size} coin stay pending, " +
                            "wait and retry Verify later")
                    if (QuorumLogic.isMembershipError(errorText(null, e))) {
                        membershipError = true; break
                    }
                    rejected = VerifyLogic.rejectedCoinId(
                        errorText(null, e), attempt.coinIds)
                    if (rejected != null) break
                    prepareError = e
                } catch (e: Exception) { prepareError = e }
            }
            if (membershipError) {
                abortAttempt(attempt, payload); wallet.quorumAttempt = null; persist()
                membershipInvalidations++
                if (membershipInvalidations > 3) return summary(
                    "validator membership keeps changing: ${wallet.pending.size} coin stay pending, retry Verify later")
                continue
            }
            if (rejected != null) { handleRejection(rejected); continue }
            if (prepareError != null) return retryLater(prepareError)

            // Commit via one coordinator; on transient failure or
            // commit_incomplete try the next member as coordinator,
            // same request_id/quorum throughout.
            progress(75, "Verify: committing ${submitted.size} coins\u2026")
            var commitError: Exception? = null
            var receiptOk = false
            for ((ci, coordinator) in attempt.participants.withIndex()) {
                progress(75 + (15 * ci / maxOf(1, attempt.participants.size)),
                    "Verify: committing via validator ${ci + 1}/" +
                    "${attempt.participants.size}\u2026")
                try {
                    val json = commitOnce(coordinator, attempt)
                    if (json.optString("esito").equals("OK", true)) {
                        val valid = try {
                            QuorumLogic.receiptMatches(
                                json.optString("esito"),
                                json.optString("request_id").ifBlank { null },
                                json.optString("canonical_hash").ifBlank { null },
                                stringList(json, "participants"),
                                longList(json, "coin_ids"), attempt)
                        } catch (e: Exception) { false }
                        if (valid) { receiptOk = true; break }
                        commitError = IllegalStateException(
                            "validator ${coordinator.fingerprint}: " +
                                "receipt does not match this attempt")
                        continue // another coordinator may answer correctly
                    }
                    if (QuorumLogic.isMembershipError(errorText(json, null))) {
                        membershipError = true; break
                    }
                    rejected = VerifyLogic.rejectedCoinId(
                        errorText(json, null), attempt.coinIds)
                    if (rejected != null) break
                    commitError = IllegalStateException(
                        "validator ${coordinator.fingerprint}: " +
                            (errorText(json, null) ?: "unexpected reply"))
                } catch (e: HttpException) {
                    if (QuorumLogic.isMembershipError(errorText(null, e))) {
                        membershipError = true; break
                    }
                    rejected = VerifyLogic.rejectedCoinId(
                        errorText(null, e), attempt.coinIds)
                    if (rejected != null) break
                    commitError = e
                } catch (e: Exception) { commitError = e }
            }
            if (membershipError) {
                abortAttempt(attempt, payload); wallet.quorumAttempt = null; persist()
                membershipInvalidations++
                if (membershipInvalidations > 3) return summary(
                    "validator membership keeps changing: ${wallet.pending.size} coin stay pending, retry Verify later")
                continue
            }
            if (rejected != null) { handleRejection(rejected); continue }
            if (!receiptOk) return retryLater(commitError)

            progress(95, "Verify: saving ${submitted.size} verified coins\u2026")
            wallet.valid += submitted.map { Coin(it.id, it.newSeed) }
            wallet.pending.removeAll(submitted.toSet())
            verified += submitted.size
            wallet.quorumAttempt = null; persist()
            // Loop only if extra coins were pending beyond the
            // attempt subset: they get a fresh attempt/quorum.
        }
        progress(100, "Verify complete: $verified coins verified")
        return summary("")
    }
}
