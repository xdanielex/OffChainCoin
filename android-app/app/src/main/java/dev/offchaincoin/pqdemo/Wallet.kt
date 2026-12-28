package dev.offchaincoin.pqdemo

import android.content.Context
import android.os.SystemClock
import android.provider.Settings
import dev.offchaincoin.pq.PqIdentityHelper
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.UUID
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/** Coin model as original: id//seed(64 hex). Valid vs pending sets,
 *  reservation, receipts. Coin-file fingerprint SHA-512 (2026-12-19 note). */
data class Coin(val id: Long, val seedHex: String)
data class PendingCoin(val id: Long, val oldSeed: String, val newSeed: String, val hashNew: String)
/** Coin deducted for a generated QR payment (v21). Not spendable by
 *  Bluetooth/export/QR again until explicitly confirmed (gone) or
 *  reclaimed into pending (validator must rotate it back). */
data class QrOutCoin(val batch: String, val coin: Coin)
/** Coin deducted for an Export Coin file (v22). Reserved durably
 *  BEFORE the SAF picker opens, so no coin file can ever exist while
 *  the coins are still spendable by Bluetooth/export/QR. Confirmed
 *  (gone) as soon as the file write succeeds; a leftover batch after
 *  a crash is confirmed or reclaimed into pending, never to valid. */
data class FileOutCoin(val batch: String, val coin: Coin)
/** v33 outgoing file/QR metadata: receipt binding + reclaim delay.
 *  State: prepared (file not yet verified written), awaiting-receipt
 *  (file/QR delivered or shown), legacy (pre-v33 batch). */
data class OutgoingBatch(val batch: String, val kind: String,
    val createdAt: Long, val reclaimNotBefore: Long,
    var packageHash: String = "", var recipientPaymentFingerprint: String = "",
    var state: String = "prepared",
    /** v38 monotonic reclaim-clock anchors (ReclaimClockLogic). */
    var clock: ReclaimClockLogic.Anchors = ReclaimClockLogic.Anchors())

class Wallet(private val ctx: Context) {
    private val file = File(ctx.filesDir, "pq-wallet.txt")
    var valid = mutableListOf<Coin>()
    var pending = mutableListOf<PendingCoin>()
    var reservedIds = mutableSetOf<Long>()
    var qrOut = mutableListOf<QrOutCoin>()
    var fileOut = mutableListOf<FileOutCoin>()
    var outgoing = mutableMapOf<String, OutgoingBatch>()
    var transferId: String = ""
    var mayHaveReachedPeer = false
    var recipientFp = ""
    var receipts = mutableMapOf<String, Pair<Int, String>>() // transferId -> count,digest512
    /** v27 persisted quorum attempt (additive wallet line). Null in
     *  every pre-v27 wallet: old files load exactly as before. */
    var quorumAttempt: QuorumLogic.Attempt? = null
    /** Highest membership epoch + active validator URLs learned from
     *  a valid /servers table (additive wallet line). Bootstrap
     *  resilience if a user bootstrap slot is excluded/down. */
    var learnedValidators: QuorumLogic.LearnedTable? = null
    /** v31 durable pending-export metadata. Payload bytes live in a
     *  private temp file; this line binds batch/count/hash/mode so a
     *  crash/exit during SAF creation can retry or reclaim, never
     *  silently confirm a 0-byte destination. */
    var exportPendingBatch: String? = null
    var exportPendingCount: Int = 0
    var exportPendingSha256: String = ""
    var exportPendingMode: String = ""
    var exportPendingRecipientFp: String = ""
    var integrityOk = true
    var integrityError = ""
    /** v42 hardware state anchor (StateAnchor.kt): monotonic counter
     *  + SHA-512 of the canonical wallet state, encoded in the alias
     *  of a TEE/StrongBox Keystore key. 0/empty before first anchor. */
    var anchorCounter: Long = 0
    var anchorHash: String = ""
    var anchorLevel: String = ""
    /** True when this launch created the first anchor over a v41 (or
     *  fresh) state: trust-on-first-use, declared honestly. */
    var anchorMigrated = false
    private var anchoredFormat = false
    /** Last PQ-signed validator timestamp + monotonic anchor when it
     *  was obtained (v38). Extrapolated by elapsedRealtime it gives
     *  a trusted creation time for new outgoing batches. */
    var trustedServerTimeSec: Long = 0
    var trustedAtElapsedMs: Long = -1
    var trustedBootCount: Int = -1

    fun bootCount(): Int = try {
        Settings.Global.getInt(ctx.contentResolver, Settings.Global.BOOT_COUNT, -1)
    } catch (e: Exception) { -1 }
    fun elapsedMs(): Long = SystemClock.elapsedRealtime()

    /** Record a signed server timestamp (Online.trustedServerTime). */
    fun observeTrustedServerTime(serverTimeSec: Long) {
        if (serverTimeSec <= 0) return
        trustedServerTimeSec = serverTimeSec
        trustedAtElapsedMs = elapsedMs(); trustedBootCount = bootCount()
        try { save() } catch (e: Exception) { /* hint only */ }
    }

    /** Trusted now estimate from the last signed timestamp plus
     *  monotonic delta (same boot only), or 0 if none. */
    fun trustedNowEstimateSec(): Long {
        if (trustedServerTimeSec <= 0 || trustedAtElapsedMs < 0) return 0
        val bc = bootCount()
        if (bc >= 0 && trustedBootCount >= 0 && bc != trustedBootCount) return 0
        val delta = elapsedMs() - trustedAtElapsedMs
        if (delta < 0) return 0
        return trustedServerTimeSec + delta / 1000
    }

    private fun newClockAnchors(): ReclaimClockLogic.Anchors {
        val a = ReclaimClockLogic.Anchors(
            createdTrustedAtSec = trustedNowEstimateSec())
        ReclaimClockLogic.observe(a, elapsedMs(), bootCount(),
            System.currentTimeMillis() / 1000)
        return a
    }

    /** Accumulate monotonic time into every outgoing batch anchor.
     *  Called on load and before any reclaim decision; persists. */
    fun observeClock() {
        var changed = false
        for (meta in outgoing.values)
            if (ReclaimClockLogic.observe(meta.clock, elapsedMs(),
                    bootCount(), System.currentTimeMillis() / 1000))
                changed = true
        if (changed) try { save() } catch (e: Exception) { /* retry next time */ }
    }

    val spendable: Int get() = valid.count { it.id !in reservedIds }

    /** v20 clean wallet: a fresh install starts with ZERO coins.
     *  Coins only enter from node issuance / transfers / imports and
     *  stay pending until a validator rotates them. No demo balance. */
    @Synchronized
    fun load() {
        if (!file.exists()) {
            // Database deleted but anchor present: that is a rollback/
            // deletion, not a fresh wallet. Fail closed, delete nothing.
            val existing = try { StateAnchorKeystore.anchors() }
                catch (e: Exception) { emptyList() }
            if (existing.isNotEmpty()) {
                integrityOk = false
                integrityError = "wallet database is missing but its " +
                    "hardware state anchor exists (counter " +
                    "${existing.maxOf { it.counter }}): database deleted " +
                    "or app data restored inconsistently"
                return
            }
            try { save() } catch (e: Exception) {
                integrityOk = false
                integrityError = e.message ?: "state anchor unavailable"
            }
            return
        }
        // Recover a complete atomic-save tmp if main file is unreadable.
        val tmp = File(file.parentFile, file.name + ".tmp")
        val lines = file.readLines().map { it.trimEnd('\r') }
        val stored = lines.firstOrNull { it.startsWith("sha512=") }
            ?.removePrefix("sha512=")?.trim()?.lowercase()
        val bodyLines = lines.filter { !it.startsWith("sha512=") }
        val body = bodyLines.joinToString("\n")
        // Checksum must match; accept only canonical reconstructions of
        // the same body (trailing newline / CRLF variants from older saves).
        integrityOk = stored != null && listOf(body, "$body\n",
            bodyLines.joinToString("\r\n"), bodyLines.joinToString("\r\n") + "\r\n")
            .any { Crypto.sha512Hex(it.toByteArray()) == stored }
        if (!integrityOk) {
            integrityError = if (stored == null) "SHA-512 fingerprint missing"
                else "SHA-512 fingerprint mismatch"
            if (tmp.exists() && !tmp.readBytes().contentEquals(file.readBytes())) {
                // Last resort: valid tmp from interrupted atomic save.
                // Move (not copy) so recursive load cannot loop on it.
                val keep = file.readBytes()
                val tmpBytes = tmp.readBytes(); tmp.delete()
                file.writeBytes(tmpBytes)
                load()
                if (integrityOk) return
                file.writeBytes(keep) // tmp no better: restore original, fail closed
                integrityOk = false
            }
            return // fail closed: caller blocks spending
        }
        for (l in lines) {
          try {
            if (l.isEmpty() || l.startsWith("sha512=")) continue
            val p = l.split("//")
            when {
                l == "stateanchor=1" -> {
                    require(!anchoredFormat) { "duplicate state anchor marker" }
                    anchoredFormat = true
                }
                // NOTE: id is p[0] after prefix; parsing the whole line
                // ("123//seed".toLong()) was the v5/v6 reopen bug.
                l.startsWith("valid=") && p.size == 2 -> {
                    require(p[1].matches(Regex("[0-9a-fA-F]{64}"))) { "invalid seed" }
                    valid += Coin(p[0].removePrefix("valid=").toLong(), p[1].lowercase())
                }
                l.startsWith("pending=") && p.size == 4 -> {
                    require(p[1].matches(Regex("[0-9a-fA-F]{64}"))) { "invalid seed" }
                    require(p[2].matches(Regex("[0-9a-fA-F]{64}"))) { "invalid seed" }
                    pending += PendingCoin(p[0].removePrefix("pending=").toLong(), p[1], p[2], p[3])
                }
                l.startsWith("qrout=") && p.size == 3 -> {
                    require(p[2].matches(Regex("[0-9a-fA-F]{64}"))) { "invalid seed" }
                    val batch = p[0].removePrefix("qrout=")
                    require(batch.matches(Regex("[A-Za-z0-9-]{8,64}"))) { "invalid QR batch" }
                    qrOut += QrOutCoin(batch, Coin(p[1].toLong(), p[2].lowercase()))
                }
                l.startsWith("fileout=") && p.size == 3 -> {
                    require(p[2].matches(Regex("[0-9a-fA-F]{64}"))) { "invalid seed" }
                    val batch = p[0].removePrefix("fileout=")
                    require(batch.matches(Regex("[A-Za-z0-9-]{8,64}"))) { "invalid file batch" }
                    fileOut += FileOutCoin(batch, Coin(p[1].toLong(), p[2].lowercase()))
                }
                l.startsWith("reserved=") && l.length > 9 ->
                    reservedIds += l.removePrefix("reserved=").split(",").map { it.toLong() }
                l.startsWith("transfer=") -> transferId = l.removePrefix("transfer=")
                l.startsWith("mayreach=") -> mayHaveReachedPeer = l.removePrefix("mayreach=") == "1"
                l.startsWith("recipient=") -> recipientFp = l.removePrefix("recipient=")
                l.startsWith("receipt=") && p.size == 3 ->
                    receipts[p[0].removePrefix("receipt=")] = p[1].toInt() to p[2]
                // v27 additive line; absent in old wallets. Checked by
                // prefix only: participant urls contain "//".
                l.startsWith("quorumattempt=") -> {
                    require(quorumAttempt == null) { "duplicate quorum attempt" }
                    quorumAttempt = QuorumLogic.decodeAttempt(l)
                }
                l.startsWith("exportpending=") && p.size == 5 -> {
                    exportPendingBatch = p[0].removePrefix("exportpending=")
                    exportPendingCount = p[1].toInt()
                    exportPendingSha256 = p[2]
                    exportPendingMode = p[3]
                    exportPendingRecipientFp = p[4]
                    require(exportPendingBatch!!.matches(Regex("[A-Za-z0-9-]{8,64}")))
                    require(exportPendingCount > 0)
                    require(exportPendingSha256.matches(Regex("[0-9a-f]{64}")))
                    require(exportPendingMode in setOf("sealed", "password"))
                }
                l.startsWith("trustedtime=") && p.size == 3 -> {
                    trustedServerTimeSec = p[0].removePrefix("trustedtime=").toLong()
                    trustedAtElapsedMs = p[1].toLong(); trustedBootCount = p[2].toInt()
                }
                l.startsWith("outgoing=") && (p.size == 7 || p.size == 12) -> {
                    val batch = p[0].removePrefix("outgoing=")
                    require(batch.matches(Regex("[A-Za-z0-9-]{8,64}")))
                    require(p[1] in setOf("file", "qr"))
                    require(p[4] == "-" || p[4].matches(Regex("[0-9a-f]{128}")))
                    require(p[5] == "-" || p[5].matches(Regex("[0-9a-f]{16}")))
                    require(p[6] in setOf("prepared", "awaiting-receipt", "legacy"))
                    val clock = if (p.size == 12) ReclaimClockLogic.Anchors(
                        accumulatedMs = p[7].toLong(), lastElapsedMs = p[8].toLong(),
                        lastBootCount = p[9].toInt(),
                        createdTrustedAtSec = p[10].toLong(),
                        lastWallSec = p[11].toLong())
                    else ReclaimClockLogic.Anchors() // pre-v38: anchors start now
                    require(outgoing.put(batch, OutgoingBatch(batch, p[1],
                        p[2].toLong(), p[3].toLong(),
                        if (p[4] == "-") "" else p[4],
                        if (p[5] == "-") "" else p[5], p[6], clock)) == null) {
                        "duplicate outgoing batch" }
                }
                l.startsWith("learnedvalidators=") -> {
                    require(learnedValidators == null) { "duplicate learned validators" }
                    learnedValidators = QuorumLogic.decodeLearned(l)
                }
                else -> throw IllegalArgumentException("unknown wallet line")
            }
          } catch (e: Exception) {
              integrityOk = false; integrityError = "invalid wallet line: ${e.message}"
          } // malformed line: fail closed, never crash startup
        }
        if (integrityOk) {
            val ids = valid.map { it.id } + pending.map { it.id } +
                qrOut.map { it.coin.id } + fileOut.map { it.coin.id }
            if (ids.size != ids.toSet().size || ids.any { it <= 0 }) {
                integrityOk = false; integrityError = "duplicate or invalid coin ids"
            }
        }
        // v42: hardware anchor check BEFORE any coin operation. A
        // database rollback or out-of-app modification fails closed
        // here; coins are never deleted by this check.
        if (integrityOk) checkStateAnchor()
    }

    /** Startup anchor verification / crash recovery / v41 migration. */
    private fun checkStateAnchor() {
        val currentHash = stateHash(canonicalBody())
        val anchors = try { StateAnchorKeystore.anchors() }
            catch (e: Exception) {
                integrityOk = false
                integrityError = "hardware state anchor unreadable: " +
                    (e.message ?: e.javaClass.simpleName)
                return
            }
        when (val d = StateAnchorLogic.decide(anchors, currentHash,
                anchoredFormat)) {
            is StateAnchorLogic.Decision.Ok -> {
                // The surviving anchor must really be hardware-backed.
                val level = try {
                    StateAnchorKeystore.hardwareLevel(
                        StateAnchorLogic.aliasOf(d.counter, currentHash))
                } catch (e: Exception) { null }
                if (level == null) {
                    integrityOk = false
                    integrityError = "wallet state anchor is not " +
                        "hardware-backed (TEE/StrongBox): coin " +
                        "operations blocked"
                    return
                }
                anchorCounter = d.counter; anchorHash = currentHash
                anchorLevel = level
                // Crash-recovery cleanup of the interrupted side. A
                // failed delete is retried at next startup/save; the
                // state itself is already verified.
                for (alias in d.deleteAliases)
                    try { StateAnchorKeystore.delete(alias) }
                    catch (_: Exception) {}
            }
            is StateAnchorLogic.Decision.Migrate -> {
                // v41 -> v42 install-over (or fresh state): anchor the
                // existing state as-is. Trust-on-first-use: tampering
                // before this upgrade is not detectable, by definition.
                anchorMigrated = true
                try { save() } catch (e: Exception) {
                    integrityOk = false
                    integrityError = e.message ?: "state anchor unavailable"
                }
            }
            is StateAnchorLogic.Decision.Tamper -> {
                integrityOk = false; integrityError = d.reason
            }
        }
    }

    /** Canonical, versioned serialization of ALL security-relevant
     *  wallet state: every coin (id+seed) in every status, BT
     *  reservation/transfer/receipts, QR/file outgoing batches with
     *  receipt binding and reclaim-clock anchors, quorum attempt,
     *  learned validators, pending-export binding, trusted-time
     *  anchor. Sorted everywhere, so the hash is a function of the
     *  state, not of line order in the file. */
    fun canonicalBody(): String = WalletCanonical.body(
        valid, pending, reservedIds, qrOut, fileOut, transferId,
        mayHaveReachedPeer, recipientFp, receipts, quorumAttempt,
        learnedValidators, exportPendingBatch, exportPendingCount,
        exportPendingSha256, exportPendingMode, exportPendingRecipientFp,
        trustedServerTimeSec, trustedAtElapsedMs, trustedBootCount,
        outgoing)

    /** Digest of security-relevant state outside the wallet file:
     *  identity keypair file, payment-key file (public header +
     *  PIN-encrypted secret), trusted-contacts file, and the
     *  security preferences (PIN hash/salts, bootstrap slots,
     *  clean-wallet flag). Swapping any of them without going
     *  through the app breaks the anchor hash. UI-only state is
     *  not included. Callers that mutate these files must call
     *  [save] afterwards to advance the anchor. */
    private fun externalStateDigest(): String {
        fun fileDigest(name: String): String {
            val f = File(ctx.filesDir, name)
            return if (f.exists()) Crypto.sha512Hex(f.readBytes()) else "-"
        }
        val prefs = ctx.getSharedPreferences("pqdemo", Context.MODE_PRIVATE)
        val prefBody = listOf("bootstrap_0", "bootstrap_1", "bootstrap_2",
            "bootstrap_3", "clean_wallet_v20", "paykey_salt", "pin_hash",
            "pin_salt").joinToString("\n") { k ->
            "$k=${prefs.all[k]?.toString() ?: "-"}"
        }
        return "identity=${fileDigest("pq-identity.bin")}\n" +
            "paymentkey=${fileDigest("pq-payment-key.bin")}\n" +
            "contacts=${fileDigest("pq-contacts.txt")}\n" +
            "prefs=${Crypto.sha512Hex(prefBody.toByteArray())}"
    }

    fun stateHash(body: String = canonicalBody()): String =
        Crypto.sha512Hex(("OCCPQ-STATE-ANCHOR/1\n" + body +
            "\n--external--\n" + externalStateDigest()).toByteArray())

    /**
     * Persist state and advance the hardware anchor. EVERY coin
     * mutation in the app funnels through here (import, Verify
     * rotation, Bluetooth reserve/send/receive/retry, QR/file
     * reserve/confirm/reclaim/receipt, export-pending binding,
     * clock/trusted-time updates), and callers that mutate the
     * external files/preferences in [externalStateDigest] call save()
     * right after, so no path mutates state without advancing the
     * anchor. Order is the crash-safety argument:
     *   1. create next anchor key (counter+1, new hash) in TEE,
     *   2. write database atomically (tmp + fsync + rename),
     *   3. delete previous anchor key.
     * Crash before 2: startup sees two anchors, database at the old
     * hash, deletes the pending anchor; the mutation never returned,
     * so nothing was externalized from it. Crash after 2: database
     * at the new hash, startup deletes the old anchor. Completed
     * save: only the newest anchor exists, so restoring any older
     * database (same phone or another phone, where the TEE anchor
     * key cannot be copied at all) fails the startup check.
     * Unchanged state hash: no rotation, database rewritten as-is.
     */
    @Synchronized
    fun save() {
        require(integrityOk) {
            "wallet integrity compromised: $integrityError" }
        val body = canonicalBody()
        val hash = stateHash(body)
        if (hash == anchorHash && anchorCounter > 0) {
            writeDb(body); return
        }
        val existing = StateAnchorKeystore.anchors()
        if (anchorCounter == 0L) {
            // First anchor ever (fresh or v41 migration): an anchor
            // already present here means load() was bypassed or state
            // was restored inconsistently. Never delete evidence.
            require(existing.isEmpty()) {
                "wallet state anchor already exists but was not " +
                "verified at startup: coin operations blocked" }
        } else {
            // Clean stale anchors from an interrupted earlier commit
            // before creating the next one, so counters never fork.
            for (a in existing) {
                if (a.counter == anchorCounter && a.hashHex == anchorHash)
                    continue
                StateAnchorKeystore.delete(a.alias)
            }
        }
        val newCounter = anchorCounter + 1
        val level = StateAnchorKeystore.create(newCounter, hash)
        try {
            writeDb(body)
        } catch (e: Exception) {
            // Database not committed: remove the pending anchor so
            // startup does not have to guess. If even that fails,
            // startup crash-recovery deletes it (database still at
            // the old hash).
            try {
                StateAnchorKeystore.delete(
                    StateAnchorLogic.aliasOf(newCounter, hash))
            } catch (_: Exception) {}
            throw e
        }
        val oldCounter = anchorCounter; val oldHash = anchorHash
        anchorCounter = newCounter; anchorHash = hash; anchorLevel = level
        anchoredFormat = true
        if (oldCounter > 0) {
            try {
                StateAnchorKeystore.delete(
                    StateAnchorLogic.aliasOf(oldCounter, oldHash))
            } catch (_: Exception) {
                // Startup recovery deletes it: database already
                // matches the newest anchor.
            }
        }
    }

    private fun writeDb(body: String) {
        // Atomic save: crash/power loss mid-write must not corrupt wallet.
        val tmp = File(file.parentFile, file.name + ".tmp")
        java.io.FileOutputStream(tmp).use { out ->
            out.write("sha512=${Crypto.sha512Hex(body.toByteArray())}\n$body\n".toByteArray())
            out.flush(); out.fd.sync()
        }
        if (!tmp.renameTo(file)) {
            java.io.FileOutputStream(file).use { out ->
                out.write(tmp.readBytes()); out.flush(); out.fd.sync()
            }
            tmp.delete()
        }
        // Best-effort directory fsync so the rename itself is durable.
        try {
            java.io.RandomAccessFile(file.parentFile, "r").use {
                it.channel.force(true)
            }
        } catch (_: Exception) {}
    }

    /** One-time v20 migration: drop every pre-v20 demo coin and all
     *  transfer state, keeping identity, PIN, payment key and contacts
     *  (those live outside this file). Writes a fresh empty wallet with
     *  a valid SHA-512 fingerprint. */
    fun resetToEmpty() {
        require(integrityOk) {
            "wallet integrity compromised: refusing to reset" }
        valid.clear(); pending.clear(); reservedIds.clear(); qrOut.clear(); fileOut.clear()
        outgoing.clear()
        transferId = ""; mayHaveReachedPeer = false; recipientFp = ""
        receipts.clear(); quorumAttempt = null
        exportPendingBatch = null; exportPendingCount = 0
        exportPendingSha256 = ""; exportPendingMode = ""; exportPendingRecipientFp = ""
        integrityOk = true; integrityError = ""
        save()
    }

    fun takeSpendable(n: Int): List<Coin> = valid.filter { it.id !in reservedIds }.take(n)

    fun containsId(id: Long): Boolean =
        valid.any { it.id == id } || pending.any { it.id == id } ||
            qrOut.any { it.coin.id == id } || fileOut.any { it.coin.id == id }

    /** v21 QR double-spend fix (Daniele): generating/showing a QR
     *  payment deducts the coins DURABLY before the code is shown.
     *  A bearer QR can be scanned/photographed without any sender
     *  confirmation, so the coins must leave the spendable balance
     *  at generation time, not at "Confirm delivery". */
    fun reserveForQr(n: Int): Pair<String, List<Coin>> {
        require(integrityOk) { "wallet integrity compromised" }
        require(n in 1..10 && n <= spendable) { "coins not available" }
        val coins = takeSpendable(n)
        require(coins.size == n) { "coins not available" }
        val batch = UUID.randomUUID().toString()
        val ids = coins.map { it.id }.toSet()
        valid.removeAll { it.id in ids }
        qrOut += coins.map { QrOutCoin(batch, it) }
        val now = System.currentTimeMillis() / 1000
        outgoing[batch] = OutgoingBatch(batch, "qr", now,
            DeliveryReceiptLogic.reclaimNotBefore(now), state = "awaiting-receipt",
            clock = newClockAnchors())
        try { save() } catch (e: Exception) {
            qrOut.removeAll { it.batch == batch }; outgoing.remove(batch); valid += coins
            throw e
        }
        return batch to coins
    }

    /** Receiver got the QR: reserved coins are simply gone. */
    fun confirmQrDelivery(batch: String): Int {
        val coins = qrOut.filter { it.batch == batch }.map { it.coin }
        if (coins.isEmpty()) return 0
        val meta = outgoing.remove(batch)
        qrOut.removeAll { it.batch == batch }
        try { save() } catch (e: Exception) {
            qrOut += coins.map { QrOutCoin(batch, it) }
            if (meta != null) outgoing[batch] = meta
            throw e
        }
        return coins.size
    }

    /** Reclaim a QR that was shown but (supposedly) not used. The
     *  coins do NOT return to valid: they go to pending with a fresh
     *  seed, so only a validator rotation can make them spendable.
     *  If the receiver already scanned and redeemed them, the old
     *  seed no longer matches the registry and Verify will never
     *  rotate them back: no false coins re-enter the wallet. */
    fun reclaimQr(batch: String, trustedNowSec: Long = 0): Int {
        val coins = qrOut.filter { it.batch == batch }.map { it.coin }
        if (coins.isEmpty()) return 0
        requireReclaimAllowed(batch, trustedNowSec)
        val meta = outgoing.remove(batch)
        qrOut.removeAll { it.batch == batch }
        val added = coins.map { c ->
            val ns = randomSeed()
            PendingCoin(c.id, c.seedHex, ns, Crypto.sha512Hex(ns.toByteArray()))
        }
        pending += added
        try { save() } catch (e: Exception) {
            pending.removeAll(added); qrOut += coins.map { QrOutCoin(batch, it) }
            if (meta != null) outgoing[batch] = meta
            throw e
        }
        return coins.size
    }

    /** v22 file-export double-spend fix (same principle as v21 QR):
     *  reserve the coins DURABLY before the SAF picker opens and
     *  before any export file can exist. Until the batch is resolved
     *  the coins are out of valid/spendable, and containsId() rejects
     *  re-importing them (e.g. our own vault file) as duplicates. */
    fun reserveForFile(n: Int): Pair<String, List<Coin>> {
        require(integrityOk) { "wallet integrity compromised" }
        require(n >= 1 && n <= spendable) { "coins not available" }
        val coins = takeSpendable(n)
        require(coins.size == n) { "coins not available" }
        val batch = UUID.randomUUID().toString()
        val ids = coins.map { it.id }.toSet()
        valid.removeAll { it.id in ids }
        fileOut += coins.map { FileOutCoin(batch, it) }
        val now = System.currentTimeMillis() / 1000
        outgoing[batch] = OutgoingBatch(batch, "file", now,
            DeliveryReceiptLogic.reclaimNotBefore(now), clock = newClockAnchors())
        try { save() } catch (e: Exception) {
            fileOut.removeAll { it.batch == batch }; outgoing.remove(batch); valid += coins
            throw e
        }
        return batch to coins
    }

    /** Picker cancelled BEFORE any file was written in this process:
     *  the payload only ever existed in memory and is discarded by
     *  the caller, so returning the coins to valid cannot create a
     *  double spend. NEVER call this after a file write succeeded
     *  or may have succeeded. */
    fun releaseFileReservation(batch: String): Int {
        val coins = fileOut.filter { it.batch == batch }.map { it.coin }
        if (coins.isEmpty()) return 0
        val meta = outgoing.remove(batch)
        fileOut.removeAll { it.batch == batch }; valid += coins
        try { save() } catch (e: Exception) {
            valid.removeAll { it.id in coins.map { c -> c.id }.toSet() }
            fileOut += coins.map { FileOutCoin(batch, it) }
            if (meta != null) outgoing[batch] = meta
            throw e
        }
        return coins.size
    }

    /** The export file was written (or the user confirms a leftover
     *  batch was delivered): reserved coins are simply gone. */
    fun confirmFileDelivery(batch: String): Int {
        val coins = fileOut.filter { it.batch == batch }.map { it.coin }
        if (coins.isEmpty()) return 0
        val meta = outgoing.remove(batch)
        fileOut.removeAll { it.batch == batch }
        try { save() } catch (e: Exception) {
            fileOut += coins.map { FileOutCoin(batch, it) }
            if (meta != null) outgoing[batch] = meta
            throw e
        }
        return coins.size
    }

    /** Reclaim a reserved file export that was (supposedly) never
     *  delivered. Like QR reclaim, coins do NOT return to valid:
     *  they go to pending with a fresh seed, so only a validator
     *  rotation can make them spendable. If the file did reach
     *  someone and was redeemed, Verify will never rotate them. */
    fun reclaimFile(batch: String, trustedNowSec: Long = 0): Int {
        val coins = fileOut.filter { it.batch == batch }.map { it.coin }
        if (coins.isEmpty()) return 0
        requireReclaimAllowed(batch, trustedNowSec)
        val added = coins.map { c ->
            val ns = randomSeed()
            PendingCoin(c.id, c.seedHex, ns, Crypto.sha512Hex(ns.toByteArray()))
        }
        val meta = outgoing.remove(batch)
        fileOut.removeAll { it.batch == batch }; pending += added
        try { save() } catch (e: Exception) {
            pending.removeAll(added)
            fileOut += coins.map { FileOutCoin(batch, it) }
            if (meta != null) outgoing[batch] = meta
            throw e
        }
        return coins.size
    }

    /** Bind prepared/awaiting outgoing batch to exact package/QR hash
     *  and intended recipient payment fingerprint (empty = password). */
    fun updateOutgoing(batch: String, packageHash: String,
                       recipientPaymentFingerprint: String, state: String) {
        val meta = outgoing[batch] ?: return
        val oldHash = meta.packageHash; val oldFp = meta.recipientPaymentFingerprint
        val oldState = meta.state
        meta.packageHash = packageHash
        meta.recipientPaymentFingerprint = recipientPaymentFingerprint
        meta.state = state
        try { save() } catch (e: Exception) {
            meta.packageHash = oldHash; meta.recipientPaymentFingerprint = oldFp
            meta.state = oldState; throw e
        }
    }

    /** Pre-v33 reserved batches get conservative first-seen metadata:
     *  reclaim delay starts at upgrade, never retroactively expires. */
    fun ensureOutgoingMetadata(now: Long = System.currentTimeMillis() / 1000) {
        var changed = false
        for (batch in qrOut.map { it.batch }.toSet())
            if (batch !in outgoing) {
                outgoing[batch] = OutgoingBatch(batch, "qr", now,
                    DeliveryReceiptLogic.reclaimNotBefore(now), state = "legacy",
                    clock = newClockAnchors())
                changed = true
            }
        for (batch in fileOut.map { it.batch }.toSet())
            if (batch !in outgoing) {
                outgoing[batch] = OutgoingBatch(batch, "file", now,
                    DeliveryReceiptLogic.reclaimNotBefore(now), state = "legacy",
                    clock = newClockAnchors())
                changed = true
            }
        // Drop metadata whose batch no longer exists (confirmed/reclaimed
        // by an older build after a downgrade/upgrade cycle).
        val live = qrOut.map { it.batch }.toSet() + fileOut.map { it.batch }.toSet()
        if (outgoing.keys.retainAll(live)) changed = true
        if (changed) save()
    }

    /** v38: wall-clock time never unlocks reclaim (advancing the
     *  device clock was a bypass). Monotonic accumulation or a
     *  signed server timestamp anchored before creation decides. */
    fun requireReclaimAllowed(batch: String, trustedNowSec: Long = 0) {
        ensureOutgoingMetadata()
        observeClock()
        val meta = outgoing[batch] ?: throw IllegalStateException(
            "outgoing batch metadata missing; reclaim blocked")
        val trusted = maxOf(trustedNowSec, trustedNowEstimateSec())
        require(ReclaimClockLogic.allowed(meta.clock, trusted)) {
            "reclaim is blocked for 7 days after export so a signed " +
            "delivery receipt or recipient Verify can arrive first; " +
            "changing the device clock does not unlock it" }
    }

    fun reclaimAllowedNow(batch: String): Boolean {
        observeClock()
        val meta = outgoing[batch] ?: return false
        return ReclaimClockLogic.allowed(meta.clock, trustedNowEstimateSec())
    }

    fun addPending(coins: List<Coin>): Int {
        require(integrityOk) { "wallet integrity compromised" }
        var added = 0
        for (c in coins) {
            if (containsId(c.id)) continue
            val ns = randomSeed()
            pending += PendingCoin(c.id, c.seedHex, ns, Crypto.sha512Hex(ns.toByteArray()))
            added++
        }
        if (added > 0) save()
        return added
    }

    companion object {
        fun randomSeed(): String =
            ByteArray(32).also { Crypto.random.nextBytes(it) }.joinToString("") { "%02x".format(it) }
        fun randomId(): Long {
            var v = 0L; while (v <= 0) v = Crypto.random.nextLong() and Long.MAX_VALUE; return v
        }
        fun coinsTxt(coins: List<Coin>): ByteArray =
            coins.joinToString("") { "${it.id}//${it.seedHex}\n" }.toByteArray()
        fun parseCoinsTxt(bytes: ByteArray): List<Coin> {
            val out = mutableListOf<Coin>(); val seen = mutableSetOf<Long>()
            for (raw in String(bytes, Charsets.UTF_8).split("\n")) {
                val l = raw.trimEnd('\r'); if (l.isEmpty()) continue
                val p = l.split("//"); require(p.size == 2) { "invalid coin line" }
                require(p[0].matches(Regex("[1-9][0-9]*"))) { "invalid id" }
                require(p[1].matches(Regex("[0-9a-fA-F]{64}"))) { "invalid seed" }
                val id = p[0].toLong(); require(seen.add(id)) { "duplicate id" }
                out += Coin(id, p[1].lowercase())
            }
            require(out.isNotEmpty() && out.size <= 50_000) { "invalid coin count" }
            return out
        }
        /** Signed package exactly 4 entries, as BT-v4 §6 (PQ primitives). */
        fun signedPackage(coins: List<Coin>, transferId: String, id: Protocol.Identity): ByteArray {
            val coinsBytes = coinsTxt(coins)
            val msg = "OFFCHAINCOIN-PQ-COIN-BATCH/1|$transferId|".toByteArray() + coinsBytes
            val sig = PqIdentityHelper.sign(id.signSk, id.signPk, msg)
            val bos = ByteArrayOutputStream()
            ZipOutputStream(bos).use { z ->
                fun put(name: String, b: ByteArray) { z.putNextEntry(ZipEntry(name)); z.write(b); z.closeEntry() }
                put("coins.txt", coinsBytes); put("signature.bin", sig)
                put("pubkey.bin", id.signPk); put("transfer-id.txt", transferId.toByteArray())
            }
            return bos.toByteArray()
        }
        data class Opened(val coins: List<Coin>, val transferId: String, val signPk: ByteArray)
        // Governance CLI `test-seal` diagnostic plaintext. Reaching this
        // check means decryptKem authentication already passed, so name
        // that explicitly instead of a generic invalid-package error:
        // it separates a working server-encap -> app-decap path from a
        // single bad endowment ciphertext.
        const val DIAGNOSTIC_TEST_SEAL_MARKER =
            "OFFCHAINCOIN-PQ-DIAGNOSTIC-TEST-SEAL/1"
        fun openSignedPackage(zip: ByteArray, expectedPk: ByteArray? = null): Opened {
            require(!String(zip, Charsets.US_ASCII)
                .startsWith(DIAGNOSTIC_TEST_SEAL_MARKER)) {
                "diagnostic test seal OK: authentication passed, " +
                    "no coins in this file"
            }
            val entries = mutableMapOf<String, ByteArray>()
            ZipInputStream(ByteArrayInputStream(zip)).use { z ->
                var e = z.nextEntry
                while (e != null) {
                    require(entries.put(e.name, z.readBytes()) == null) { "duplicate entry" }
                    e = z.nextEntry
                }
            }
            require(entries.keys == setOf("coins.txt", "signature.bin", "pubkey.bin", "transfer-id.txt")) {
                "invalid package"
            }
            val tid = String(entries["transfer-id.txt"]!!, Charsets.US_ASCII)
            require(tid.length <= 64 && UUID.fromString(tid).toString() == tid) { "invalid transfer id" }
            val pk = entries["pubkey.bin"]!!
            require(pk.size == PqIdentityHelper.SIGN_PK_BYTES) { "invalid public key" }
            if (expectedPk != null) require(pk.contentEquals(expectedPk)) { "public key differs from handshake" }
            val msg = "OFFCHAINCOIN-PQ-COIN-BATCH/1|$tid|".toByteArray() + entries["coins.txt"]!!
            require(PqIdentityHelper.verify(pk, msg, entries["signature.bin"]!!)) { "invalid signature" }
            return Opened(parseCoinsTxt(entries["coins.txt"]!!), tid, pk)
        }
        // Password encryption for file/share export: AES-256-GCM, PBKDF2-HmacSHA512.
        fun encryptPassword(data: ByteArray, password: String): ByteArray {
            val salt = ByteArray(16).also { Crypto.random.nextBytes(it) }
            val nonce = ByteArray(12).also { Crypto.random.nextBytes(it) }
            val key = derive(password, salt)
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            return "OCCPQENC1".toByteArray() + salt + nonce + c.doFinal(data)
        }
        fun decryptPassword(data: ByteArray, password: String): ByteArray {
            require(data.size > 9 + 16 + 12 && String(data.copyOfRange(0, 9)) == "OCCPQENC1") {
                "unrecognized file"
            }
            val salt = data.copyOfRange(9, 25); val nonce = data.copyOfRange(25, 37)
            val key = derive(password, salt)
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            return c.doFinal(data.copyOfRange(37, data.size))
        }
        private fun derive(password: String, salt: ByteArray): ByteArray =
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512")
                .generateSecret(PBEKeySpec(password.toCharArray(), salt, 120_000, 256)).encoded
        // Loop-KEM sealed export (payment key): no password, only the
        // recipient's private key opens it. Format:
        // "OCCPQKEM1" + recipientFingerprint(16 ascii) + kemCt(2189)
        // + Crypto.seal(ss, signedPackage). Fingerprint in clear only
        // for auto-detection / wrong-recipient error; contents sealed.
        const val KEM_MAGIC = "OCCPQKEM1"
        fun isKemSealed(data: ByteArray): Boolean =
            data.size > KEM_MAGIC.length + 16 &&
                String(data.copyOfRange(0, KEM_MAGIC.length)) == KEM_MAGIC
        fun isPasswordSealed(data: ByteArray): Boolean =
            data.size > 9 && String(data.copyOfRange(0, 9)) == "OCCPQENC1"
        fun encryptKem(data: ByteArray, recipientPk: ByteArray): ByteArray {
            val enc = PqIdentityHelper.encap(recipientPk)
            val sealed = Crypto.seal(enc.sharedSecret, data); enc.sharedSecret.fill(0)
            return KEM_MAGIC.toByteArray() +
                Crypto.fingerprint(recipientPk).toByteArray(Charsets.US_ASCII) +
                enc.ciphertext + sealed
        }
        fun decryptKem(data: ByteArray, recipientSk: ByteArray, myFingerprint: String): ByteArray {
            require(isKemSealed(data)) { "not a sealed payment file" }
            val fp = String(data.copyOfRange(KEM_MAGIC.length, KEM_MAGIC.length + 16),
                Charsets.US_ASCII)
            require(fp == myFingerprint) {
                "sealed to payment key $fp, but this phone's current " +
                    "payment key is $myFingerprint" }
            val ctStart = KEM_MAGIC.length + 16
            require(data.size > ctStart + PqIdentityHelper.KEM_CT_BYTES) { "truncated sealed file" }
            val ct = data.copyOfRange(ctStart, ctStart + PqIdentityHelper.KEM_CT_BYTES)
            val sealed = data.copyOfRange(ctStart + PqIdentityHelper.KEM_CT_BYTES, data.size)
            val ss = PqIdentityHelper.decap(recipientSk, ct)
            val pt = Crypto.open(ss, sealed)
            if (pt == null) { ss.fill(0); throw IllegalArgumentException(
                "sealed file authentication failed (tampered, " +
                    "incomplete download, or wrong key)") }
            // The signed coin package is a ZIP. Node endowments sealed
            // by the first governance server build authenticated under
            // the same shared secret but used ChaCha20 counter 0, so
            // the counter-1 plaintext is garbage despite a valid MAC.
            // Fall back to counter 0 only when counter 1 does not yield
            // a ZIP and counter 0 does; MAC verification is identical.
            fun isZip(b: ByteArray) = b.size >= 4 &&
                b[0] == 'P'.code.toByte() && b[1] == 'K'.code.toByte() &&
                b[2] == 3.toByte() && b[3] == 4.toByte()
            if (isZip(pt)) { ss.fill(0); return pt }
            val legacy = Crypto.openLegacyCounter0(ss, sealed); ss.fill(0)
            return if (legacy != null && isZip(legacy)) legacy else pt
        }
        fun generatePassword(): String {
            val chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
            return (1..16).map { chars[Crypto.random.nextInt(chars.length)] }.joinToString("")
        }
    }
}

/** Pure canonical wallet-state serialization (see Wallet.canonicalBody).
 *  Kept Android-free so unit tests can prove order-independence and
 *  single-field tamper sensitivity of the anchored hash. */
object WalletCanonical {
    fun body(
        valid: List<Coin>, pending: List<PendingCoin>,
        reservedIds: Set<Long>, qrOut: List<QrOutCoin>,
        fileOut: List<FileOutCoin>, transferId: String,
        mayHaveReachedPeer: Boolean, recipientFp: String,
        receipts: Map<String, Pair<Int, String>>,
        quorumAttempt: QuorumLogic.Attempt?,
        learnedValidators: QuorumLogic.LearnedTable?,
        exportPendingBatch: String?, exportPendingCount: Int,
        exportPendingSha256: String, exportPendingMode: String,
        exportPendingRecipientFp: String, trustedServerTimeSec: Long,
        trustedAtElapsedMs: Long, trustedBootCount: Int,
        outgoing: Map<String, OutgoingBatch>
    ): String = buildString {
        append("stateanchor=1\n")
        valid.sortedBy { it.id }.forEach {
            append("valid=${it.id}//${it.seedHex}\n") }
        pending.sortedBy { it.id }.forEach {
            append("pending=${it.id}//${it.oldSeed}//${it.newSeed}//${it.hashNew}\n") }
        if (reservedIds.isNotEmpty())
            append("reserved=${reservedIds.sorted().joinToString(",")}\n")
        qrOut.sortedWith(compareBy({ it.batch }, { it.coin.id })).forEach {
            append("qrout=${it.batch}//${it.coin.id}//${it.coin.seedHex}\n") }
        fileOut.sortedWith(compareBy({ it.batch }, { it.coin.id })).forEach {
            append("fileout=${it.batch}//${it.coin.id}//${it.coin.seedHex}\n") }
        if (transferId.isNotEmpty()) append("transfer=$transferId\n")
        append("mayreach=${if (mayHaveReachedPeer) 1 else 0}\n")
        if (recipientFp.isNotEmpty()) append("recipient=$recipientFp\n")
        receipts.entries.sortedBy { it.key }.forEach { (k, v) ->
            append("receipt=$k//${v.first}//${v.second}\n") }
        quorumAttempt?.let { append(QuorumLogic.encodeAttempt(it) + "\n") }
        learnedValidators?.let { append(QuorumLogic.encodeLearned(it) + "\n") }
        exportPendingBatch?.let {
            append("exportpending=$it//$exportPendingCount//$exportPendingSha256//$exportPendingMode//$exportPendingRecipientFp\n")
        }
        if (trustedServerTimeSec > 0)
            append("trustedtime=$trustedServerTimeSec//$trustedAtElapsedMs//$trustedBootCount\n")
        outgoing.values.sortedBy { it.batch }.forEach {
            append("outgoing=${it.batch}//${it.kind}//${it.createdAt}//${it.reclaimNotBefore}//" +
                "${it.packageHash.ifEmpty { "-" }}//" +
                "${it.recipientPaymentFingerprint.ifEmpty { "-" }}//${it.state}//" +
                "${it.clock.accumulatedMs}//${it.clock.lastElapsedMs}//" +
                "${it.clock.lastBootCount}//${it.clock.createdTrustedAtSec}//" +
                "${it.clock.lastWallSec}\n")
        }
    }.trimEnd('\n')
}
