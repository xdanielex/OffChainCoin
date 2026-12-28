package dev.offchaincoin.pqdemo

import android.content.Context
import android.util.Base64
import dev.offchaincoin.pq.PqIdentityHelper
import java.io.File
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import java.security.MessageDigest

/**
 * Payment key: a dedicated loop-KEM keypair for receiving sealed coin
 * files (Export Coin sealed to a contact / to self as vault backup).
 * Separate from the Bluetooth identity keypair so it can be shared as a
 * stable receiving key and regenerated independently.
 *
 * Public payload (QR / file / text), English, versioned:
 *   OCCPQKEY1//<fingerprint16>//<kemPk base64url>
 * The fingerprint is verified against the key on import; compare it
 * out of band before trusting a contact (the QR itself is unsigned,
 * like the coin QR: a substituted QR seals coins to someone else).
 *
 * Private key at rest: AES-256-GCM encrypted with a key derived from
 * the wallet PIN (PBKDF2-HmacSHA512, salt in prefs), in app-private
 * storage. It is only decrypted in memory after PIN unlock.
 * Loop KEM is NOT audited; do not call it post-quantum.
 */
class PaymentKey(private val ctx: Context) {
    private val file = File(ctx.filesDir, "pq-payment-key.bin")
    var publicKey: ByteArray? = null
        private set
    private var secretKey: ByteArray? = null

    val fingerprint: String? get() = publicKey?.let { Crypto.fingerprint(it) }
    val exists: Boolean get() = file.exists()

    /** Load existing key (decrypting sk with [pinKey]) or generate one. */
    @Synchronized
    fun loadOrCreate(pinKey: ByteArray) {
        if (publicKey != null) return
        if (file.exists()) loadFromDisk(pinKey) else generate(pinKey)
    }

    /** Reload the persisted keypair, replacing any in-memory copy. */
    @Synchronized
    private fun loadFromDisk(pinKey: ByteArray) {
        val buf = file.readBytes()
        require(buf.size == MAGIC.length + PqIdentityHelper.KEM_PK_BYTES + 12 +
            PqIdentityHelper.KEM_SK_BYTES + 16) { "corrupt payment key file" }
        require(String(buf.copyOfRange(0, MAGIC.length)) == MAGIC) { "corrupt payment key file" }
        var off = MAGIC.length
        val pk = buf.copyOfRange(off, off + PqIdentityHelper.KEM_PK_BYTES); off += PqIdentityHelper.KEM_PK_BYTES
        val nonce = buf.copyOfRange(off, off + 12); off += 12
        val ct = buf.copyOfRange(off, buf.size)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, SecretKeySpec(pinKey, "AES"), GCMParameterSpec(128, nonce))
        val sk = c.doFinal(ct)
        require(sk.size == PqIdentityHelper.KEM_SK_BYTES) { "corrupt payment key" }
        secretKey?.fill(0)
        secretKey = sk
        publicKey = pk
    }

    /**
     * Public key stored on disk (plaintext header), or null if no key
     * file exists yet. Never touches the encrypted secret key.
     */
    @Synchronized
    fun diskPublicKey(): ByteArray? {
        if (!file.exists()) return null
        val buf = file.readBytes()
        require(buf.size == MAGIC.length + PqIdentityHelper.KEM_PK_BYTES + 12 +
            PqIdentityHelper.KEM_SK_BYTES + 16) { "corrupt payment key file" }
        require(String(buf.copyOfRange(0, MAGIC.length)) == MAGIC) { "corrupt payment key file" }
        return buf.copyOfRange(MAGIC.length,
            MAGIC.length + PqIdentityHelper.KEM_PK_BYTES)
    }

    @Synchronized
    fun regenerate(pinKey: ByteArray) {
        secretKey?.fill(0); publicKey = null; secretKey = null
        generate(pinKey)
    }

    private fun generate(pinKey: ByteArray) {
        val kp = PqIdentityHelper.kemKeygen()
        store(pinKey, kp.publicKey, kp.secretKey)
    }

    /**
     * True only if the current public and secret keys really are a
     * pair: encapsulate to the public key and decapsulate with the
     * secret key, [trials] times. A mismatched pair (e.g. public key
     * of one key, secret of another after a change/restore mix-up)
     * fails every trial, while an honest pair failing all trials is
     * negligible. Sharing a key whose pair fails would seal coins
     * nobody can open, so Share/Save block on this.
     */
    @Synchronized
    fun selfTestPair(trials: Int = 3): Boolean {
        val pk = publicKey ?: return false
        val sk = secretKey ?: return false
        return pairMatches(pk, sk, trials)
    }

    /** Persist [pk]/[sk] encrypted at rest with the PIN key (atomic). */
    @Synchronized
    fun store(pinKey: ByteArray, pk: ByteArray, sk: ByteArray) {
        require(pk.size == PqIdentityHelper.KEM_PK_BYTES) { "invalid payment public key" }
        require(sk.size == PqIdentityHelper.KEM_SK_BYTES) { "invalid payment secret key" }
        require(pairMatches(pk, sk, 3)) {
            "payment key pair self-test failed: public and secret keys " +
                "do not match; key not saved" }
        val nonce = ByteArray(12).also { Crypto.random.nextBytes(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(pinKey, "AES"), GCMParameterSpec(128, nonce))
        val ct = c.doFinal(sk)
        val tmp = File(ctx.filesDir, "pq-payment-key.bin.tmp")
        // fsync before rename: this file is part of the anchored
        // state, so it must be durable before the anchor advances.
        java.io.FileOutputStream(tmp).use { out ->
            out.write(MAGIC.toByteArray() + pk + nonce + ct)
            out.flush(); out.fd.sync()
        }
        if (!tmp.renameTo(file)) { file.writeBytes(tmp.readBytes()); tmp.delete() }
        // The persisted public key must be the one we keep in memory:
        // a mismatch here is exactly how a stale key gets shared.
        val persisted = diskPublicKey()
        require(persisted != null && MessageDigest.isEqual(persisted, pk)) {
            "payment key was not saved correctly; reopen My Payment Key" }
        secretKey?.fill(0)
        publicKey = pk.copyOf(); secretKey = sk.copyOf()
    }

    /**
     * Encrypted backup of the payment keypair, for vault recovery if the
     * phone is lost. Format (text, QR-chunkable):
     * OCCPQBACKUP1//<fingerprint>//<iterations>//<salt b64>//<nonce b64>//<ct b64>
     * Plaintext pk||sk, AES-256-GCM, key = PBKDF2-HmacSHA512(password).
     * Whoever holds backup + password owns every vault coin sealed to
     * this key: guard it like physical gold.
     */
    @Synchronized
    fun exportBackup(password: String): String {
        val pk = publicKey ?: throw IllegalStateException("payment key not loaded")
        val sk = secretKey ?: throw IllegalStateException("payment key not loaded")
        require(password.length >= 12) { "backup password must be at least 12 characters" }
        val salt = ByteArray(32).also { Crypto.random.nextBytes(it) }
        val nonce = ByteArray(12).also { Crypto.random.nextBytes(it) }
        val key = backupKey(password, salt, BACKUP_ITERATIONS)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        c.updateAAD("OCCPQBACKUP1|${Crypto.fingerprint(pk)}".toByteArray(Charsets.UTF_8))
        val ct = c.doFinal(pk + sk)
        key.fill(0)
        fun b64(b: ByteArray) = Base64.encodeToString(b,
            Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
        return "OCCPQBACKUP1//${Crypto.fingerprint(pk)}//$BACKUP_ITERATIONS//" +
            "${b64(salt)}//${b64(nonce)}//${b64(ct)}"
    }

    @Synchronized
    fun payload(): String {
        val pk = publicKey ?: throw IllegalStateException("payment key not loaded")
        return "OCCPQKEY1//${Crypto.fingerprint(pk)}//" + Base64.encodeToString(
            pk, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
    }

    /**
     * Payload recomputed from the CURRENT key at call time, verified
     * three ways before it may be shared or saved: the payload parses
     * back to the in-memory public key and fingerprint, and the public
     * key persisted on disk is the same key. If memory and disk ever
     * disagree (e.g. key changed/restored while a screen was open),
     * the persisted keypair is reloaded with [pinKey] instead of
     * sharing the stale in-memory one; without [pinKey] it fails
     * closed rather than share a possibly stale key.
     */
    @Synchronized
    fun verifiedPayload(pinKey: ByteArray?): String {
        if (publicKey == null && pinKey != null) loadOrCreate(pinKey)
        var diskPk = diskPublicKey()
        val memoryPk = publicKey
        if (diskPk == null || memoryPk == null ||
            !MessageDigest.isEqual(diskPk, memoryPk)) {
            if (pinKey == null || diskPk == null) throw IllegalStateException(
                "payment key changed; reopen My Payment Key before sharing")
            loadFromDisk(pinKey)
            diskPk = diskPublicKey()
        }
        val currentPk = publicKey
            ?: throw IllegalStateException("payment key not loaded")
        require(diskPk != null && MessageDigest.isEqual(diskPk, currentPk)) {
            "payment key changed; reopen My Payment Key before sharing" }
        val payload = payload()
        val parsed = parsePayload(payload)
        require(parsed.fingerprint == fingerprint &&
            MessageDigest.isEqual(parsed.publicKey, currentPk)) {
            "payment key fingerprint mismatch; reopen My Payment Key" }
        require(selfTestPair()) {
            "payment key pair self-test failed: this phone's public " +
                "and secret keys do not match. Do not share this key; " +
                "restore your payment key backup first" }
        return payload
    }

    /** Decapsulate a sealed export addressed to this key. */
    @Synchronized
    fun openSealed(data: ByteArray): ByteArray {
        val sk = secretKey ?: throw IllegalStateException("payment key not loaded")
        return Wallet.decryptKem(data, sk, fingerprint!!)
    }

    companion object {
        private const val MAGIC = "OCCPQPK1"

        /** Encap/decap roundtrip proof that [sk] belongs to [pk]. */
        fun pairMatches(pk: ByteArray, sk: ByteArray, trials: Int = 3): Boolean {
            repeat(trials) {
                val enc = PqIdentityHelper.encap(pk)
                val ss = PqIdentityHelper.decap(sk, enc.ciphertext)
                val ok = MessageDigest.isEqual(ss, enc.sharedSecret)
                ss.fill(0); enc.sharedSecret.fill(0)
                if (ok) return true
            }
            return false
        }
        const val BACKUP_ITERATIONS = 600_000
        private fun backupKey(password: String, salt: ByteArray, iterations: Int): ByteArray =
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512")
                .generateSecret(PBEKeySpec(password.toCharArray(), salt, iterations, 256)).encoded

        data class Backup(val fingerprint: String, val publicKey: ByteArray,
                          val secretKey: ByteArray)

        /** Fingerprint declared in a backup payload, without decrypting. */
        fun backupFingerprint(text: String): String {
            val parts = text.trim().split("//")
            require(parts.size == 6 && parts[0] == "OCCPQBACKUP1") { "not a payment key backup" }
            return parts[1]
        }

        /**
         * Decrypt + fully verify a backup: GCM tag, sizes, fingerprint
         * matches the public key, and an encap/decap roundtrip proves
         * the secret key really belongs to that public key.
         */
        fun decryptBackup(text: String, password: String): Backup {
            val parts = text.trim().split("//")
            require(parts.size == 6 && parts[0] == "OCCPQBACKUP1") { "not a payment key backup" }
            val iterations = parts[2].toIntOrNull()
                ?: throw IllegalArgumentException("invalid backup KDF parameters")
            require(iterations in 100_000..2_000_000) { "invalid backup KDF parameters" }
            fun unb64(v: String) = Base64.decode(v,
                Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
            val salt = unb64(parts[3]); val nonce = unb64(parts[4]); val ct = unb64(parts[5])
            require(salt.size == 32 && nonce.size == 12) { "invalid backup parameters" }
            val key = backupKey(password, salt, iterations)
            val plain = try {
                val c = Cipher.getInstance("AES/GCM/NoPadding")
                c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"),
                    GCMParameterSpec(128, nonce))
                c.updateAAD("OCCPQBACKUP1|${parts[1]}".toByteArray(Charsets.UTF_8))
                c.doFinal(ct)
            } catch (e: Exception) {
                throw IllegalArgumentException("wrong backup password or corrupted backup")
            } finally { key.fill(0) }
            require(plain.size == PqIdentityHelper.KEM_PK_BYTES +
                PqIdentityHelper.KEM_SK_BYTES) { "invalid backup key material" }
            val pk = plain.copyOfRange(0, PqIdentityHelper.KEM_PK_BYTES)
            val sk = plain.copyOfRange(PqIdentityHelper.KEM_PK_BYTES, plain.size)
            plain.fill(0)
            require(Crypto.fingerprint(pk) == parts[1]) {
                "backup fingerprint does not match public key" }
            require(pairMatches(pk, sk, 3)) {
                "backup secret key does not match public key" }
            return Backup(parts[1], pk, sk)
        }

        /** Split a backup payload into printable QR chunks. A full
         *  keypair backup (~3.3k chars) cannot fit one readable QR, so
         *  it is printed as numbered parts, each self-identifying. */
        fun backupQrChunks(payload: String, chunkChars: Int = 1100): List<String> {
            val fp = backupFingerprint(payload)
            val digest = Crypto.sha256(payload.toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it) }.take(16)
            val chunks = payload.chunked(chunkChars)
            return chunks.mapIndexed { i, ch ->
                "OCCPQBACKUPQR1//$fp//$digest//${i + 1}//${chunks.size}//$ch" }
        }

        /** Reassemble scanned backup QR parts (any order). Returns the
         *  full payload, or null while parts are still missing. */
        fun assembleBackupQr(parts: Collection<String>): String? {
            if (parts.isEmpty()) return null
            var fp: String? = null; var digest: String? = null; var total = -1
            val byIndex = sortedMapOf<Int, String>()
            for (raw in parts) {
                val p = raw.trim().split("//", limit = 6)
                require(p.size == 6 && p[0] == "OCCPQBACKUPQR1") {
                    "not a payment key backup QR" }
                if (fp == null) { fp = p[1]; digest = p[2]; total = p[4].toInt() }
                require(p[1] == fp && p[2] == digest && p[4].toInt() == total) {
                    "backup QR parts belong to different backups" }
                val idx = p[3].toInt()
                require(idx in 1..total) { "invalid backup QR part number" }
                byIndex[idx] = p[5]
            }
            if (byIndex.size < total) return null
            val payload = (1..total).joinToString("") { byIndex[it]!! }
            val actual = Crypto.sha256(payload.toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it) }.take(16)
            require(actual == digest) { "backup QR checksum mismatch: rescan the parts" }
            require(backupFingerprint(payload) == fp) { "backup QR fingerprint mismatch" }
            return payload
        }
        data class Parsed(val fingerprint: String, val publicKey: ByteArray)
        fun parsePayload(text: String): Parsed {
            val parts = text.trim().split("//")
            require(parts.size == 3 && parts[0] == "OCCPQKEY1") { "not a payment key" }
            val pk = Base64.decode(parts[2],
                Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
            require(pk.size == PqIdentityHelper.KEM_PK_BYTES) { "invalid payment key" }
            require(Crypto.fingerprint(pk) == parts[1]) { "payment key fingerprint mismatch" }
            return Parsed(parts[1], pk)
        }
    }
}

/** Trusted contacts: name + payment-key fingerprint + public key.
 *  Stored atomically in app-private storage, one line per contact:
 *  base64url(name)|fingerprint|base64url(kemPk) */
class Contacts(ctx: Context) {
    private val file = File(ctx.filesDir, "pq-contacts.txt")
    data class Contact(val name: String, val fingerprint: String, val publicKey: ByteArray)
    val list = mutableListOf<Contact>()

    init { load() }

    private fun load() {
        if (!file.exists()) return
        for (line in file.readLines()) {
            if (line.isBlank()) continue
            try {
                val p = line.split("|"); if (p.size != 3) continue
                val name = String(Base64.decode(p[0],
                    Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP), Charsets.UTF_8)
                val pk = Base64.decode(p[2],
                    Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
                if (pk.size == PqIdentityHelper.KEM_PK_BYTES &&
                    Crypto.fingerprint(pk) == p[1]) list += Contact(name, p[1], pk)
            } catch (_: Exception) { /* skip malformed line, never crash startup */ }
        }
    }

    /** Returns false if a contact with this fingerprint already exists. */
    fun add(name: String, parsed: PaymentKey.Companion.Parsed): Boolean {
        if (list.any { it.fingerprint == parsed.fingerprint }) return false
        val clean = name.trim().replace(Regex("[\\r\\n|]"), " ").take(40)
            .ifEmpty { "Contact ${parsed.fingerprint.take(8)}" }
        list += Contact(clean, parsed.fingerprint, parsed.publicKey)
        save(); return true
    }

    fun remove(fingerprint: String) { list.removeAll { it.fingerprint == fingerprint }; save() }

    fun rename(fingerprint: String, name: String): Boolean {
        val clean = name.trim().replace(Regex("[\\r\\n|]"), " ").take(40)
        if (clean.isEmpty()) return false
        val i = list.indexOfFirst { it.fingerprint == fingerprint }
        if (i < 0) return false
        list[i] = list[i].copy(name = clean); save(); return true
    }

    private fun save() {
        val body = list.joinToString("\n") { c ->
            Base64.encodeToString(c.name.toByteArray(Charsets.UTF_8),
                Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP) +
                "|${c.fingerprint}|" + Base64.encodeToString(c.publicKey,
                Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
        }
        val tmp = File(file.parentFile, file.name + ".tmp")
        java.io.FileOutputStream(tmp).use { out ->
            out.write((if (body.isEmpty()) "" else body + "\n").toByteArray())
            out.flush(); out.fd.sync()
        }
        if (!tmp.renameTo(file)) { file.writeText(tmp.readText()); tmp.delete() }
    }
}
