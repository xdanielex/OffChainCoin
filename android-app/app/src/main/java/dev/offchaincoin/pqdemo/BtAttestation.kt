package dev.offchaincoin.pqdemo

import java.io.ByteArrayInputStream
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.cert.CertificateFactory

/**
 * Bluetooth hardware attestation (v37, BT protocol v7).
 *
 * The HELLO signer digest is only a signed claim: a patched app can
 * claim the pinned digest. Here each peer additionally proves, with
 * Android Key Attestation, that a TEE/StrongBox key was generated for
 * this session's challenge by an app whose package + signing
 * certificate digest match the pinned release, and signs the HELLO
 * transcript with that attested leaf key. A patched/different-cert
 * app cannot produce this: the attestation extension is issued by
 * secure hardware and binds the real signer digest.
 *
 * Enforcement policy: ENFORCE=true since v37, after both field
 * phones reported VERIFIED in self-test and completed a Bluetooth
 * transfer (balances 2,996/22, total 3,018) and the root pins below
 * were re-checked against Google's published roots
 * (https://android.googleapis.com/attestation/root). A peer whose
 * evidence is unavailable or fails verification (software level,
 * unpinned root, package/signer mismatch, bad challenge/transcript)
 * is rejected before AUTH/batch; no coin batch is sent or accepted.
 *
 * Root pins are SHA-256 of the DER root certificate. Google rotated
 * roots in 2026: legacy RSA factory root, "Key Attestation CA1"
 * (ECDSA P-384, RKP) and a PQC root. The PQC root is not pinned yet:
 * chains to it report FAILED(root not pinned) and are rejected
 * until its fingerprint is verified from Google's endpoint.
 * Revocation (android.googleapis.com/attestation/status) is not
 * checked offline over Bluetooth; the online validator can check it.
 */
object BtAttestation {
    const val ENFORCE = true
    const val ATTEST_OID = "1.3.6.1.4.1.11129.2.1.17"

    // Google hardware attestation roots (verify before enforcing):
    // legacy RSA factory root, valid to 2042-03-15;
    // Key Attestation CA1 (P-384), valid to 2035-07-15.
    val GOOGLE_ROOT_SHA256 = setOf(
        "cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc",
        "6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0"
    )

    enum class State { VERIFIED, UNAVAILABLE, FAILED }
    data class Result(val state: State, val level: Int = -1,
                      val rootFp: String = "", val detail: String = "") {
        fun summary(peer: String): String = when (state) {
            State.VERIFIED -> "$peer attestation: " +
                (if (level >= 2) "StrongBox" else "TEE") +
                " verified, root ${rootFp.take(12)}…"
            State.UNAVAILABLE -> "$peer attestation: unavailable ($detail)" +
                if (ENFORCE) " — transfer rejected before AUTH; no coins moved" else " — diagnostic, transfer continues"
            State.FAILED -> "$peer attestation: FAILED ($detail)" +
                if (ENFORCE) " — transfer rejected before AUTH; no coins moved" else " — diagnostic, transfer continues"
        }
    }

    /** Transcript the attested leaf key signs: binds session, role,
     *  both PQ identity fingerprints, the peer challenge and both
     *  HELLO payload hashes, so evidence cannot be replayed into
     *  another session or swapped between roles/peers. */
    fun transcript(sessionId: String, role: String, myFp: String,
                   peerFp: String, challenge: ByteArray,
                   myHelloHash: String, peerHelloHash: String): ByteArray =
        ("OFFCHAINCOIN-PQ-BT-ATTEST/1|$sessionId|$role|$myFp|$peerFp|" +
            challenge.joinToString("") { "%02x".format(it) } +
            "|$myHelloHash|$peerHelloHash").toByteArray(Charsets.UTF_8)

    // Payload: 0x00 | count(1) | [len(4)+der]* | sigLen(4) | sig
    //          0x01 | reason utf8   (device cannot attest)
    fun encodeOk(chainDer: List<ByteArray>, sig: ByteArray): ByteArray {
        var size = 2 + 4 + sig.size
        chainDer.forEach { size += 4 + it.size }
        val buf = ByteBuffer.allocate(size)
        buf.put(0); buf.put(chainDer.size.toByte())
        chainDer.forEach { buf.putInt(it.size); buf.put(it) }
        buf.putInt(sig.size); buf.put(sig)
        return buf.array()
    }
    fun encodeUnavailable(reason: String): ByteArray =
        byteArrayOf(1) + reason.take(160).toByteArray(Charsets.UTF_8)

    fun verifyPayload(payload: ByteArray, challenge: ByteArray,
                      transcript: ByteArray,
                      rootPins: Set<String> = GOOGLE_ROOT_SHA256): Result {
        if (payload.isEmpty()) return Result(State.FAILED, detail = "empty payload")
        if (payload[0].toInt() == 1)
            return Result(State.UNAVAILABLE,
                detail = String(payload.copyOfRange(1, payload.size), Charsets.UTF_8))
        return try {
            val buf = ByteBuffer.wrap(payload)
            require(buf.get().toInt() == 0) { "bad payload tag" }
            val count = buf.get().toInt() and 0xFF
            require(count in 1..8) { "bad chain length $count" }
            val chain = ArrayList<ByteArray>()
            repeat(count) {
                val len = buf.int
                require(len in 1..65536 && len <= buf.remaining()) { "bad cert length" }
                chain += ByteArray(len).also { buf.get(it) }
            }
            val sigLen = buf.int
            require(sigLen in 1..1024 && sigLen == buf.remaining()) { "bad signature length" }
            val sig = ByteArray(sigLen).also { buf.get(it) }
            verifyChain(chain, sig, challenge, transcript, rootPins)
        } catch (e: Exception) {
            Result(State.FAILED, detail = (e.message ?: e.javaClass.simpleName).take(120))
        }
    }

    fun verifyChain(chainDer: List<ByteArray>, sig: ByteArray,
                    challenge: ByteArray, transcript: ByteArray,
                    rootPins: Set<String> = GOOGLE_ROOT_SHA256): Result {
        val cf = CertificateFactory.getInstance("X.509")
        val certs = chainDer.map {
            cf.generateCertificate(ByteArrayInputStream(it)) as X509Certificate
        }
        // Chain signatures + validity; root must be self-signed and pinned.
        for (i in 0 until certs.size - 1) {
            certs[i].checkValidity()
            certs[i].verify(certs[i + 1].publicKey)
            require(certs[i].issuerX500Principal == certs[i + 1].subjectX500Principal) {
                "issuer/subject mismatch at $i" }
        }
        val root = certs.last()
        root.checkValidity()
        root.verify(root.publicKey)
        val rootFp = sha256Hex(root.encoded)
        require(rootFp in rootPins) { "root not pinned: $rootFp" }
        // First attestation extension occurrence only (Google guidance:
        // later occurrences may be attacker-appended).
        var ext: ByteArray? = null
        for (c in certs) {
            ext = c.getExtensionValue(ATTEST_OID)
            if (ext != null) break
        }
        require(ext != null) { "no attestation extension" }
        val att = parseKeyDescription(ext!!)
        require(att.challenge.contentEquals(challenge)) { "challenge mismatch" }
        require(att.level >= 1) { "software attestation (level ${att.level})" }
        require(Protocol.PACKAGE_ID in att.packages) {
            "package mismatch: ${att.packages}" }
        require(SignerAnchor.PINNED_SIGNER_SHA256 in att.signerDigests) {
            "signer digest mismatch: ${att.signerDigests}" }
        // Leaf key possession over the HELLO transcript.
        val ok = Signature.getInstance("SHA256withECDSA").apply {
            initVerify(certs[0].publicKey); update(transcript)
        }.verify(sig)
        require(ok) { "leaf signature invalid" }
        return Result(State.VERIFIED, att.level, rootFp)
    }

    fun sha256Hex(b: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(b)
            .joinToString("") { "%02x".format(it) }

    // ---- minimal DER parser for the KeyDescription extension ----
    data class Att(val level: Int, val challenge: ByteArray,
                   val packages: List<String>, val signerDigests: List<String>)

    private class Der(val tag: Int, val cls: Int, val cons: Boolean,
                      val content: ByteArray, val children: List<Der>) {
        fun int(): Int = content.fold(0) { a, b -> (a shl 8) or (b.toInt() and 0xFF) }
    }
    private fun parseAll(data: ByteArray): List<Der> {
        val out = ArrayList<Der>(); var off = 0
        while (off < data.size) { val (n, next) = parseOne(data, off); out += n; off = next }
        return out
    }
    private fun parseOne(data: ByteArray, start: Int): Pair<Der, Int> {
        var off = start
        val b0 = data[off++].toInt() and 0xFF
        val cls = b0 shr 6; val cons = b0 and 0x20 != 0; var tag = b0 and 0x1F
        if (tag == 0x1F) {
            tag = 0
            while (true) {
                val b = data[off++].toInt() and 0xFF
                tag = (tag shl 7) or (b and 0x7F)
                if (b and 0x80 == 0) break
            }
        }
        val lb = data[off++].toInt() and 0xFF
        val len = if (lb and 0x80 != 0) {
            val n = lb and 0x7F
            require(n in 1..4) { "bad der length" }
            var v = 0; repeat(n) { v = (v shl 8) or (data[off++].toInt() and 0xFF) }; v
        } else lb
        require(off + len <= data.size) { "truncated der" }
        val content = data.copyOfRange(off, off + len)
        val children = if (cons) parseAll(content) else emptyList()
        return Der(tag, cls, cons, content, children) to off + len
    }

    /** ext is the OCTET STRING wrapping the KeyDescription sequence
     *  (X509Certificate.getExtensionValue returns the encoded octet
     *  string). Mirrors server attest.py parse_attestation. */
    fun parseKeyDescription(extOctetString: ByteArray): Att {
        val kd = parseAll(parseOne(extOctetString, 0).first.content)[0]
        val f = kd.children
        require(f.size >= 8) { "key description too short" }
        val packages = ArrayList<String>(); val digests = ArrayList<String>()
        for (authList in f.subList(6, 8)) {
            for (node in authList.children) {
                if (node.cls == 2 && node.tag == 709) { // attestationApplicationId
                    val inner = parseOne(node.content, 0).first
                    val appId = if (inner.tag == 4)
                        parseOne(inner.content, 0).first else inner
                    for (pkg in appId.children[0].children)
                        packages += String(pkg.children[0].content, Charsets.UTF_8)
                    for (d in appId.children[1].children)
                        digests += d.content.joinToString("") { "%02x".format(it) }
                }
            }
        }
        return Att(f[1].int(), f[4].content, packages, digests)
    }
}
