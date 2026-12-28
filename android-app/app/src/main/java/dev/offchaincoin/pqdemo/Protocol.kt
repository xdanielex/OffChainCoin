package dev.offchaincoin.pqdemo

import dev.offchaincoin.pq.PqIdentityHelper
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.util.UUID

/**
 * OffChainCoin PQ Bluetooth protocol v7 (BT-v4 rules, PQ primitives, signer anchor,
 * hardware attestation).
 * Version control: HELLO is signed and binds magic, protocol version,
 * app versionCode, package id, session UUID, role, both key fingerprints,
 * and the pinned release-signer SHA-256 digest (SignerAnchor).
 * Incompatible peer -> NACK + termination, no downgrade. Classical BT v4
 * and PQ demo <=v4 (no version control) are rejected.
 * Mutual possession proof both directions, sender reservation +
 * mayHaveReachedPeer, signed 4-entry package sealed with loop KEM,
 * receiver receipt persisted before signed ACK, idempotent retry.
 * Loop KEM NOT audited; do not call it post-quantum.
 */
object Protocol {
    val SERVICE_UUID: UUID = UUID.fromString("6f666663-6861-696e-7067-000000000001")
    const val SERVICE_NAME = "OffChainCoinPQ"
    const val PROTOCOL_VERSION = 7
    const val APP_VERSION_CODE = 40
    const val PACKAGE_ID = "dev.offchaincoin.pqdemo"
    private const val MAGIC = "OFFCHAINCOIN-PQ-BT"

    private const val T_HELLO = 1; private const val T_CHALLENGE = 2
    private const val T_AUTH = 3; private const val T_BATCH = 4
    private const val T_ACK = 5; private const val T_NACK = 6
    private const val T_ATTEST_CHALLENGE = 7; private const val T_ATTEST = 8
    private const val MAX_FRAME = 16 * 1024 * 1024

    class Identity(val signPk: ByteArray, val signSk: ByteArray,
                   val kemPk: ByteArray, val kemSk: ByteArray) {
        val fingerprint: String get() = Crypto.fingerprint(signPk)
        companion object { fun generate(): Identity {
            val s = PqIdentityHelper.signKeygen(); val k = PqIdentityHelper.kemKeygen()
            return Identity(s.publicKey, s.secretKey, k.publicKey, k.secretKey)
        } }
    }

    private fun writeFrame(out: DataOutputStream, type: Int, payload: ByteArray) {
        require(payload.size + 1 <= MAX_FRAME)
        out.writeInt(payload.size + 1); out.writeByte(type); out.write(payload); out.flush()
    }
    private fun readFrame(inp: DataInputStream): Pair<Int, ByteArray> {
        val len = inp.readInt()
        if (len < 1 || len > MAX_FRAME) throw IOException("invalid frame")
        val type = inp.readUnsignedByte()
        val payload = ByteArray(len - 1); inp.readFully(payload)
        return type to payload
    }
    private fun nack(out: DataOutputStream, reason: String) {
        try { writeFrame(out, T_NACK, reason.toByteArray()) } catch (_: Exception) {}
    }

    private fun helloPayload(id: Identity, sessionId: String, role: String,
                             ownSignerDigest: String): ByteArray {
        val header = "$MAGIC|$PROTOCOL_VERSION|$APP_VERSION_CODE|$PACKAGE_ID|$sessionId|$role|" +
            "${Crypto.fingerprint(id.signPk)}|${Crypto.fingerprint(id.kemPk)}|" +
            SignerAnchor.normalize(ownSignerDigest)
        val hb = header.toByteArray()
        val sig = PqIdentityHelper.sign(id.signSk, id.signPk, hb + id.signPk + id.kemPk)
        return ByteBuffer.allocate(4).putInt(hb.size).array() + hb + id.signPk + id.kemPk + sig
    }
    private data class Peer(val signPk: ByteArray, val kemPk: ByteArray, val sessionId: String)
    private fun parseHello(payload: ByteArray, expectRole: String): Peer {
        if (payload.size < 4) throw IOException("Invalid HELLO")
        val hlen = ByteBuffer.wrap(payload, 0, 4).int
        val expect = 4 + hlen + PqIdentityHelper.SIGN_PK_BYTES +
            PqIdentityHelper.KEM_PK_BYTES + PqIdentityHelper.SIGN_SIG_BYTES
        if (hlen <= 0 || hlen > 512 || payload.size != expect)
            throw IOException("Incompatible version: update both apps")
        val header = String(payload.copyOfRange(4, 4 + hlen))
        val f = header.split("|")
        if (f.size != 9 || f[0] != MAGIC || f[1].toIntOrNull() != PROTOCOL_VERSION ||
            f[2].toIntOrNull() != APP_VERSION_CODE || f[3] != PACKAGE_ID || f[5] != expectRole)
            throw IOException("Incompatible version: update both apps")
        SignerAnchor.requirePinnedHelloField(f[8])
        val sessionId = f[4]
        if (UUID.fromString(sessionId).toString() != sessionId)
            throw IOException("Invalid session ID")
        val signPk = payload.copyOfRange(4 + hlen, 4 + hlen + PqIdentityHelper.SIGN_PK_BYTES)
        val kemPk = payload.copyOfRange(4 + hlen + PqIdentityHelper.SIGN_PK_BYTES,
            4 + hlen + PqIdentityHelper.SIGN_PK_BYTES + PqIdentityHelper.KEM_PK_BYTES)
        val sig = payload.copyOfRange(expect - PqIdentityHelper.SIGN_SIG_BYTES, expect)
        if (Crypto.fingerprint(signPk) != f[6] || Crypto.fingerprint(kemPk) != f[7])
            throw IOException("Invalid HELLO fingerprint")
        if (!PqIdentityHelper.verify(signPk, header.toByteArray() + signPk + kemPk, sig))
            throw IOException("Invalid HELLO signature")
        return Peer(signPk, kemPk, sessionId)
    }

    private fun authTranscript(sessionId: String, role: String, myFp: String,
                               peerFp: String, nonce: ByteArray) =
        "OFFCHAINCOIN-PQ-BT-AUTH/2|$sessionId|$role|$myFp|$peerFp|".toByteArray() + nonce


    /** Reciprocal hardware attestation round (v7), after HELLO and
     *  before AUTH/batch. Each side challenges the other with a fresh
     *  nonce; the answer is an Android Key Attestation chain bound to
     *  that challenge plus a leaf-key signature over the HELLO
     *  transcript (BtAttestation). Enforcement since v37
     *  (BtAttestation.ENFORCE=true): unavailable/failed evidence is
     *  rejected here, before AUTH and before any coin batch. The
     *  sender reservation is therefore still pre-transmission
     *  (mayHaveReachedPeer=false for a fresh attempt) and the caller
     *  releases it; a retry of an uncertain batch stays reserved to
     *  the same receiver. Either way no coins are lost. */
    private fun attestationRound(inp: DataInputStream, out: DataOutputStream,
                                 id: Identity, sessionId: String, myRole: String,
                                 peerRole: String, peerFp: String,
                                 myHello: ByteArray, peerHello: ByteArray,
                                 iChallengeFirst: Boolean,
                                 status: (String) -> Unit) {
        fun answerPeerChallenge() {
            val (t, nonce) = readFrame(inp)
            if (t == T_NACK) throw IOException(String(nonce))
            if (t != T_ATTEST_CHALLENGE || nonce.size != 32)
                throw IOException("invalid attestation challenge")
            val transcript = BtAttestation.transcript(sessionId, myRole,
                id.fingerprint, peerFp, nonce,
                Crypto.sha512Hex(myHello), Crypto.sha512Hex(peerHello))
            writeFrame(out, T_ATTEST, Attestation.btEvidence(nonce, transcript))
        }
        fun challengePeer() {
            val nonce = ByteArray(32).also { Crypto.random.nextBytes(it) }
            writeFrame(out, T_ATTEST_CHALLENGE, nonce)
            val (t, payload) = readFrame(inp)
            if (t == T_NACK) throw IOException(String(payload))
            if (t != T_ATTEST) throw IOException("expected attestation evidence")
            val transcript = BtAttestation.transcript(sessionId, peerRole,
                peerFp, id.fingerprint, nonce,
                Crypto.sha512Hex(peerHello), Crypto.sha512Hex(myHello))
            val result = BtAttestation.verifyPayload(payload, nonce, transcript)
            status(result.summary("Peer"))
            if (BtAttestation.ENFORCE &&
                result.state != BtAttestation.State.VERIFIED) {
                val reason = "Hardware attestation rejected: " +
                    result.summary("peer") +
                    ". Update to the official release on a phone with " +
                    "TEE/StrongBox attestation, then retry."
                nack(out, reason)
                throw IOException(reason)
            }
        }
        if (iChallengeFirst) { challengePeer(); answerPeerChallenge() }
        else { answerPeerChallenge(); challengePeer() }
    }

    /** Sender: coins already reserved in wallet by caller. */
    fun runSender(inp: DataInputStream, out: DataOutputStream, id: Identity,
                  wallet: Wallet, coins: List<Coin>, ownSignerDigest: String,
                  status: (String) -> Unit): Int {
        require(wallet.integrityOk) {
            "wallet state anchor check failed: transfer blocked" }
        val sessionId = UUID.randomUUID().toString()
        val myHello = helloPayload(id, sessionId, "sender", ownSignerDigest)
        writeFrame(out, T_HELLO, myHello)
        val (t1, hello) = readFrame(inp)
        if (t1 == T_NACK) throw IOException(String(hello))
        if (t1 != T_HELLO) throw IOException("expected HELLO")
        val peer = try { parseHello(hello, "receiver") } catch (e: Exception) {
            nack(out, e.message ?: "incompatible"); throw e
        }
        if (peer.sessionId != sessionId) { nack(out, "session mismatch"); throw IOException("Different session ID") }
        val peerFp = Crypto.fingerprint(peer.signPk)
        if (wallet.mayHaveReachedPeer && wallet.recipientFp.isNotEmpty() &&
            wallet.recipientFp != peerFp) {
            nack(out, "retry recipient mismatch")
            throw IOException("Retry allowed only to the same receiver")
        }
        status("Identity verified")
        attestationRound(inp, out, id, sessionId, "sender", "receiver",
            peerFp, myHello, hello, iChallengeFirst = false, status)
        // Mutual proof: receiver challenges sender, then sender challenges receiver.
        val (t2, nonce) = readFrame(inp)
        if (t2 == T_NACK) throw IOException(String(nonce))
        if (t2 != T_CHALLENGE || nonce.size != 32) throw IOException("invalid challenge")
        writeFrame(out, T_AUTH, PqIdentityHelper.sign(id.signSk, id.signPk,
            authTranscript(sessionId, "sender", id.fingerprint, peerFp, nonce)))
        val myNonce = ByteArray(32).also { Crypto.random.nextBytes(it) }
        writeFrame(out, T_CHALLENGE, myNonce)
        val (t3, peerAuth) = readFrame(inp)
        if (t3 != T_AUTH || peerAuth.size != PqIdentityHelper.SIGN_SIG_BYTES ||
            !PqIdentityHelper.verify(peer.signPk,
                authTranscript(sessionId, "receiver", peerFp, id.fingerprint, myNonce), peerAuth)) {
            nack(out, "auth invalid"); throw IOException("Invalid receiver authentication")
        }
        status("Mutual authentication OK")
        val pkg = Wallet.signedPackage(coins, wallet.transferId, id)
        val enc = PqIdentityHelper.encap(peer.kemPk)
        val sealed = Crypto.seal(enc.sharedSecret, pkg); enc.sharedSecret.fill(0)
        val batch = enc.ciphertext + sealed
        // Durable before first ciphertext byte (BT-v4 §10).
        wallet.mayHaveReachedPeer = true; wallet.recipientFp = peerFp; wallet.save()
        writeFrame(out, T_BATCH, batch)
        status("Transfer sent")
        val (t4, ack) = readFrame(inp)
        when (t4) {
            T_ACK -> {
                val msg = "OFFCHAINCOIN-PQ-BT-ACK/3|${wallet.transferId}|$sessionId|" +
                    "${Crypto.sha512Hex(batch)}|${coins.size}"
                if (ack.size != PqIdentityHelper.SIGN_SIG_BYTES ||
                    !PqIdentityHelper.verify(peer.signPk, msg.toByteArray(), ack))
                    throw IOException("Invalid ACK signature")
            }
            T_NACK -> throw IOException(String(ack))
            else -> throw IOException("unexpected response")
        }
        // Finalize only after verified ACK.
        val ids = coins.map { it.id }.toSet()
        wallet.valid.removeAll { it.id in ids }
        wallet.reservedIds.clear(); wallet.transferId = ""
        wallet.mayHaveReachedPeer = false; wallet.recipientFp = ""; wallet.save()
        return coins.size
    }

    fun runReceiver(inp: DataInputStream, out: DataOutputStream, id: Identity,
                    wallet: Wallet, ownSignerDigest: String,
                    status: (String) -> Unit): Int {
        require(wallet.integrityOk) {
            "wallet state anchor check failed: transfer blocked" }
        val (t1, hello) = readFrame(inp)
        if (t1 != T_HELLO) throw IOException("expected HELLO")
        val peer = try { parseHello(hello, "sender") } catch (e: Exception) {
            nack(out, e.message ?: "incompatible"); throw e
        }
        val sessionId = peer.sessionId
        val peerFp = Crypto.fingerprint(peer.signPk)
        val myHello = helloPayload(id, sessionId, "receiver", ownSignerDigest)
        writeFrame(out, T_HELLO, myHello)
        status("Identity verified")
        attestationRound(inp, out, id, sessionId, "receiver", "sender",
            peerFp, myHello, hello, iChallengeFirst = true, status)
        val nonce = ByteArray(32).also { Crypto.random.nextBytes(it) }
        writeFrame(out, T_CHALLENGE, nonce)
        val (t2, auth) = readFrame(inp)
        if (t2 != T_AUTH || auth.size != PqIdentityHelper.SIGN_SIG_BYTES ||
            !PqIdentityHelper.verify(peer.signPk,
                authTranscript(sessionId, "sender", peerFp, id.fingerprint, nonce), auth)) {
            nack(out, "auth invalid"); throw IOException("Invalid sender authentication")
        }
        val (t3, peerNonce) = readFrame(inp)
        if (t3 == T_NACK) throw IOException(String(peerNonce))
        if (t3 != T_CHALLENGE || peerNonce.size != 32) throw IOException("invalid challenge")
        writeFrame(out, T_AUTH, PqIdentityHelper.sign(id.signSk, id.signPk,
            authTranscript(sessionId, "receiver", id.fingerprint, peerFp, peerNonce)))
        status("Mutual authentication OK")
        val (t4, batch) = readFrame(inp)
        if (t4 != T_BATCH || batch.size <= PqIdentityHelper.KEM_CT_BYTES)
            throw IOException("invalid batch")
        val ct = batch.copyOfRange(0, PqIdentityHelper.KEM_CT_BYTES)
        val sealed = batch.copyOfRange(PqIdentityHelper.KEM_CT_BYTES, batch.size)
        val ss = PqIdentityHelper.decap(id.kemSk, ct)
        val pkg = Crypto.open(ss, sealed); ss.fill(0)
        if (pkg == null) { nack(out, "packet MAC invalid"); throw IOException("Package not authentic") }
        val opened = try { Wallet.openSignedPackage(pkg, peer.signPk) } catch (e: Exception) {
            nack(out, e.message ?: "package invalid"); throw e
        }
        val digest = Crypto.sha512Hex(Wallet.coinsTxt(opened.coins.sortedBy { it.id }))
        val prev = wallet.receipts[opened.transferId]
        var newly = 0
        if (prev != null) {
            if (prev.first != opened.coins.size || prev.second != digest) {
                nack(out, "transfer id conflict"); throw IOException("Transfer ID already used with different content")
            } // idempotent retry: ACK again, no duplication
        } else {
            for (c in opened.coins)
                if (wallet.containsId(c.id)) {
                    nack(out, "coin conflict"); throw IOException("Coin already in wallet")
                }
            wallet.valid += opened.coins; newly = opened.coins.size
            wallet.receipts[opened.transferId] = opened.coins.size to digest
            wallet.save() // durable receipt before ACK
        }
        val msg = "OFFCHAINCOIN-PQ-BT-ACK/3|${opened.transferId}|$sessionId|" +
            "${Crypto.sha512Hex(batch)}|${opened.coins.size}"
        writeFrame(out, T_ACK, PqIdentityHelper.sign(id.signSk, id.signPk, msg.toByteArray()))
        status("Transfer received")
        return newly
    }
}
