package dev.offchaincoin.pqdemo

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * Online client recognition (v30): Android Key Attestation.
 *
 * An HTTP caller claiming a signer digest proves nothing. Here the
 * phone asks the validator for a challenge, generates an EC key in
 * AndroidKeyStore with that attestation challenge, and sends the
 * certificate chain + a leaf-key signature. The validator verifies
 * the chain to Google's root and the extension's package/signer
 * digest against the pinned release, then issues a short-lived
 * token; prepare/commit carry the token plus a per-request leaf-key
 * signature. Best-effort on the client: devices without usable
 * attestation proceed unattested and only fail if the validator
 * enforces attestation (operator opt-in, fail-closed server-side).
 */
object Attestation {
    private data class Session(val keyFp: String, val token: String,
                               val alias: String, val expiresMs: Long)
    private val sessions = mutableMapOf<String, Session>()

    private fun postJson(url: String, body: JSONObject): JSONObject {
        val c = URL(url).openConnection() as HttpURLConnection
        c.requestMethod = "POST"; c.connectTimeout = 5_000; c.readTimeout = 10_000
        c.doOutput = true
        c.setRequestProperty("Content-Type", "application/json")
        c.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
        val code = c.responseCode
        val text = (if (code in 200..299) c.inputStream else c.errorStream)
            ?.bufferedReader()?.readText() ?: ""
        if (code !in 200..299) throw Exception("attestation HTTP $code: ${text.take(160)}")
        return JSONObject(text)
    }

    private fun b64(b: ByteArray): String = Base64.encodeToString(b, Base64.NO_WRAP)

    /** Generate a TEE EC key bound to [challenge]; returns chain DER
     *  (leaf first) + private-key entry. Throws if this device cannot
     *  hardware-attest (no TEE, broken keystore, ...). */
    private fun generateAttested(challenge: ByteArray):
            Pair<List<ByteArray>, KeyStore.PrivateKeyEntry> {
        val alias = "occ-attest-" + SignerAnchor.digestOf(challenge).take(16)
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (ks.containsAlias(alias)) ks.deleteEntry(alias)
        val spec = KeyGenParameterSpec.Builder(
            alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(challenge)
            .apply {
                if (Build.VERSION.SDK_INT >= 28)
                    setIsStrongBoxBacked(false) // TEE is enough; StrongBox optional
            }
            .build()
        KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
            .apply { initialize(spec) }.generateKeyPair()
        val chain = ks.getCertificateChain(alias)
            ?: throw Exception("no attestation chain")
        val entry = ks.getEntry(alias, null) as KeyStore.PrivateKeyEntry
        return chain.map { it.encoded } to entry
    }

    private fun signWith(entry: KeyStore.PrivateKeyEntry, data: ByteArray): ByteArray =
        Signature.getInstance("SHA256withECDSA").apply {
            initSign(entry.privateKey); update(data)
        }.sign()

    /** Bluetooth evidence for the peer's [challenge]: attestation
     *  chain + leaf signature over the HELLO [transcript], or an
     *  explicit unavailable payload (enforced since v37: the peer
     *  rejects unavailable/failed evidence before AUTH/batch). */
    fun btEvidence(challenge: ByteArray, transcript: ByteArray): ByteArray =
        try {
            val (chain, entry) = generateAttested(challenge)
            BtAttestation.encodeOk(chain, signWith(entry, transcript))
        } catch (e: Exception) {
            BtAttestation.encodeUnavailable(
                "${e.javaClass.simpleName}: ${e.message}".take(140))
        }

    /** Local diagnostic: attest a fresh challenge and verify our own
     *  chain exactly as a Bluetooth peer would. */
    fun selfTest(): BtAttestation.Result {
        val challenge = ByteArray(32).also { Crypto.random.nextBytes(it) }
        val transcript = BtAttestation.transcript("self-test", "sender",
            "self", "self", challenge, "self", "self")
        return BtAttestation.verifyPayload(
            btEvidence(challenge, transcript), challenge, transcript)
    }

    /** Online diagnostic against one validator base: challenge +
     *  verify round-trip, reporting the server's exact answer
     *  (e.g. attestation_root_not_configured until the operator
     *  installs Google's roots; see OPERATOR-RUNBOOK). */
    fun onlineDiagnostic(base: String): String = try {
        val ch = postJson("$base/attest/challenge", JSONObject())
        val nonce = Base64.decode(ch.getString("nonce"), Base64.DEFAULT)
        val (chain, entry) = generateAttested(nonce)
        val transcript = "OCC-ATTEST/1|".toByteArray(Charsets.UTF_8) + nonce +
            "|${Protocol.PACKAGE_ID}|${SignerAnchor.PINNED_SIGNER_SHA256}"
                .toByteArray(Charsets.UTF_8)
        val resp = postJson("$base/attest/verify", JSONObject()
            .put("nonce", b64(nonce))
            .put("chain", JSONArray(chain.map { b64(it) }))
            .put("signature", b64(signWith(entry, transcript))))
        "Online attestation OK at $base (key ${resp.optString("key_fp").take(12)}…)"
    } catch (e: Exception) {
        "Online attestation at $base: ${e.message}".take(220)
    }

    @Synchronized
    private fun session(base: String): Session? {
        sessions[base]?.let {
            if (System.currentTimeMillis() < it.expiresMs - 60_000) return it
        }
        return try {
            val ch = postJson("$base/attest/challenge", JSONObject())
            val nonce = Base64.decode(ch.getString("nonce"), Base64.DEFAULT)
            val (chainDer, entry) = generateAttested(nonce)
            val chain = chainDer
            val transcript = "OCC-ATTEST/1|".toByteArray(Charsets.UTF_8) + nonce +
                "|${Protocol.PACKAGE_ID}|${SignerAnchor.PINNED_SIGNER_SHA256}"
                    .toByteArray(Charsets.UTF_8)
            val sig = Signature.getInstance("SHA256withECDSA").apply {
                initSign(entry.privateKey); update(transcript)
            }.sign()
            val resp = postJson("$base/attest/verify", JSONObject()
                .put("nonce", b64(nonce))
                .put("chain", JSONArray(chain.map { b64(it) }))
                .put("signature", b64(sig)))
            Session(resp.getString("key_fp"), resp.getString("token"),
                "occ-attest-" + SignerAnchor.digestOf(nonce).take(16),
                resp.getLong("expires") * 1000).also { sessions[base] = it }
        } catch (e: Exception) {
            null // unattested: validator decides (enforcement is server-side)
        }
    }

    /** Headers binding this request to the attested key, or empty. */
    fun headersFor(base: String, path: String, requestId: String,
                   canonicalHash: String): Map<String, String> {
        val s = session(base) ?: return emptyMap()
        return try {
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            val entry = ks.getEntry(s.alias, null) as KeyStore.PrivateKeyEntry
            val transcript = "OCC-ATTEST-REQ/1|$path|$requestId|$canonicalHash"
                .toByteArray(Charsets.UTF_8)
            val sig = Signature.getInstance("SHA256withECDSA").apply {
                initSign(entry.privateKey); update(transcript)
            }.sign()
            mapOf("X-OCC-Attest-Key-Fp" to s.keyFp,
                  "X-OCC-Attest-Token" to s.token,
                  "X-OCC-Attest-Sig" to b64(sig))
        } catch (e: Exception) { emptyMap() }
    }
}
