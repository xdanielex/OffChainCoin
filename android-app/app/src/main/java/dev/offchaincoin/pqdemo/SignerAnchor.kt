package dev.offchaincoin.pqdemo

import java.security.MessageDigest

/**
 * Client-recognition anchor (v30): SHA-256 digest of the stable
 * release signing certificate, pinned in code and in
 * specs/BLUETOOTH-PROTOCOL.md. HELLO (protocol v6) carries the
 * signer's own runtime digest, signed with the PQ identity key;
 * the peer rejects any HELLO whose digest is not this pin, and
 * each app refuses Bluetooth if its own installed certificate is
 * not this pin. A modified app with the same package/versionCode
 * but a different certificate is therefore rejected.
 *
 * Honest limit: the digest in HELLO alone is a signed claim, not a
 * hardware proof. A deliberately patched app could claim the pin
 * while being signed otherwise; since v35/BT-v7 the session also
 * exchanges reciprocal Android Key Attestation evidence
 * (BtAttestation, enforced since v37 after field verification).
 * What the pin does stop: any honestly-built different-cert app
 * (debug builds, re-signed copies, other developers' builds) and
 * accidental downgrade to pre-anchor versions.
 */
object SignerAnchor {
    const val PINNED_SIGNER_SHA256 =
        "653c22c86689805b30a255ce058c84b7b339e34d3326475dcf0a9d8fd4da60b6"

    fun normalize(digest: String): String =
        digest.lowercase().replace(":", "").replace(" ", "")

    fun isPinned(digest: String): Boolean =
        normalize(digest) == PINNED_SIGNER_SHA256

    fun digestOf(certBytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(certBytes)
            .joinToString("") { "%02x".format(it) }

    /** HELLO header field validation shared by sender and receiver. */
    fun requirePinnedHelloField(field: String) {
        if (!isPinned(field))
            throw java.io.IOException(
                "Unrecognized app signature: install the official release")
    }
}
