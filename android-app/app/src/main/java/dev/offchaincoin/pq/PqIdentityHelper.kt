package dev.offchaincoin.pq

/**
 * OffChainCoin PQ — Kotlin wrapper over the native library (Phase 2).
 *
 * Identity = Structured-Lattice-Sign keypair; packet encryption = loop
 * KEM at N=701; per-coin keys derived deterministically from a 32-byte
 * master secret + counter (the phone stores only the master).
 *
 * HONEST LIMITS: the loop KEM is NOT audited and must NOT be called
 * post-quantum; the signature awaits external audit. Local development
 * only, no production value transfer yet.
 *
 * Secret material: callers own the returned ByteArrays and should wipe
 * them (fill(0)) when done; store sk/master only in Keystore-backed
 * encrypted storage, never in plain files or logs.
 */
object PqNative {
    init {
        System.loadLibrary("offchaincoin_pq_jni")
    }

    external fun signKeygen(): ByteArray                 // pk(2080) || sk(2048)
    external fun sign(sk: ByteArray, pk: ByteArray, msg: ByteArray): ByteArray
    external fun verify(pk: ByteArray, msg: ByteArray, sig: ByteArray): Boolean
    external fun kemKeygen(): ByteArray                  // pk(1088) || sk(1316)
    external fun encap(pk: ByteArray): ByteArray         // ct(2189) || ss(32)
    external fun decap(sk: ByteArray, ct: ByteArray): ByteArray
    external fun deriveCoinKey(master: ByteArray, counter: Long): ByteArray
}

object PqIdentityHelper {
    const val SIGN_PK_BYTES = 2080
    const val SIGN_SK_BYTES = 2048
    const val SIGN_SIG_BYTES = 3357
    const val KEM_PK_BYTES = 1088
    const val KEM_SK_BYTES = 1316
    const val KEM_CT_BYTES = 2189
    const val KEM_SS_BYTES = 32
    const val MASTER_BYTES = 32

    data class SignKeyPair(val publicKey: ByteArray, val secretKey: ByteArray)
    data class KemKeyPair(val publicKey: ByteArray, val secretKey: ByteArray)
    data class EncapResult(val ciphertext: ByteArray, val sharedSecret: ByteArray)

    fun signKeygen(): SignKeyPair {
        val buf = PqNative.signKeygen()
        return SignKeyPair(
            buf.copyOfRange(0, SIGN_PK_BYTES),
            buf.copyOfRange(SIGN_PK_BYTES, SIGN_PK_BYTES + SIGN_SK_BYTES)
        ).also { buf.fill(0) }
    }

    fun sign(secretKey: ByteArray, publicKey: ByteArray, message: ByteArray): ByteArray {
        require(secretKey.size == SIGN_SK_BYTES) { "sk must be $SIGN_SK_BYTES bytes" }
        require(publicKey.size == SIGN_PK_BYTES) { "pk must be $SIGN_PK_BYTES bytes" }
        return PqNative.sign(secretKey, publicKey, message)
    }

    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        require(publicKey.size == SIGN_PK_BYTES) { "pk must be $SIGN_PK_BYTES bytes" }
        require(signature.size == SIGN_SIG_BYTES) { "sig must be $SIGN_SIG_BYTES bytes" }
        return PqNative.verify(publicKey, message, signature)
    }

    fun kemKeygen(): KemKeyPair {
        val buf = PqNative.kemKeygen()
        return KemKeyPair(
            buf.copyOfRange(0, KEM_PK_BYTES),
            buf.copyOfRange(KEM_PK_BYTES, KEM_PK_BYTES + KEM_SK_BYTES)
        ).also { buf.fill(0) }
    }

    fun encap(publicKey: ByteArray): EncapResult {
        require(publicKey.size == KEM_PK_BYTES) { "kem pk must be $KEM_PK_BYTES bytes" }
        val buf = PqNative.encap(publicKey)
        return EncapResult(
            buf.copyOfRange(0, KEM_CT_BYTES),
            buf.copyOfRange(KEM_CT_BYTES, KEM_CT_BYTES + KEM_SS_BYTES)
        ).also { buf.fill(0) }
    }

    /** Full FO with implicit rejection: tampered ct yields a different
     *  pseudorandom secret, not an exception. */
    fun decap(secretKey: ByteArray, ciphertext: ByteArray): ByteArray {
        require(secretKey.size == KEM_SK_BYTES) { "kem sk must be $KEM_SK_BYTES bytes" }
        require(ciphertext.size == KEM_CT_BYTES) { "kem ct must be $KEM_CT_BYTES bytes" }
        return PqNative.decap(secretKey, ciphertext)
    }

    /** Deterministic per-coin keypair; same (master, counter) -> same keys. */
    fun deriveCoinKey(master: ByteArray, counter: Long): SignKeyPair {
        require(master.size == MASTER_BYTES) { "master must be $MASTER_BYTES bytes" }
        val buf = PqNative.deriveCoinKey(master, counter)
        return SignKeyPair(
            buf.copyOfRange(0, SIGN_PK_BYTES),
            buf.copyOfRange(SIGN_PK_BYTES, SIGN_PK_BYTES + SIGN_SK_BYTES)
        ).also { buf.fill(0) }
    }
}
