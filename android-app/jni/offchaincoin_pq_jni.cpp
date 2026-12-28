/* JNI bridge for OffChainCoin PQ (Phase 2, local only).
 *
 * Kotlin/Java class: dev.offchaincoin.pq.PqNative
 * Byte arrays in/out; concatenated outputs are split by PqIdentityHelper:
 *   signKeygen()                 -> pk(2080) || sk(2048)
 *   sign(sk, pk, msg)            -> sig(3357)
 *   verify(pk, msg, sig)         -> boolean
 *   kemKeygen()                  -> pk(1088) || sk(1316)
 *   encap(pk)                    -> ct(2189) || ss(32)
 *   decap(sk, ct)                -> ss(32)
 *   deriveCoinKey(master, ctr)   -> pk(2080) || sk(2048)
 *
 * Errors: IllegalArgumentException on null/wrong-length inputs,
 * RuntimeException on native failure. Secret buffers copied out of
 * Java arrays are wiped before release. No global state, no leaks:
 * every GetByteArrayElements is paired with Release (JNI_ABORT for
 * inputs, since native code never modifies them).
 *
 * HONEST LIMITS: loop KEM not audited, must not be called
 * post-quantum; signature awaits external audit. Local development.
 */
#include <jni.h>

#include <cstdint>
#include <cstring>
#include <vector>

#include "offchaincoin_pq.h"

namespace {

void throw_iae(JNIEnv* env, const char* msg) {
    jclass cls = env->FindClass("java/lang/IllegalArgumentException");
    if (cls) env->ThrowNew(cls, msg);
}
void throw_rt(JNIEnv* env, const char* msg) {
    jclass cls = env->FindClass("java/lang/RuntimeException");
    if (cls) env->ThrowNew(cls, msg);
}

void wipe(void* p, size_t n) {
    volatile unsigned char* v = static_cast<volatile unsigned char*>(p);
    while (n--) *v++ = 0;
}

/* RAII copy of a Java byte array with exact-length validation. */
struct InBytes {
    JNIEnv* env = nullptr;
    jbyteArray arr = nullptr;
    jbyte* ptr = nullptr;
    jsize len = 0;
    bool ok = false;

    InBytes(JNIEnv* e, jbyteArray a, jsize expected, const char* name)
        : env(e), arr(a) {
        if (!a) { throw_iae(e, name); return; }
        len = e->GetArrayLength(a);
        if (expected >= 0 && len != expected) { throw_iae(e, name); return; }
        if (len > 0) {
            ptr = e->GetByteArrayElements(a, nullptr);
            if (!ptr) return; /* OOM exception already pending */
        }
        ok = true;
    }
    const uint8_t* data() const {
        return reinterpret_cast<const uint8_t*>(ptr);
    }
    ~InBytes() {
        if (ptr) {
            wipe(ptr, (size_t)len);
            env->ReleaseByteArrayElements(arr, ptr, JNI_ABORT);
        }
    }
    InBytes(const InBytes&) = delete;
    InBytes& operator=(const InBytes&) = delete;
};

jbyteArray out_bytes(JNIEnv* env, const uint8_t* p, size_t n) {
    jbyteArray arr = env->NewByteArray((jsize)n);
    if (!arr) return nullptr;
    env->SetByteArrayRegion(arr, 0, (jsize)n,
                            reinterpret_cast<const jbyte*>(p));
    return arr;
}

}  // namespace

extern "C" {

JNIEXPORT jbyteArray JNICALL
Java_dev_offchaincoin_pq_PqNative_signKeygen(JNIEnv* env, jobject) {
    std::vector<uint8_t> buf(OC_PQ_SIGN_PK_BYTES + OC_PQ_SIGN_SK_BYTES);
    if (oc_pq_sign_keygen(buf.data(), buf.data() + OC_PQ_SIGN_PK_BYTES) != 0) {
        wipe(buf.data(), buf.size());
        throw_rt(env, "sign keygen failed");
        return nullptr;
    }
    jbyteArray r = out_bytes(env, buf.data(), buf.size());
    wipe(buf.data(), buf.size());
    return r;
}

JNIEXPORT jbyteArray JNICALL
Java_dev_offchaincoin_pq_PqNative_sign(JNIEnv* env, jobject,
                                       jbyteArray sk, jbyteArray pk,
                                       jbyteArray msg) {
    InBytes in_sk(env, sk, OC_PQ_SIGN_SK_BYTES, "sk must be 2048 bytes");
    if (!in_sk.ok) return nullptr;
    InBytes in_pk(env, pk, OC_PQ_SIGN_PK_BYTES, "pk must be 2080 bytes");
    if (!in_pk.ok) return nullptr;
    InBytes in_msg(env, msg, -1, "msg must not be null");
    if (!in_msg.ok) return nullptr;
    std::vector<uint8_t> sig(OC_PQ_SIGN_SIG_BYTES);
    int rc = oc_pq_sign(in_sk.data(), in_pk.data(), in_msg.data(),
                        (size_t)in_msg.len, sig.data());
    if (rc != 0) { throw_rt(env, "sign failed"); return nullptr; }
    return out_bytes(env, sig.data(), sig.size());
}

JNIEXPORT jboolean JNICALL
Java_dev_offchaincoin_pq_PqNative_verify(JNIEnv* env, jobject,
                                         jbyteArray pk, jbyteArray msg,
                                         jbyteArray sig) {
    InBytes in_pk(env, pk, OC_PQ_SIGN_PK_BYTES, "pk must be 2080 bytes");
    if (!in_pk.ok) return JNI_FALSE;
    InBytes in_msg(env, msg, -1, "msg must not be null");
    if (!in_msg.ok) return JNI_FALSE;
    InBytes in_sig(env, sig, OC_PQ_SIGN_SIG_BYTES, "sig must be 3357 bytes");
    if (!in_sig.ok) return JNI_FALSE;
    int rc = oc_pq_verify(in_pk.data(), in_msg.data(), (size_t)in_msg.len,
                          in_sig.data());
    if (rc < 0) { throw_rt(env, "verify error"); return JNI_FALSE; }
    return rc == 0 ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jbyteArray JNICALL
Java_dev_offchaincoin_pq_PqNative_kemKeygen(JNIEnv* env, jobject) {
    std::vector<uint8_t> buf(OC_PQ_KEM_PK_BYTES + OC_PQ_KEM_SK_BYTES);
    if (oc_pq_kem_keygen(buf.data(), buf.data() + OC_PQ_KEM_PK_BYTES) != 0) {
        wipe(buf.data(), buf.size());
        throw_rt(env, "kem keygen failed");
        return nullptr;
    }
    jbyteArray r = out_bytes(env, buf.data(), buf.size());
    wipe(buf.data(), buf.size());
    return r;
}

JNIEXPORT jbyteArray JNICALL
Java_dev_offchaincoin_pq_PqNative_encap(JNIEnv* env, jobject, jbyteArray pk) {
    InBytes in_pk(env, pk, OC_PQ_KEM_PK_BYTES, "kem pk must be 1088 bytes");
    if (!in_pk.ok) return nullptr;
    std::vector<uint8_t> buf(OC_PQ_KEM_CT_BYTES + OC_PQ_KEM_SS_BYTES);
    if (oc_pq_kem_encap(in_pk.data(), buf.data(),
                        buf.data() + OC_PQ_KEM_CT_BYTES) != 0) {
        wipe(buf.data(), buf.size());
        throw_rt(env, "kem encap failed");
        return nullptr;
    }
    jbyteArray r = out_bytes(env, buf.data(), buf.size());
    wipe(buf.data(), buf.size());
    return r;
}

JNIEXPORT jbyteArray JNICALL
Java_dev_offchaincoin_pq_PqNative_decap(JNIEnv* env, jobject,
                                        jbyteArray sk, jbyteArray ct) {
    InBytes in_sk(env, sk, OC_PQ_KEM_SK_BYTES, "kem sk must be 1316 bytes");
    if (!in_sk.ok) return nullptr;
    InBytes in_ct(env, ct, OC_PQ_KEM_CT_BYTES, "kem ct must be 2189 bytes");
    if (!in_ct.ok) return nullptr;
    std::vector<uint8_t> ss(OC_PQ_KEM_SS_BYTES);
    if (oc_pq_kem_decap(in_sk.data(), in_ct.data(), ss.data()) != 0) {
        wipe(ss.data(), ss.size());
        throw_rt(env, "kem decap failed");
        return nullptr;
    }
    jbyteArray r = out_bytes(env, ss.data(), ss.size());
    wipe(ss.data(), ss.size());
    return r;
}

JNIEXPORT jbyteArray JNICALL
Java_dev_offchaincoin_pq_PqNative_deriveCoinKey(JNIEnv* env, jobject,
                                                jbyteArray master,
                                                jlong counter) {
    InBytes in_master(env, master, OC_PQ_MASTER_BYTES,
                      "master must be 32 bytes");
    if (!in_master.ok) return nullptr;
    std::vector<uint8_t> buf(OC_PQ_SIGN_PK_BYTES + OC_PQ_SIGN_SK_BYTES);
    if (oc_pq_derive_coin_key(in_master.data(), (uint64_t)counter, buf.data(),
                              buf.data() + OC_PQ_SIGN_PK_BYTES) != 0) {
        wipe(buf.data(), buf.size());
        throw_rt(env, "derive coin key failed");
        return nullptr;
    }
    jbyteArray r = out_bytes(env, buf.data(), buf.size());
    wipe(buf.data(), buf.size());
    return r;
}

}  // extern "C"
