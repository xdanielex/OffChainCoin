/* OffChainCoin PQ — native library, Phase 1 (local development only).
 *
 * Combines Daniele Rufo's Structured-Lattice-Sign with the secret loop
 * KEM prototype (fixed N=701) behind a stable C API, plus deterministic
 * per-coin key derivation from a 32-byte master secret + counter
 * (design decision 2026-12-19).
 *
 * HONEST LIMITS: the loop KEM is NOT audited and must NOT be called
 * post-quantum. It survived economical falsification phases 1-12;
 * audit-level items remain (LDPC error floor, correlated failure
 * bound, true PLWE estimator, FO proof, constant-time verification).
 * The signature scheme likewise awaits external audit. Do not publish
 * these sources; do not use in production value transfer yet.
 *
 * Return codes: 0 = success (for verify: signature valid),
 *               1 = verification failure (verify only),
 *              -1 = error (bad arguments, wrong lengths, RNG failure).
 * All buffers are caller-allocated with the exact sizes below.
 */
#ifndef OFFCHAINCOIN_PQ_H
#define OFFCHAINCOIN_PQ_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Structured-Lattice-Sign (SIGM v1 format, unchanged) */
#define OC_PQ_SIGN_PK_BYTES   2080
#define OC_PQ_SIGN_SK_BYTES   2048
#define OC_PQ_SIGN_SIG_BYTES  3357

/* Loop KEM, fixed N=701 */
#define OC_PQ_KEM_N           701
#define OC_PQ_KEM_PK_BYTES    1088
#define OC_PQ_KEM_SK_BYTES    1316
#define OC_PQ_KEM_CT_BYTES    2189
#define OC_PQ_KEM_SS_BYTES    32

/* Per-coin derivation */
#define OC_PQ_MASTER_BYTES    32

/* Generate a fresh signature keypair (random seed). */
int oc_pq_sign_keygen(uint8_t pk[OC_PQ_SIGN_PK_BYTES],
                      uint8_t sk[OC_PQ_SIGN_SK_BYTES]);

/* Sign msg[0..msg_len). msg may be NULL only if msg_len == 0. */
int oc_pq_sign(const uint8_t sk[OC_PQ_SIGN_SK_BYTES],
               const uint8_t pk[OC_PQ_SIGN_PK_BYTES],
               const uint8_t* msg, size_t msg_len,
               uint8_t sig[OC_PQ_SIGN_SIG_BYTES]);

/* Verify: 0 = valid, 1 = invalid, -1 = error. */
int oc_pq_verify(const uint8_t pk[OC_PQ_SIGN_PK_BYTES],
                 const uint8_t* msg, size_t msg_len,
                 const uint8_t sig[OC_PQ_SIGN_SIG_BYTES]);

/* Loop KEM keypair at N=701. */
int oc_pq_kem_keygen(uint8_t pk[OC_PQ_KEM_PK_BYTES],
                     uint8_t sk[OC_PQ_KEM_SK_BYTES]);

/* Encapsulate to pk: ciphertext + 32-byte shared secret. */
int oc_pq_kem_encap(const uint8_t pk[OC_PQ_KEM_PK_BYTES],
                    uint8_t ct[OC_PQ_KEM_CT_BYTES],
                    uint8_t ss[OC_PQ_KEM_SS_BYTES]);

/* Decapsulate. Full FO with implicit rejection: a tampered ciphertext
 * yields a pseudorandom secret, not an error. */
int oc_pq_kem_decap(const uint8_t sk[OC_PQ_KEM_SK_BYTES],
                    const uint8_t ct[OC_PQ_KEM_CT_BYTES],
                    uint8_t ss[OC_PQ_KEM_SS_BYTES]);

/* Deterministic per-coin signature keypair from master secret + counter.
 * Same (master, counter) always yields the same keypair; distinct
 * counters yield distinct keypairs. Domain-separated SHAKE256:
 *   seed = SHAKE256("OFFCHAINCOIN_COIN_KEY_V1" || master || counter_be64)
 * The phone stores only the 32-byte master; per-coin keys are derived
 * on demand and never stored. */
int oc_pq_derive_coin_key(const uint8_t master[OC_PQ_MASTER_BYTES],
                          uint64_t counter,
                          uint8_t pk[OC_PQ_SIGN_PK_BYTES],
                          uint8_t sk[OC_PQ_SIGN_SK_BYTES]);

#ifdef __cplusplus
}
#endif

#endif /* OFFCHAINCOIN_PQ_H */
