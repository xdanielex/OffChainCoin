/* Minimal EVP shim: only SHAKE256 XOF as used by sign/hash.cpp. */
#ifndef OC_PQ_SHIM_OPENSSL_EVP_H
#define OC_PQ_SHIM_OPENSSL_EVP_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct oc_pq_evp_md_st EVP_MD;
typedef struct oc_pq_evp_md_ctx_st EVP_MD_CTX;
const EVP_MD* EVP_shake256(void);
EVP_MD_CTX* EVP_MD_CTX_new(void);
void EVP_MD_CTX_free(EVP_MD_CTX* ctx);
int EVP_DigestInit_ex(EVP_MD_CTX* ctx, const EVP_MD* type, void* engine);
int EVP_DigestUpdate(EVP_MD_CTX* ctx, const void* d, size_t count);
int EVP_DigestFinalXOF(EVP_MD_CTX* ctx, unsigned char* md, size_t size);
#ifdef __cplusplus
}
#endif
#endif
