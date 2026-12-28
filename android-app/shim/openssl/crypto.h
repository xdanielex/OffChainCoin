/* Minimal OpenSSL shim for Android (local only). Only the subset used by
 * OffChainCoin PQ: OPENSSL_cleanse. Not a general OpenSSL replacement. */
#ifndef OC_PQ_SHIM_OPENSSL_CRYPTO_H
#define OC_PQ_SHIM_OPENSSL_CRYPTO_H
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
void OPENSSL_cleanse(void* ptr, size_t len);
#ifdef __cplusplus
}
#endif
#endif
