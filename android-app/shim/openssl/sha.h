#ifndef OC_PQ_SHIM_OPENSSL_SHA_H
#define OC_PQ_SHIM_OPENSSL_SHA_H
#include <stddef.h>
#define SHA256_DIGEST_LENGTH 32
#ifdef __cplusplus
extern "C" {
#endif
unsigned char* SHA256(const unsigned char* d, size_t n, unsigned char* md);
#ifdef __cplusplus
}
#endif
#endif
