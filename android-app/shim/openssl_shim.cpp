/* Minimal OpenSSL-subset shim for Android builds (local only).
 *
 * Implements exactly what OffChainCoin PQ uses from OpenSSL:
 *   - EVP SHAKE256 XOF (sign/hash.cpp)
 *   - SHA256 one-shot (sign/util.cpp)
 *   - RAND_bytes (sign/util.cpp, kem/loop_kem.cpp) via getrandom(2)
 *     with /dev/urandom fallback
 *   - OPENSSL_cleanse (volatile wipe)
 * Host builds keep using real OpenSSL 3; this shim is compiled only
 * for Android (OC_PQ_ANDROID_SHIM) and in the host shim test, where its
 * outputs are checked against known vectors.
 * Keccak-f[1600] and SHA-256 written from FIPS 202 / FIPS 180-4.
 */
#include "openssl/crypto.h"
#include "openssl/evp.h"
#include "openssl/rand.h"
#include "openssl/sha.h"

#include <cstdint>
#include <new>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>
#if defined(__linux__) || defined(__ANDROID__)
#include <sys/random.h>
#include <sys/syscall.h>
#endif

/* ---------- cleanse ---------- */
extern "C" void OPENSSL_cleanse(void* ptr, size_t len) {
    volatile unsigned char* p = static_cast<volatile unsigned char*>(ptr);
    while (len--) *p++ = 0;
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
}

/* ---------- randomness ---------- */
extern "C" int RAND_bytes(unsigned char* buf, int num) {
    if (!buf || num < 0) return 0;
    size_t done = 0;
#if defined(__linux__) || defined(__ANDROID__)
    while (done < (size_t)num) {
        /* syscall form: getrandom() libc wrapper needs Android API 28+ */
        ssize_t r = (ssize_t)syscall(SYS_getrandom, buf + done,
                                     (size_t)num - done, 0u);
        if (r > 0) { done += (size_t)r; continue; }
        break; /* fall through to /dev/urandom */
    }
    if (done == (size_t)num) return 1;
#endif
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    while (done < (size_t)num) {
        ssize_t r = read(fd, buf + done, (size_t)num - done);
        if (r <= 0) { close(fd); return 0; }
        done += (size_t)r;
    }
    close(fd);
    return 1;
}

/* ---------- SHA-256 (FIPS 180-4) ---------- */
namespace {
const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
inline uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
}  // namespace

extern "C" unsigned char* SHA256(const unsigned char* d, size_t n, unsigned char* md) {
    static thread_local unsigned char fallback[SHA256_DIGEST_LENGTH];
    if (!md) md = fallback;
    uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                     0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    auto block = [&](const unsigned char* p) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++)
            w[i] = (uint32_t(p[4*i]) << 24) | (uint32_t(p[4*i+1]) << 16) |
                   (uint32_t(p[4*i+2]) << 8) | uint32_t(p[4*i+3]);
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = rotr32(w[i-15],7) ^ rotr32(w[i-15],18) ^ (w[i-15] >> 3);
            uint32_t s1 = rotr32(w[i-2],17) ^ rotr32(w[i-2],19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=h[0],b=h[1],c=h[2],dd=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = rotr32(e,6) ^ rotr32(e,11) ^ rotr32(e,25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = hh + S1 + ch + K256[i] + w[i];
            uint32_t S0 = rotr32(a,2) ^ rotr32(a,13) ^ rotr32(a,22);
            uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + mj;
            hh=g; g=f; f=e; e=dd+t1; dd=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=dd; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    };
    size_t off = 0;
    while (off + 64 <= n) { block(d + off); off += 64; }
    unsigned char tail[128];
    size_t rem = n - off;
    if (rem) memcpy(tail, d + off, rem);
    tail[rem++] = 0x80;
    size_t tail_len = (rem <= 56) ? 64 : 128;
    memset(tail + rem, 0, tail_len - rem);
    uint64_t bits = (uint64_t)n * 8;
    for (int i = 0; i < 8; i++) tail[tail_len - 1 - i] = (unsigned char)(bits >> (8 * i));
    block(tail);
    if (tail_len == 128) block(tail + 64);
    for (int i = 0; i < 8; i++) {
        md[4*i] = (unsigned char)(h[i] >> 24); md[4*i+1] = (unsigned char)(h[i] >> 16);
        md[4*i+2] = (unsigned char)(h[i] >> 8); md[4*i+3] = (unsigned char)(h[i]);
    }
    return md;
}

/* ---------- Keccak-f[1600] / SHAKE256 (FIPS 202) ---------- */
namespace {
inline uint64_t rol64(uint64_t x, int n) { return n ? (x << n) | (x >> (64 - n)) : x; }
const uint64_t RC[24] = {
    0x0000000000000001ULL,0x0000000000008082ULL,0x800000000000808aULL,0x8000000080008000ULL,
    0x000000000000808bULL,0x0000000080000001ULL,0x8000000080008081ULL,0x8000000000008009ULL,
    0x000000000000008aULL,0x0000000000000088ULL,0x0000000080008009ULL,0x000000008000000aULL,
    0x000000008000808bULL,0x800000000000008bULL,0x8000000000008089ULL,0x8000000000008003ULL,
    0x8000000000008002ULL,0x8000000000000080ULL,0x000000000000800aULL,0x800000008000000aULL,
    0x8000000080008081ULL,0x8000000000008080ULL,0x0000000080000001ULL,0x8000000080008008ULL};
const int RHO[25] = {0,1,62,28,27, 36,44,6,55,20, 3,10,43,25,39, 41,45,15,21,8, 18,2,61,56,14};
const int PI[25]  = {0,10,20,5,15, 16,1,11,21,6, 7,17,2,12,22, 23,8,18,3,13, 14,24,9,19,4};

void keccak_f1600(uint64_t s[25]) {
    for (int round = 0; round < 24; round++) {
        uint64_t c[5], d[5], b[25];
        for (int x = 0; x < 5; x++) c[x] = s[x] ^ s[x+5] ^ s[x+10] ^ s[x+15] ^ s[x+20];
        for (int x = 0; x < 5; x++) d[x] = c[(x+4)%5] ^ rol64(c[(x+1)%5], 1);
        for (int i = 0; i < 25; i++) s[i] ^= d[i % 5];
        for (int i = 0; i < 25; i++) b[PI[i]] = rol64(s[i], RHO[i]);
        for (int y = 0; y < 5; y++)
            for (int x = 0; x < 5; x++)
                s[x+5*y] = b[x+5*y] ^ ((~b[(x+1)%5+5*y]) & b[(x+2)%5+5*y]);
        s[0] ^= RC[round];
    }
}

struct Shake256 {
    static constexpr size_t RATE = 136; /* SHAKE256 rate bytes */
    uint64_t s[25] = {0};
    size_t pos = 0;
    bool squeezing = false;
    void absorb(const unsigned char* p, size_t n) {
        while (n) {
            size_t take = RATE - pos;
            if (take > n) take = n;
            for (size_t i = 0; i < take; i++)
                s[(pos + i) / 8] ^= (uint64_t)p[i] << (8 * ((pos + i) % 8));
            pos += take; p += take; n -= take;
            if (pos == RATE) { keccak_f1600(s); pos = 0; }
        }
    }
    void pad() { /* SHAKE suffix 1111 + pad10*1 */
        s[pos / 8] ^= (uint64_t)0x1F << (8 * (pos % 8));
        s[(RATE - 1) / 8] ^= (uint64_t)0x80 << (8 * ((RATE - 1) % 8));
        keccak_f1600(s);
        pos = 0;
        squeezing = true;
    }
    void squeeze(unsigned char* out, size_t n) {
        if (!squeezing) pad();
        while (n) {
            size_t avail = RATE - pos;
            size_t take = avail < n ? avail : n;
            for (size_t i = 0; i < take; i++)
                out[i] = (unsigned char)(s[(pos + i) / 8] >> (8 * ((pos + i) % 8)));
            pos += take; out += take; n -= take;
            if (n && pos == RATE) { keccak_f1600(s); pos = 0; }
        }
    }
};
}  // namespace

struct oc_pq_evp_md_st { int shake256; };
struct oc_pq_evp_md_ctx_st { Shake256 shake; };

extern "C" const EVP_MD* EVP_shake256(void) {
    static const EVP_MD md = {1};
    return &md;
}
extern "C" EVP_MD_CTX* EVP_MD_CTX_new(void) { return new (std::nothrow) EVP_MD_CTX(); }
extern "C" void EVP_MD_CTX_free(EVP_MD_CTX* ctx) { delete ctx; }
extern "C" int EVP_DigestInit_ex(EVP_MD_CTX* ctx, const EVP_MD* type, void*) {
    if (!ctx || !type || !type->shake256) return 0;
    ctx->shake = Shake256();
    return 1;
}
extern "C" int EVP_DigestUpdate(EVP_MD_CTX* ctx, const void* d, size_t count) {
    if (!ctx || (!d && count)) return 0;
    if (count) ctx->shake.absorb(static_cast<const unsigned char*>(d), count);
    return 1;
}
extern "C" int EVP_DigestFinalXOF(EVP_MD_CTX* ctx, unsigned char* md, size_t size) {
    if (!ctx || (!md && size)) return 0;
    if (size) ctx->shake.squeeze(md, size);
    return 1;
}
