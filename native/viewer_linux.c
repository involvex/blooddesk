// BloodDesk Native Linux GPU/Low-Latency Viewer — Zero-browser PC-to-PC remote client.
// Zero compile-time dependencies: loads libX11, libssl/libcrypto (TLS 1.3 + AES-256-GCM),
// libavcodec/libavutil (HW cuvid/qsv/v4l2m2m + low-delay H.264), and libz via dlopen at runtime.
// Supports LAN ws:// + BDU1 UDP Cauchy RS-FEC, 4G wss:// TLS 1.3, E2EE v2 (X25519 + AES-256-GCM),
// XGrabKeyboard global shortcuts (Alt+Tab, Super), and F11 borderless fullscreen (_NET_WM_STATE_FULLSCREEN).

#if defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

enum {
    LV_KIND_AUTH_CHALLENGE = 3,
    LV_KIND_AUTH_PROOF     = 4,
    LV_KIND_AUTH_OK        = 5,
    LV_KIND_AUTH_REJECT    = 6,
    LV_KIND_JPEG_FRAME     = 12, // src/proto.blood PacketKind::JpegFrame
    LV_KIND_FRAME_ACK      = 13,
    LV_KIND_H264_FRAME     = 14,
    LV_KIND_ENCRYPTED      = 15,
    LV_KIND_MONITOR_INFO   = 16,
    LV_KIND_UDP_INFO       = 18,
    LV_KIND_MOUSE_MOVE     = 20,
    LV_KIND_MOUSE_BUTTON   = 21,
    LV_KIND_MOUSE_WHEEL    = 22,
    LV_KIND_KEY_EVENT      = 23,
    LV_KIND_CLIPBOARD      = 24,
    LV_KIND_SET_QUALITY    = 26,
    LV_KIND_SWITCH_MONITOR = 27,
    LV_KIND_PING           = 40,
    LV_KIND_PONG           = 41
};

static inline uint16_t lv_u16le(const uint8_t *p) { return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8)); }
static inline uint32_t lv_u32le(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }
static inline void lv_put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v & 0xFFu); p[1] = (uint8_t)((v >> 8) & 0xFFu); }
static inline void lv_put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu); p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu); p[3] = (uint8_t)((v >> 24) & 0xFFu);
}
static inline void lv_put64(uint8_t *p, uint64_t v) { for (int i = 0; i < 8; i++) p[i] = (uint8_t)((v >> (i * 8)) & 0xFFu); }

static uint64_t lv_now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000L);
}

static void lv_rand_bytes(uint8_t *out, size_t len) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        size_t off = 0;
        while (off < len) {
            ssize_t r = read(fd, out + off, len - off);
            if (r <= 0) break;
            off += (size_t)r;
        }
        close(fd);
    }
}

// ============================================================================
// 1. PURE C11 SHA-256 / HMAC / HKDF / RFC 7748 X25519 + dlopen(libcrypto) AES-256-GCM
// ============================================================================

static const uint32_t LV_SHA_K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static inline uint32_t lv_rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void lv_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint32_t h[8] = {
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };
    uint64_t bits = (uint64_t)len * 8u;
    size_t total = ((len + 9u + 63u) / 64u) * 64u;
    uint8_t sbuf[512];
    uint8_t *buf = total <= sizeof(sbuf) ? sbuf : (uint8_t *)malloc(total);
    if (!buf) { memset(out, 0, 32); return; }
    if (len > 0) memcpy(buf, data, len);
    buf[len] = 0x80u;
    memset(buf + len + 1, 0, total - len - 1);
    for (int i = 0; i < 8; i++) buf[total - 1 - i] = (uint8_t)(bits >> (i * 8));
    for (size_t off = 0; off < total; off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++) {
            const uint8_t *p = buf + off + i * 4;
            w[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
        }
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = lv_rotr(w[i-15], 7) ^ lv_rotr(w[i-15], 18) ^ (w[i-15] >> 3);
            uint32_t s1 = lv_rotr(w[i-2], 17) ^ lv_rotr(w[i-2], 19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], k=h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = lv_rotr(e, 6) ^ lv_rotr(e, 11) ^ lv_rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = k + S1 + ch + LV_SHA_K[i] + w[i];
            uint32_t S0 = lv_rotr(a, 2) ^ lv_rotr(a, 13) ^ lv_rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            k=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=k;
    }
    if (buf != sbuf) free(buf);
    for (int i = 0; i < 8; i++) {
        out[i*4+0]=(uint8_t)(h[i]>>24); out[i*4+1]=(uint8_t)(h[i]>>16);
        out[i*4+2]=(uint8_t)(h[i]>>8);  out[i*4+3]=(uint8_t)(h[i]);
    }
}

static void lv_hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen, uint8_t out[32]) {
    uint8_t k0[64];
    memset(k0, 0, 64);
    if (klen > 64) lv_sha256(key, klen, k0);
    else if (klen > 0) memcpy(k0, key, klen);
    uint8_t *inb = (uint8_t *)malloc(64 + mlen);
    if (!inb) { memset(out, 0, 32); return; }
    for (int i = 0; i < 64; i++) inb[i] = k0[i] ^ 0x36u;
    if (mlen > 0) memcpy(inb + 64, msg, mlen);
    uint8_t inn[32];
    lv_sha256(inb, 64 + mlen, inn);
    free(inb);
    uint8_t outb[96];
    for (int i = 0; i < 64; i++) outb[i] = k0[i] ^ 0x5cu;
    memcpy(outb + 64, inn, 32);
    lv_sha256(outb, 96, out);
}

static void lv_hkdf_expand32(const uint8_t prk[32], const char *info, uint8_t out[32]) {
    size_t ilen = strlen(info);
    uint8_t buf[96];
    if (ilen > 90) ilen = 90;
    memcpy(buf, info, ilen);
    buf[ilen] = 1u;
    lv_hmac_sha256(prk, 32, buf, ilen + 1, out);
}

typedef int64_t lv_fe[16];
static void lv_car(lv_fe o) {
    for (int i = 0; i < 16; i++) {
        o[i] += (1LL << 16);
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}
static void lv_sel(lv_fe p, lv_fe q, int b) {
    int64_t c = ~(b - 1);
    for (int i = 0; i < 16; i++) { int64_t t = c & (p[i] ^ q[i]); p[i] ^= t; q[i] ^= t; }
}
static void lv_unp(lv_fe o, const uint8_t n[32]) {
    for (int i = 0; i < 16; i++) o[i] = (int64_t)n[2*i] + ((int64_t)n[2*i+1] << 8);
    o[15] &= 0x7fff;
}
static void lv_pck(uint8_t o[32], const lv_fe n) {
    lv_fe m, t;
    for (int i = 0; i < 16; i++) t[i] = n[i];
    lv_car(t); lv_car(t); lv_car(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) { m[i] = t[i] - 0xffff - ((m[i-1] >> 16) & 1); m[i-1] &= 0xffff; }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        lv_sel(t, m, 1 - b);
    }
    for (int i = 0; i < 16; i++) { o[2*i] = (uint8_t)(t[i] & 0xff); o[2*i+1] = (uint8_t)(t[i] >> 8); }
}
static void lv_add(lv_fe o, const lv_fe a, const lv_fe b) { for (int i=0;i<16;i++) o[i]=a[i]+b[i]; }
static void lv_sub(lv_fe o, const lv_fe a, const lv_fe b) { for (int i=0;i<16;i++) o[i]=a[i]-b[i]; }
static void lv_mul(lv_fe o, const lv_fe a, const lv_fe b) {
    int64_t t[31] = {0};
    for (int i=0;i<16;i++) for (int j=0;j<16;j++) t[i+j] += a[i]*b[j];
    for (int i=0;i<15;i++) t[i] += 38 * t[i+16];
    for (int i=0;i<16;i++) o[i] = t[i];
    lv_car(o); lv_car(o);
}
static void lv_sq(lv_fe o, const lv_fe a) { lv_mul(o, a, a); }
static void lv_inv(lv_fe o, const lv_fe i) {
    lv_fe c; for (int a=0;a<16;a++) c[a]=i[a];
    for (int a=253;a>=0;a--) { lv_sq(c,c); if (a!=2 && a!=4) lv_mul(c,c,i); }
    for (int a=0;a<16;a++) o[a]=c[a];
}
static void lv_x25519(uint8_t q[32], const uint8_t n[32], const uint8_t p[32]) {
    uint8_t z[32]; memcpy(z, n, 32);
    z[0] &= 248u; z[31] = (z[31] & 127u) | 64u;
    lv_fe x, a={1}, b={0}, c={0}, d={1}, e, f;
    static const lv_fe C121665 = {0xdb41,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
    lv_unp(x, p);
    for (int i=0;i<16;i++) b[i]=x[i];
    for (int i=254;i>=0;i--) {
        int r = (z[i >> 3] >> (i & 7)) & 1;
        lv_sel(a,b,r); lv_sel(c,d,r);
        lv_add(e,a,c); lv_sub(a,a,c);
        lv_add(c,b,d); lv_sub(b,b,d);
        lv_sq(d,e); lv_sq(f,a);
        lv_mul(a,c,a); lv_mul(c,b,e);
        lv_add(e,a,c); lv_sub(a,a,c);
        lv_sq(b,a); lv_sub(c,d,f);
        lv_mul(a,c,C121665); lv_add(a,a,d);
        lv_mul(c,c,a); lv_mul(a,d,f);
        lv_mul(d,b,x); lv_sq(b,e);
        lv_sel(a,b,r); lv_sel(c,d,r);
    }
    lv_inv(c, c); lv_mul(a, a, c); lv_pck(q, a);
}

// Runtime OpenSSL libcrypto (AES-256-GCM) & libssl (TLS 1.3 wss://) loaders
typedef void EVP_CIPHER_CTX;
typedef void EVP_CIPHER;
typedef void SSL_CTX;
typedef void SSL;
typedef void SSL_METHOD;

typedef EVP_CIPHER_CTX *(*pEVP_CIPHER_CTX_new)(void);
typedef void (*pEVP_CIPHER_CTX_free)(EVP_CIPHER_CTX *);
typedef const EVP_CIPHER *(*pEVP_aes_256_gcm)(void);
typedef int (*pEVP_EncryptInit_ex)(EVP_CIPHER_CTX *, const EVP_CIPHER *, void *, const uint8_t *, const uint8_t *);
typedef int (*pEVP_EncryptUpdate)(EVP_CIPHER_CTX *, uint8_t *, int *, const uint8_t *, int);
typedef int (*pEVP_EncryptFinal_ex)(EVP_CIPHER_CTX *, uint8_t *, int *);
typedef int (*pEVP_DecryptInit_ex)(EVP_CIPHER_CTX *, const EVP_CIPHER *, void *, const uint8_t *, const uint8_t *);
typedef int (*pEVP_DecryptUpdate)(EVP_CIPHER_CTX *, uint8_t *, int *, const uint8_t *, int);
typedef int (*pEVP_DecryptFinal_ex)(EVP_CIPHER_CTX *, uint8_t *, int *);
typedef int (*pEVP_CIPHER_CTX_ctrl)(EVP_CIPHER_CTX *, int, int, void *);

typedef const SSL_METHOD *(*pTLS_client_method)(void);
typedef SSL_CTX *(*pSSL_CTX_new)(const SSL_METHOD *);
typedef void (*pSSL_CTX_free)(SSL_CTX *);
typedef int (*pSSL_CTX_set_default_verify_paths)(SSL_CTX *);
typedef SSL *(*pSSL_new)(SSL_CTX *);
typedef void (*pSSL_free)(SSL *);
typedef int (*pSSL_set_fd)(SSL *, int);
typedef long (*pSSL_ctrl)(SSL *, int, long, void *);
typedef int (*pSSL_connect)(SSL *);
typedef int (*pSSL_read)(SSL *, void *, int);
typedef int (*pSSL_write)(SSL *, const void *, int);

#define LV_EVP_CTRL_GCM_SET_IVLEN 0x9
#define LV_EVP_CTRL_GCM_GET_TAG   0x10
#define LV_EVP_CTRL_GCM_SET_TAG   0x11
#define LV_SSL_CTRL_SET_TLSEXT_HOSTNAME 55

typedef struct {
    void *libcrypto, *libssl;
    pEVP_CIPHER_CTX_new fCtxNew;
    pEVP_CIPHER_CTX_free fCtxFree;
    pEVP_aes_256_gcm fAes256Gcm;
    pEVP_EncryptInit_ex fEncInit;
    pEVP_EncryptUpdate fEncUpd;
    pEVP_EncryptFinal_ex fEncFin;
    pEVP_DecryptInit_ex fDecInit;
    pEVP_DecryptUpdate fDecUpd;
    pEVP_DecryptFinal_ex fDecFin;
    pEVP_CIPHER_CTX_ctrl fCtrl;

    pTLS_client_method fTlsMethod;
    pSSL_CTX_new fSslCtxNew;
    pSSL_CTX_free fSslCtxFree;
    pSSL_CTX_set_default_verify_paths fSslDefPaths;
    pSSL_new fSslNew;
    pSSL_free fSslFree;
    pSSL_set_fd fSslSetFd;
    pSSL_ctrl fSslCtrl;
    pSSL_connect fSslConn;
    pSSL_read fSslRead;
    pSSL_write fSslWrite;
} OpenSslApi;

static OpenSslApi g_ossl;

static int lv_load_openssl(void) {
    if (g_ossl.fAes256Gcm) return 0;
    g_ossl.libcrypto = dlopen("libcrypto.so.3", RTLD_LAZY);
    if (!g_ossl.libcrypto) g_ossl.libcrypto = dlopen("libcrypto.so.1.1", RTLD_LAZY);
    if (!g_ossl.libcrypto) return -1;
    g_ossl.fCtxNew = (pEVP_CIPHER_CTX_new)dlsym(g_ossl.libcrypto, "EVP_CIPHER_CTX_new");
    g_ossl.fCtxFree = (pEVP_CIPHER_CTX_free)dlsym(g_ossl.libcrypto, "EVP_CIPHER_CTX_free");
    g_ossl.fAes256Gcm = (pEVP_aes_256_gcm)dlsym(g_ossl.libcrypto, "EVP_aes_256_gcm");
    g_ossl.fEncInit = (pEVP_EncryptInit_ex)dlsym(g_ossl.libcrypto, "EVP_EncryptInit_ex");
    g_ossl.fEncUpd = (pEVP_EncryptUpdate)dlsym(g_ossl.libcrypto, "EVP_EncryptUpdate");
    g_ossl.fEncFin = (pEVP_EncryptFinal_ex)dlsym(g_ossl.libcrypto, "EVP_EncryptFinal_ex");
    g_ossl.fDecInit = (pEVP_DecryptInit_ex)dlsym(g_ossl.libcrypto, "EVP_DecryptInit_ex");
    g_ossl.fDecUpd = (pEVP_DecryptUpdate)dlsym(g_ossl.libcrypto, "EVP_DecryptUpdate");
    g_ossl.fDecFin = (pEVP_DecryptFinal_ex)dlsym(g_ossl.libcrypto, "EVP_DecryptFinal_ex");
    g_ossl.fCtrl = (pEVP_CIPHER_CTX_ctrl)dlsym(g_ossl.libcrypto, "EVP_CIPHER_CTX_ctrl");

    g_ossl.libssl = dlopen("libssl.so.3", RTLD_LAZY);
    if (!g_ossl.libssl) g_ossl.libssl = dlopen("libssl.so.1.1", RTLD_LAZY);
    if (g_ossl.libssl) {
        g_ossl.fTlsMethod = (pTLS_client_method)dlsym(g_ossl.libssl, "TLS_client_method");
        g_ossl.fSslCtxNew = (pSSL_CTX_new)dlsym(g_ossl.libssl, "SSL_CTX_new");
        g_ossl.fSslCtxFree = (pSSL_CTX_free)dlsym(g_ossl.libssl, "SSL_CTX_free");
        g_ossl.fSslDefPaths = (pSSL_CTX_set_default_verify_paths)dlsym(g_ossl.libssl, "SSL_CTX_set_default_verify_paths");
        g_ossl.fSslNew = (pSSL_new)dlsym(g_ossl.libssl, "SSL_new");
        g_ossl.fSslFree = (pSSL_free)dlsym(g_ossl.libssl, "SSL_free");
        g_ossl.fSslSetFd = (pSSL_set_fd)dlsym(g_ossl.libssl, "SSL_set_fd");
        g_ossl.fSslCtrl = (pSSL_ctrl)dlsym(g_ossl.libssl, "SSL_ctrl");
        g_ossl.fSslConn = (pSSL_connect)dlsym(g_ossl.libssl, "SSL_connect");
        g_ossl.fSslRead = (pSSL_read)dlsym(g_ossl.libssl, "SSL_read");
        g_ossl.fSslWrite = (pSSL_write)dlsym(g_ossl.libssl, "SSL_write");
    }
    return (g_ossl.fCtxNew && g_ossl.fAes256Gcm && g_ossl.fEncInit && g_ossl.fDecInit) ? 0 : -1;
}

typedef struct {
    uint8_t c2h[32];
    uint8_t h2c[32];
    uint64_t tx_seq;
    uint64_t rx_max_seq;
    uint64_t rx_bitmap;
    int active;
} LvGcm;

static int lv_gcm_seal(LvGcm *g, const uint8_t *pt, size_t len, uint8_t *out, uint64_t *seq_out) {
    if (!g->active || !g_ossl.fCtxNew) return -1;
    uint64_t sq = g->tx_seq++;
    uint8_t nonce[12] = {'B','D','2', 2};
    lv_put64(nonce + 4, sq);
    static const uint8_t aad[4] = {'B','D','K','2'};
    EVP_CIPHER_CTX *ctx = g_ossl.fCtxNew();
    if (!ctx) return -1;
    int l1 = 0, l2 = 0, ok = 0;
    if (g_ossl.fEncInit(ctx, g_ossl.fAes256Gcm(), NULL, NULL, NULL) == 1 &&
        g_ossl.fCtrl(ctx, LV_EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
        g_ossl.fEncInit(ctx, NULL, NULL, g->c2h, nonce) == 1 &&
        g_ossl.fEncUpd(ctx, NULL, &l1, aad, 4) == 1 &&
        g_ossl.fEncUpd(ctx, out, &l1, pt, (int)len) == 1 &&
        g_ossl.fEncFin(ctx, out + l1, &l2) == 1 &&
        g_ossl.fCtrl(ctx, LV_EVP_CTRL_GCM_GET_TAG, 16, out + l1 + l2) == 1) {
        ok = 1;
    }
    g_ossl.fCtxFree(ctx);
    if (!ok) return -2;
    if (seq_out) *seq_out = sq;
    return l1 + l2 + 16;
}

static int lv_gcm_open(LvGcm *g, uint64_t sq, const uint8_t *ct, size_t len, uint8_t *pt_out) {
    if (!g->active || len < 16 || sq == 0 || !g_ossl.fCtxNew) return -1;
    if (sq <= g->rx_max_seq) {
        uint64_t diff = g->rx_max_seq - sq;
        if (diff >= 64u || ((g->rx_bitmap >> diff) & 1ULL)) return -2;
    }
    uint8_t nonce[12] = {'B','D','2', 1};
    lv_put64(nonce + 4, sq);
    static const uint8_t aad[4] = {'B','D','K','2'};
    size_t body = len - 16;
    uint8_t tag[16];
    memcpy(tag, ct + body, 16);

    EVP_CIPHER_CTX *ctx = g_ossl.fCtxNew();
    if (!ctx) return -1;
    int l1 = 0, l2 = 0, ok = 0;
    if (g_ossl.fDecInit(ctx, g_ossl.fAes256Gcm(), NULL, NULL, NULL) == 1 &&
        g_ossl.fCtrl(ctx, LV_EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
        g_ossl.fDecInit(ctx, NULL, NULL, g->h2c, nonce) == 1 &&
        g_ossl.fDecUpd(ctx, NULL, &l1, aad, 4) == 1 &&
        g_ossl.fDecUpd(ctx, pt_out, &l1, ct, (int)body) == 1 &&
        g_ossl.fCtrl(ctx, LV_EVP_CTRL_GCM_SET_TAG, 16, tag) == 1 &&
        g_ossl.fDecFin(ctx, pt_out + l1, &l2) == 1) {
        ok = 1;
    }
    g_ossl.fCtxFree(ctx);
    if (!ok) return -3;
    if (sq > g->rx_max_seq) {
        uint64_t sh = sq - g->rx_max_seq;
        g->rx_bitmap = (sh >= 64u) ? 1ULL : ((g->rx_bitmap << sh) | 1ULL);
        g->rx_max_seq = sq;
    } else {
        g->rx_bitmap |= (1ULL << (g->rx_max_seq - sq));
    }
    return l1 + l2;
}

// ============================================================================
// 2. RUNTIME dlopen(libavcodec/libavutil) H.264 DECODER (ABI-SAFE ACROSS FFmpeg 4-8)
// ============================================================================

typedef struct { uint8_t *data[8]; int linesize[8]; } LvAvFrameHead;
typedef struct { void *buf; int64_t pts; int64_t dts; uint8_t *data; int size; } LvAvPktHead;

typedef const void *(*pAvFindDecByName)(const char *);
typedef const void *(*pAvFindDec)(int);
typedef void *(*pAvAllocCtx)(const void *);
typedef void (*pAvFreeCtx)(void **);
typedef int (*pAvOpen2)(void *, const void *, void **);
typedef int (*pAvSendPkt)(void *, const void *);
typedef int (*pAvRecvFrame)(void *, void *);
typedef void *(*pAvFrameAlloc)(void);
typedef void (*pAvFrameFree)(void **);
typedef void (*pAvFrameUnref)(void *);
typedef void *(*pAvPktAlloc)(void);
typedef void (*pAvPktFree)(void **);
typedef int (*pAvNewPkt)(void *, int);
typedef void (*pAvPktUnref)(void *);
typedef int (*pAvOptSet)(void *, const char *, const char *, int);

typedef struct {
    void *lavc, *lavu;
    void *ctx;
    void *frame;
    void *pkt;
    int is_hw;
    pAvSendPkt fSend;
    pAvRecvFrame fRecv;
    pAvFrameUnref fFrameUnref;
    pAvNewPkt fNewPkt;
    pAvPktUnref fPktUnref;
    pAvFreeCtx fFreeCtx;
    pAvFrameFree fFrameFree;
    pAvPktFree fPktFree;
} LvH264Dec;

static int lv_h264_open(LvH264Dec *d) {
    memset(d, 0, sizeof(*d));
    const char *avc_names[] = { "libavcodec.so.61", "libavcodec.so.60", "libavcodec.so.59", "libavcodec.so.58", "libavcodec.so" };
    const char *avu_names[] = { "libavutil.so.59", "libavutil.so.58", "libavutil.so.57", "libavutil.so.56", "libavutil.so" };
    for (int i = 0; i < 5 && !d->lavc; i++) d->lavc = dlopen(avc_names[i], RTLD_LAZY);
    for (int i = 0; i < 5 && !d->lavu; i++) d->lavu = dlopen(avu_names[i], RTLD_LAZY);
    if (!d->lavc || !d->lavu) return -1;

    pAvFindDecByName fByName = (pAvFindDecByName)dlsym(d->lavc, "avcodec_find_decoder_by_name");
    pAvFindDec fById = (pAvFindDec)dlsym(d->lavc, "avcodec_find_decoder");
    pAvAllocCtx fAlloc = (pAvAllocCtx)dlsym(d->lavc, "avcodec_alloc_context3");
    pAvOpen2 fOpen = (pAvOpen2)dlsym(d->lavc, "avcodec_open2");
    d->fFreeCtx = (pAvFreeCtx)dlsym(d->lavc, "avcodec_free_context");
    d->fSend = (pAvSendPkt)dlsym(d->lavc, "avcodec_send_packet");
    d->fRecv = (pAvRecvFrame)dlsym(d->lavc, "avcodec_receive_frame");
    pAvFrameAlloc fFrAlloc = (pAvFrameAlloc)dlsym(d->lavu, "av_frame_alloc");
    d->fFrameFree = (pAvFrameFree)dlsym(d->lavu, "av_frame_free");
    d->fFrameUnref = (pAvFrameUnref)dlsym(d->lavu, "av_frame_unref");
    pAvPktAlloc fPkAlloc = (pAvPktAlloc)dlsym(d->lavc, "av_packet_alloc");
    d->fPktFree = (pAvPktFree)dlsym(d->lavc, "av_packet_free");
    d->fNewPkt = (pAvNewPkt)dlsym(d->lavc, "av_new_packet");
    d->fPktUnref = (pAvPktUnref)dlsym(d->lavc, "av_packet_unref");
    pAvOptSet fOptSet = (pAvOptSet)dlsym(d->lavu, "av_opt_set");

    if (!fById || !fAlloc || !fOpen || !d->fSend || !d->fRecv || !fFrAlloc || !fPkAlloc || !d->fNewPkt) return -2;

    // Try hardware-accelerated Linux decoders first (QSV / NVDEC / V4L2-M2M), fallback to low-delay multi-thread SW H.264
    const char *hw_cands[] = { "h264_cuvid", "h264_qsv", "h264_v4l2m2m" };
    for (int i = 0; i < 3 && !d->ctx && fByName; i++) {
        const void *codec = fByName(hw_cands[i]);
        if (!codec) continue;
        void *c = fAlloc(codec);
        if (!c) continue;
        if (fOptSet) { fOptSet(c, "flags", "low_delay", 0); }
        if (fOpen(c, codec, NULL) == 0) { d->ctx = c; d->is_hw = 1; }
        else if (d->fFreeCtx) d->fFreeCtx(&c);
    }
    if (!d->ctx) {
        const void *codec = fById(27); // AV_CODEC_ID_H264 == 27 across all FFmpeg versions
        if (!codec) return -3;
        d->ctx = fAlloc(codec);
        if (!d->ctx) return -4;
        if (fOptSet) {
            fOptSet(d->ctx, "flags", "low_delay", 0);
            fOptSet(d->ctx, "flags2", "fast", 0);
            fOptSet(d->ctx, "threads", "4", 0);
        }
        if (fOpen(d->ctx, codec, NULL) != 0) {
            if (d->fFreeCtx) d->fFreeCtx(&d->ctx);
            return -5;
        }
    }
    d->frame = fFrAlloc();
    d->pkt = fPkAlloc();
    return (d->frame && d->pkt) ? 0 : -6;
}

static void lv_h264_close(LvH264Dec *d) {
    if (d->pkt && d->fPktFree) d->fPktFree(&d->pkt);
    if (d->frame && d->fFrameFree) d->fFrameFree(&d->frame);
    if (d->ctx && d->fFreeCtx) d->fFreeCtx(&d->ctx);
}

static void lv_yuv_to_bgra(const LvAvFrameHead *fr, uint32_t w, uint32_t h, uint8_t *bgra) {
    if (fr->linesize[0] <= 0 || fr->linesize[1] <= 0) return;
    int is_nv12 = (fr->data[2] == NULL);
    for (uint32_t y = 0; y < h; y++) {
        const uint8_t *yr = fr->data[0] + (size_t)y * (size_t)fr->linesize[0];
        const uint8_t *ur = fr->data[1] + (size_t)(y >> 1) * (size_t)fr->linesize[1];
        const uint8_t *vr = is_nv12 ? ur : (fr->data[2] + (size_t)(y >> 1) * (size_t)fr->linesize[2]);
        uint8_t *dst = bgra + (size_t)y * w * 4u;
        for (uint32_t x = 0; x < w; x++) {
            int Y = (int)yr[x] - 16; if (Y < 0) Y = 0;
            int U = is_nv12 ? ((int)ur[x & ~1u] - 128) : ((int)ur[x >> 1] - 128);
            int V = is_nv12 ? ((int)ur[(x & ~1u) + 1] - 128) : ((int)vr[x >> 1] - 128);
            int C = 298 * Y + 128;
            int r = (C + 409 * V) >> 8;
            int g = (C - 100 * U - 208 * V) >> 8;
            int b = (C + 516 * U) >> 8;
            dst[x * 4 + 0] = (uint8_t)(b < 0 ? 0 : (b > 255 ? 255 : b));
            dst[x * 4 + 1] = (uint8_t)(g < 0 ? 0 : (g > 255 ? 255 : g));
            dst[x * 4 + 2] = (uint8_t)(r < 0 ? 0 : (r > 255 ? 255 : r));
            dst[x * 4 + 3] = 255;
        }
    }
}

// ============================================================================
// 3. TARGET PARSER + WEBSOCKET CLIENT (ws:// & TLS 1.3 wss://) + X11 VIEWER
// ============================================================================

typedef struct { char host[192]; uint16_t port; char pin[128]; int tls; } LvTarget;

static int lv_b32(char c) {
    if (c >= 'a' && c <= 'z') c = (char)(c - 32);
    if (c == 'O') return 0;
    if (c == 'I' || c == 'L') return 1;
    const char *a = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    const char *p = strchr(a, c);
    return p ? (int)(p - a) : -1;
}

static int lv_parse_target(const char *raw, const char *opt_pin, LvTarget *out) {
    memset(out, 0, sizeof(*out));
    out->port = 21118;
    if (opt_pin && opt_pin[0]) snprintf(out->pin, sizeof(out->pin), "%s", opt_pin);
    if (!raw || !raw[0]) return -1;
    char s[320];
    snprintf(s, sizeof(s), "%s", raw);
    char *p = s;
    while (*p == ' ' || *p == '\t') p++;
    size_t len = strlen(p);
    while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\r' || p[len - 1] == '\n')) p[--len] = '\0';
    if (!len) return -1;

    if (strncasecmp(p, "https://", 8) == 0 || strncasecmp(p, "wss://", 6) == 0 ||
        strncasecmp(p, "http://", 7) == 0  || strncasecmp(p, "ws://", 5) == 0) {
        int tls = (strncasecmp(p, "https://", 8) == 0 || strncasecmp(p, "wss://", 6) == 0);
        char *rest = strstr(p, "://") + 3;
        out->tls = tls; out->port = tls ? 443 : 21118;
        char *hash = strchr(rest, '#');
        if (hash) {
            *hash++ = '\0';
            if (strncasecmp(hash, "pin=", 4) == 0) hash += 4;
            if (*hash && !out->pin[0]) snprintf(out->pin, sizeof(out->pin), "%s", hash);
        }
        char *sl = strchr(rest, '/'); if (sl) *sl = '\0';
        char *col = strrchr(rest, ':');
        if (col && col[1]) { *col++ = '\0'; int pv = atoi(col); if (pv > 0 && pv <= 65535) out->port = (uint16_t)pv; }
        snprintf(out->host, sizeof(out->host), "%s", rest);
        return out->host[0] ? 0 : -1;
    }
    if (strncasecmp(p, "blooddesk://w/", 14) == 0) {
        char *rest = p + 14;
        char *q = strchr(rest, '?'); if (q) *q = '\0';
        char *sl = strchr(rest, '/'); if (!sl) return -1;
        *sl++ = '\0';
        if (*sl && !out->pin[0]) snprintf(out->pin, sizeof(out->pin), "%s", sl);
        out->tls = 1; out->port = 443;
        char *col = strrchr(rest, ':');
        if (col && col[1]) { *col++ = '\0'; out->port = (uint16_t)atoi(col); }
        snprintf(out->host, sizeof(out->host), "%s", rest);
        return out->host[0] ? 0 : -1;
    }
    if (strncasecmp(p, "bdk@", 4) == 0) {
        char *rest = p + 4, *hash = strchr(rest, '#');
        if (hash) { *hash++ = '\0'; if (*hash && !out->pin[0]) snprintf(out->pin, sizeof(out->pin), "%s", hash); }
        out->tls = 1; out->port = 443;
        if (strchr(rest, '.')) snprintf(out->host, sizeof(out->host), "%s", rest);
        else snprintf(out->host, sizeof(out->host), "%s.trycloudflare.com", rest);
        return out->host[0] ? 0 : -1;
    }
    char clean[140]; int cn = 0;
    for (size_t i = 0; i < len && cn < 132; i++) {
        if (p[i] != ' ' && p[i] != '-') clean[cn++] = (p[i] >= 'a' && p[i] <= 'z') ? (char)(p[i] - 32) : p[i];
    }
    clean[cn] = '\0';
    if (cn == 12 && !strchr(p, '.') && !strchr(p, ':')) {
        uint64_t v60 = 0; int ok = 1;
        for (int i = 0; i < 12; i++) { int v = lv_b32(clean[i]); if (v < 0) { ok = 0; break; } v60 = (v60 << 5) | (uint64_t)v; }
        if (ok) {
            snprintf(out->host, sizeof(out->host), "%u.%u.%u.%u",
                (unsigned)((v60 >> 52) & 0xFFu), (unsigned)((v60 >> 44) & 0xFFu),
                (unsigned)((v60 >> 36) & 0xFFu), (unsigned)((v60 >> 28) & 0xFFu));
            out->port = 21118; out->tls = 0;
            if (!out->pin[0]) snprintf(out->pin, sizeof(out->pin), "%06u", (unsigned)((v60 >> 8) & 0xFFFFFu));
            return 0;
        }
    }
    if (cn > 8 && clean[0] == 'W' && !strchr(p, '.') && !strchr(p, ':')) {
        uint8_t bits[660]; int nb = 0, ok = 1;
        for (int i = 1; i < cn && nb + 5 <= 660; i++) {
            int v = lv_b32(clean[i]); if (v < 0) { ok = 0; break; }
            for (int b = 4; b >= 0; b--) bits[nb++] = (uint8_t)((v >> b) & 1);
        }
        if (ok && nb >= 37) {
            int mode = bits[0], tlen = 0;
            for (int i = 0; i < 6; i++) tlen = (tlen << 1) | bits[1 + i];
            uint32_t pv = 0;
            for (int i = 0; i < 20; i++) pv = (pv << 1) | bits[7 + i];
            int pos = 27; char slug[96] = {0};
            if (mode == 0 && pos + tlen * 5 <= nb && tlen < 80) {
                for (int i = 0; i < tlen; i++) { int v = 0; for (int b = 0; b < 5; b++) v = (v << 1) | bits[pos++]; slug[i] = (v == 26) ? '-' : (char)('a' + v); }
                snprintf(out->host, sizeof(out->host), "%s.trycloudflare.com", slug);
                out->port = 443; out->tls = 1;
                if (!out->pin[0]) snprintf(out->pin, sizeof(out->pin), "%06u", pv);
                return 0;
            } else if (mode == 1 && pos + tlen * 8 <= nb && tlen < 80) {
                for (int i = 0; i < tlen; i++) { int v = 0; for (int b = 0; b < 8; b++) v = (v << 1) | bits[pos++]; slug[i] = (char)v; }
                snprintf(out->host, sizeof(out->host), "%s", slug);
                out->port = 443; out->tls = 1;
                if (!out->pin[0]) snprintf(out->pin, sizeof(out->pin), "%06u", pv);
                return 0;
            }
        }
    }
    char *col = strrchr(p, ':');
    if (col && col[1]) { *col++ = '\0'; int pv = atoi(col); if (pv > 0 && pv <= 65535) out->port = (uint16_t)pv; }
    if (out->port == 443) out->tls = 1;
    snprintf(out->host, sizeof(out->host), "%s", p);
    return out->host[0] ? 0 : -1;
}

typedef struct {
    int fd;
    SSL_CTX *sctx;
    SSL *ssl;
} LvConn;

static int lv_conn_write_all(LvConn *c, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = c->ssl ? g_ossl.fSslWrite(c->ssl, buf + off, (int)(len - off))
                           : send(c->fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int lv_conn_read_exact(LvConn *c, uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = c->ssl ? g_ossl.fSslRead(c->ssl, buf + off, (int)(len - off))
                           : recv(c->fd, buf + off, len - off, 0);
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int lv_ws_send_frame(LvConn *c, uint8_t opcode, const uint8_t *pl, size_t len) {
    uint8_t hdr[14];
    hdr[0] = (uint8_t)(0x80u | (opcode & 0x0Fu));
    size_t hlen = 2;
    if (len < 126) hdr[1] = (uint8_t)(0x80u | len);
    else if (len <= 65535) { hdr[1] = 0x80u | 126u; hdr[2] = (uint8_t)(len >> 8); hdr[3] = (uint8_t)len; hlen = 4; }
    else {
        hdr[1] = 0x80u | 127u;
        memset(hdr + 2, 0, 4);
        hdr[6] = (uint8_t)(len >> 24); hdr[7] = (uint8_t)(len >> 16); hdr[8] = (uint8_t)(len >> 8); hdr[9] = (uint8_t)len;
        hlen = 10;
    }
    uint8_t mask[4];
    lv_rand_bytes(mask, 4);
    memcpy(hdr + hlen, mask, 4);
    hlen += 4;
    uint8_t *frame = (uint8_t *)malloc(hlen + len);
    if (!frame) return -1;
    memcpy(frame, hdr, hlen);
    for (size_t i = 0; i < len; i++) frame[hlen + i] = pl[i] ^ mask[i & 3];
    int rc = lv_conn_write_all(c, frame, hlen + len);
    free(frame);
    return rc;
}

static int lv_connect_timeout(int fd, const struct sockaddr *sa, socklen_t len, int ms) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) return -1;
    int rc = connect(fd, sa, len);
    if (rc != 0 && errno == EINPROGRESS) {
        struct pollfd pf = { fd, POLLOUT, 0 };
        int err = 0; socklen_t el = sizeof(err);
        rc = (poll(&pf, 1, ms) == 1 && getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err == 0) ? 0 : -1;
    }
    if (rc == 0 && fcntl(fd, F_SETFL, fl) < 0) rc = -1;
    return rc;
}

static int lv_ws_connect(LvConn *c, const LvTarget *t) {
    memset(c, 0, sizeof(*c));
    c->fd = -1;
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    char ps[16]; snprintf(ps, sizeof(ps), "%u", (unsigned)t->port);
    if (getaddrinfo(t->host, ps, &hints, &res) != 0 || !res) return -1;
    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        if (lv_connect_timeout(fd, ai->ai_addr, ai->ai_addrlen, 5000) == 0) break;
        close(fd); fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) return -2;
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    c->fd = fd;
    // A host that accepts but never answers must not block the window forever.
    struct timeval hs_tv = { 5, 0 }, no_tv = { 0, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &hs_tv, sizeof(hs_tv));

    if (t->tls) {
        if (!g_ossl.fTlsMethod || !g_ossl.fSslCtxNew || !g_ossl.fSslNew || !g_ossl.fSslConn) return -3;
        c->sctx = g_ossl.fSslCtxNew(g_ossl.fTlsMethod());
        if (!c->sctx) return -4;
        if (g_ossl.fSslDefPaths) g_ossl.fSslDefPaths(c->sctx);
        c->ssl = g_ossl.fSslNew(c->sctx);
        if (!c->ssl) return -5;
        g_ossl.fSslSetFd(c->ssl, fd);
        if (g_ossl.fSslCtrl) g_ossl.fSslCtrl(c->ssl, LV_SSL_CTRL_SET_TLSEXT_HOSTNAME, 0, (void *)t->host);
        if (g_ossl.fSslConn(c->ssl) != 1) return -6;
    }

    char req[512];
    int rn = snprintf(req, sizeof(req),
        "GET /ws HTTP/1.1\r\nHost: %s:%u\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        t->host, (unsigned)t->port);
    if (lv_conn_write_all(c, (const uint8_t *)req, (size_t)rn) != 0) return -7;
    char hdr[1024]; size_t hp = 0;
    while (hp + 1 < sizeof(hdr)) {
        uint8_t ch = 0;
        if (lv_conn_read_exact(c, &ch, 1) != 0) return -8;
        hdr[hp++] = (char)ch;
        if (hp >= 4 && memcmp(hdr + hp - 4, "\r\n\r\n", 4) == 0) break;
    }
    hdr[hp] = '\0';
    if (!strstr(hdr, "101")) return -9;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &no_tv, sizeof(no_tv));
    return 0;
}

// Minimal X11 dynamic ABI (zero libX11-dev compile-time dependency!)
typedef unsigned long LvXID;
typedef void LvDisplay;
typedef void *LvGC;
typedef struct {
    int width, height, xoffset, format;
    char *data;
    int byte_order, bitmap_unit, bitmap_bit_order, bitmap_pad, depth, bytes_per_line, bits_per_pixel;
    unsigned long red_mask, green_mask, blue_mask;
    void *obdata;
    struct { void *a, *b, *c, *d, *e, *f; } f;
} LvXImage;
typedef union {
    int type;
    struct { int type; unsigned long serial; int send_event; LvDisplay *dpy; LvXID win, root, sub; unsigned long time; int x, y, xr, yr; unsigned int state, keycode; int same; } xkey;
    struct { int type; unsigned long serial; int send_event; LvDisplay *dpy; LvXID win, root, sub; unsigned long time; int x, y, xr, yr; unsigned int state, button; int same; } xbutton;
    struct { int type; unsigned long serial; int send_event; LvDisplay *dpy; LvXID win, root, sub; unsigned long time; int x, y, xr, yr; unsigned int state; char is_hint; int same; } xmotion;
    struct { int type; unsigned long serial; int send_event; LvDisplay *dpy; LvXID win; int mode, detail; } xfocus;
    struct { int type; unsigned long serial; int send_event; LvDisplay *dpy; LvXID win; int x, y, width, height, count; } xexpose;
    struct { int type; unsigned long serial; int send_event; LvDisplay *dpy; LvXID event, win; int x, y, width, height, border_width; LvXID above; int override_redirect; } xconfigure;
    struct { int type; unsigned long serial; int send_event; LvDisplay *dpy; LvXID win; LvXID msg_type; int format; union { char b[20]; short s[10]; long l[5]; } data; } xclient;
    long pad[24];
} LvXEvent;

typedef LvDisplay *(*pXOpenDpy)(const char *);
typedef int (*pXCloseDpy)(LvDisplay *);
typedef int (*pXDefScr)(LvDisplay *);
typedef LvXID (*pXRootWin)(LvDisplay *, int);
typedef void *(*pXDefVis)(LvDisplay *, int);
typedef int (*pXDefDep)(LvDisplay *, int);
typedef LvXID (*pXCreateWin)(LvDisplay *, LvXID, int, int, unsigned int, unsigned int, unsigned int, unsigned long, unsigned long);
typedef int (*pXStoreName)(LvDisplay *, LvXID, const char *);
typedef int (*pXChangeProp)(LvDisplay *, LvXID, LvXID, LvXID, int, int, const unsigned char *, int);
typedef int (*pXSelectInput)(LvDisplay *, LvXID, long);
typedef int (*pXMapWin)(LvDisplay *, LvXID);
typedef int (*pXFlush)(LvDisplay *);
typedef int (*pXPending)(LvDisplay *);
typedef int (*pXNextEv)(LvDisplay *, LvXEvent *);
typedef LvGC (*pXCreateGC)(LvDisplay *, LvXID, unsigned long, void *);
typedef int (*pXFreeGC)(LvDisplay *, LvGC);
typedef LvXImage *(*pXCreateImage)(LvDisplay *, void *, unsigned int, int, int, char *, unsigned int, unsigned int, int, int);
typedef int (*pXPutImage)(LvDisplay *, LvXID, LvGC, LvXImage *, int, int, int, int, unsigned int, unsigned int);
typedef int (*pXGrabKeybd)(LvDisplay *, LvXID, int, int, int, unsigned long);
typedef int (*pXUngrabKeybd)(LvDisplay *, unsigned long);
typedef LvXID (*pXInternAtom)(LvDisplay *, const char *, int);
typedef int (*pXSetWMProto)(LvDisplay *, LvXID, LvXID *, int);
typedef int (*pXSendEvent)(LvDisplay *, LvXID, int, long, LvXEvent *);
typedef unsigned long (*pXLookupKeysym)(void *, int);
typedef int (*pXSetFg)(LvDisplay *, LvGC, unsigned long);
typedef int (*pXFillRect)(LvDisplay *, LvXID, LvGC, int, int, unsigned int, unsigned int);
typedef int (*pXDrawStr)(LvDisplay *, LvXID, LvGC, int, int, const char *, int);

static void lv_set_title(LvDisplay *dpy, LvXID win, pXStoreName fStoreName,
                         pXChangeProp fChangeProp, LvXID atom_net_wm_name, LvXID atom_utf8,
                         const char *utf8) {
    if (!utf8) return;
    char ascii[320];
    size_t o = 0;
    for (size_t i = 0; utf8[i] && o + 4 < sizeof(ascii); ) {
        unsigned char c = (unsigned char)utf8[i];
        if (c == 0xE2 && (unsigned char)utf8[i + 1] == 0x80 && (unsigned char)utf8[i + 2] == 0x94) {
            ascii[o++] = '-';
            i += 3;
        } else if (c == 0xC2 && (unsigned char)utf8[i + 1] == 0xB7) {
            ascii[o++] = '-';
            i += 2;
        } else if (c < 0x80) {
            ascii[o++] = (char)c;
            i++;
        } else {
            i++;
            while (((unsigned char)utf8[i] & 0xC0u) == 0x80u) i++;
            ascii[o++] = '?';
        }
    }
    ascii[o] = '\0';
    if (fStoreName) fStoreName(dpy, win, ascii);
    if (fChangeProp && atom_net_wm_name && atom_utf8) {
        fChangeProp(dpy, win, atom_net_wm_name, atom_utf8, 8, 0 /* PropModeReplace */,
                    (const unsigned char *)utf8, (int)strlen(utf8));
    }
}

static void lv_fit_rect(int win_w, int win_h, uint32_t src_w, uint32_t src_h,
                        int *out_x, int *out_y, int *out_w, int *out_h) {
    if (win_w <= 0 || win_h <= 0 || src_w == 0 || src_h == 0) {
        *out_x = 0; *out_y = 0;
        *out_w = win_w > 0 ? win_w : 1;
        *out_h = win_h > 0 ? win_h : 1;
        return;
    }
    uint64_t lhs = (uint64_t)win_w * (uint64_t)src_h;
    uint64_t rhs = (uint64_t)win_h * (uint64_t)src_w;
    int dw, dh;
    if (lhs > rhs) {
        dh = win_h;
        dw = (int)(((uint64_t)win_h * (uint64_t)src_w) / (uint64_t)src_h);
    } else {
        dw = win_w;
        dh = (int)(((uint64_t)win_w * (uint64_t)src_h) / (uint64_t)src_w);
    }
    if (dw < 1) dw = 1;
    if (dh < 1) dh = 1;
    if (dw > win_w) dw = win_w;
    if (dh > win_h) dh = win_h;
    *out_w = dw;
    *out_h = dh;
    *out_x = (win_w - dw) / 2;
    *out_y = (win_h - dh) / 2;
}

static void lv_map_pointer(int px, int py, int win_w, int win_h, uint32_t fw, uint32_t fh,
                           uint16_t *out_rx, uint16_t *out_ry) {
    int dx, dy, dw, dh;
    lv_fit_rect(win_w, win_h, fw, fh, &dx, &dy, &dw, &dh);
    int lx = px - dx;
    int ly = py - dy;
    if (lx < 0) lx = 0;
    if (lx >= dw) lx = dw - 1;
    if (ly < 0) ly = 0;
    if (ly >= dh) ly = dh - 1;
    int rx = (int)(((uint64_t)lx * (uint64_t)fw) / (uint64_t)dw);
    int ry = (int)(((uint64_t)ly * (uint64_t)fh) / (uint64_t)dh);
    if (rx < 0) rx = 0;
    if ((uint32_t)rx >= fw) rx = (int)(fw - 1);
    if (ry < 0) ry = 0;
    if ((uint32_t)ry >= fh) ry = (int)(fh - 1);
    *out_rx = (uint16_t)rx;
    *out_ry = (uint16_t)ry;
}

static void lv_scale_bgra(const uint8_t *src, uint32_t sw, uint32_t sh,
                          uint8_t *dst, int dw, int dh) {
    if (dw <= 0 || dh <= 0 || sw == 0 || sh == 0) return;
    if ((uint32_t)dw == sw && (uint32_t)dh == sh) {
        memcpy(dst, src, (size_t)sw * (size_t)sh * 4u);
        return;
    }
    uint64_t x_step = ((uint64_t)sw << 16) / (uint64_t)dw;
    uint64_t y_step = ((uint64_t)sh << 16) / (uint64_t)dh;
    uint64_t sy_fp = 0;
    for (int y = 0; y < dh; y++, sy_fp += y_step) {
        uint32_t sy = (uint32_t)(sy_fp >> 16);
        if (sy >= sh) sy = sh - 1;
        const uint32_t *srow = (const uint32_t *)(src + (size_t)sy * (size_t)sw * 4u);
        uint32_t *drow = (uint32_t *)(dst + (size_t)y * (size_t)dw * 4u);
        uint64_t sx_fp = 0;
        for (int x = 0; x < dw; x++, sx_fp += x_step) {
            uint32_t sx = (uint32_t)(sx_fp >> 16);
            if (sx >= sw) sx = sw - 1;
            drow[x] = srow[sx];
        }
    }
}

static void lv_conn_close(LvConn *c) {
    if (c->ssl && g_ossl.fSslFree) { g_ossl.fSslFree(c->ssl); c->ssl = NULL; }
    if (c->sctx && g_ossl.fSslCtxFree) { g_ossl.fSslCtxFree(c->sctx); c->sctx = NULL; }
    if (c->fd >= 0) { close(c->fd); c->fd = -1; }
}

static uint16_t keysym_to_vk(unsigned long ks) {
    if (ks >= 'a' && ks <= 'z') return (uint16_t)(ks - 32);
    if (ks >= 'A' && ks <= 'Z') return (uint16_t)ks;
    if (ks >= '0' && ks <= '9') return (uint16_t)ks;
    if (ks >= 0xFFBE && ks <= 0xFFD5) return (uint16_t)(0x70 + (ks - 0xFFBE)); // F1-F24
    if (ks >= 0xFFB0 && ks <= 0xFFB9) return (uint16_t)(0x60 + (ks - 0xFFB0)); // KP_0-KP_9
    switch (ks) {
        case 0xFF08: return 0x08; // BackSpace
        case 0xFF09: return 0x09; // Tab
        case 0xFF0D: return 0x0D; // Return
        case 0xFF8D: return 0x0D; // KP_Enter (matches platform_posix.c / viewer_macos.c)
        case 0xFF13: return 0x13; // Pause
        case 0xFF14: return 0x91; // Scroll_Lock
        case 0xFF1B: return 0x1B; // Escape
        case 0x0020: return 0x20; // Space
        case 0xFF61: return 0x2C; // Print
        case 0xFF63: return 0x2D; // Insert
        case 0xFFFF: return 0x2E; // Delete
        case 0xFF50: case 0xFF95: return 0x24; // Home / KP_Home
        case 0xFF51: case 0xFF96: return 0x25; // Left / KP_Left
        case 0xFF52: case 0xFF97: return 0x26; // Up / KP_Up
        case 0xFF53: case 0xFF98: return 0x27; // Right / KP_Right
        case 0xFF54: case 0xFF99: return 0x28; // Down / KP_Down
        case 0xFF55: case 0xFF9A: return 0x21; // Page_Up / KP_Prior
        case 0xFF56: case 0xFF9B: return 0x22; // Page_Down / KP_Next
        case 0xFF57: case 0xFF9C: return 0x23; // End / KP_End
        case 0xFF9D: return 0x0C; // KP_Begin (VK_CLEAR)
        case 0xFF9E: return 0x2D; // KP_Insert
        case 0xFF9F: return 0x2E; // KP_Delete
        case 0xFF67: return 0x5D; // Menu (VK_APPS)
        case 0xFF7F: return 0x90; // Num_Lock
        case 0xFFE5: return 0x14; // Caps_Lock
        case 0xFFAC: return 0x6E; // KP_Separator (decimal key of some layouts)
        case 0xFFAA: return 0x6A; // KP_Multiply
        case 0xFFAB: return 0x6B; // KP_Add
        case 0xFFAD: return 0x6D; // KP_Subtract
        case 0xFFAE: return 0x6E; // KP_Decimal
        case 0xFFAF: return 0x6F; // KP_Divide
        case 0x002C: return 0xBC; // ,
        case 0x002E: return 0xBE; // .
        case 0x002F: return 0xBF; // /
        case 0x002D: return 0xBD; // -
        case 0x003D: return 0xBB; // =
        case 0x003B: return 0xBA; // ;
        case 0x0027: return 0xDE; // '
        case 0x005B: return 0xDB; // [
        case 0x005C: return 0xDC; // backslash
        case 0x0060: return 0xC0; // `
        case 0x005D: return 0xDD; // ]
        case 0x003C: return 0xE2; // less / ISO 102 (VK_OEM_102)
        case 0xFFE1: return 0x10; // Shift_L
        case 0xFFE2: return 0xA1; // Shift_R
        case 0xFFE3: return 0x11; // Control_L
        case 0xFFE4: return 0xA3; // Control_R
        case 0xFFE9: return 0x12; // Alt_L
        case 0xFFEA: case 0xFE03: return 0xA5; // Alt_R / ISO_Level3_Shift
        case 0xFFEB: return 0x5B; // Super_L (Win)
        case 0xFFEC: return 0x5C; // Super_R
        default: return 0;
    }
}

typedef struct {
    LvTarget tgt;
    LvConn conn;
    LvGcm gcm, pend_pin, pend_pass;
    int has_pin, has_pass;
    uint32_t tx_seq;
    pthread_mutex_t tx_mu;
    pthread_mutex_t fb_mu;
    volatile int running;
    volatile int authed;
    volatile int auth_rejected;
    volatile int user_quit;
    volatile int need_reconnect;
    volatile int jpeg_warned;
    volatile int frames;
    volatile int rtt_ms;
    char auth_err[192];
    uint64_t last_rx_us;
    uint32_t fb_w, fb_h;
    uint8_t *bgra;
    size_t bgra_cap;
    int fb_dirty;
    LvH264Dec dec;
} LvApp;

static const char *const LV_JPEG_MSG = "This host sends JPEG instead of H.264 (install ffmpeg on Linux or use the web viewer)";

static int lv_send_bdk(LvApp *a, uint8_t kind, uint8_t flags, const uint8_t *pl, size_t plen) {
    uint8_t inner[512];
    uint8_t outer[560];
    if (16 + plen > sizeof(inner)) return -1;
    pthread_mutex_lock(&a->tx_mu);
    uint32_t seq = a->tx_seq++;
    inner[0]='B'; inner[1]='D'; inner[2]='K'; inner[3]='1';
    inner[4]=kind; inner[5]=flags; inner[6]=0; inner[7]=0;
    lv_put32(inner + 8, seq); lv_put32(inner + 12, (uint32_t)plen);
    if (plen > 0 && pl) memcpy(inner + 16, pl, plen);
    int rc = -1;
    if (a->gcm.active && kind != LV_KIND_AUTH_PROOF) {
        uint64_t aseq = 0;
        int sl = lv_gcm_seal(&a->gcm, inner, 16 + plen, outer + 16, &aseq);
        if (sl > 0) {
            outer[0]='B'; outer[1]='D'; outer[2]='K'; outer[3]='1';
            outer[4]=LV_KIND_ENCRYPTED; outer[5]=1; outer[6]=0; outer[7]=0;
            lv_put32(outer + 8, (uint32_t)aseq); lv_put32(outer + 12, (uint32_t)sl);
            rc = lv_ws_send_frame(&a->conn, 0x02, outer, (size_t)(16 + sl));
        }
    } else {
        rc = lv_ws_send_frame(&a->conn, 0x02, inner, 16 + plen);
    }
    pthread_mutex_unlock(&a->tx_mu);
    return rc;
}

static void lv_compute_proof(const uint8_t nonce[32], const uint8_t *sec, size_t slen, uint8_t out[32]) {
    uint8_t buf[256]; if (slen > 180) slen = 180;
    memcpy(buf, "BDK-AUTH-V2:", 12); memcpy(buf + 12, nonce, 32); buf[44] = ':';
    memcpy(buf + 45, sec, slen);
    lv_sha256(buf, 45 + slen, out);
}

static void lv_derive_keys(const uint8_t sh[32], const uint8_t nonce[32], const uint8_t prf[32], uint8_t c2h[32], uint8_t h2c[32]) {
    uint8_t salt[64], prk[32];
    memcpy(salt, nonce, 32); memcpy(salt + 32, prf, 32);
    lv_hmac_sha256(salt, 64, sh, 32, prk);
    lv_hkdf_expand32(prk, "bdk2-c2h", c2h);
    lv_hkdf_expand32(prk, "bdk2-h2c", h2c);
}

static void *lv_rx_thread(void *arg) {
    LvApp *a = (LvApp *)arg;
    uint8_t *buf = (uint8_t *)malloc(2 * 1024 * 1024);
    uint8_t *dec_b = (uint8_t *)malloc(2 * 1024 * 1024);
    while (a->running && buf && dec_b) {
        uint8_t hdr[2];
        if (lv_conn_read_exact(&a->conn, hdr, 2) != 0) break;
        uint8_t op = hdr[0] & 0x0Fu;
        int masked = (hdr[1] & 0x80u) != 0;
        uint64_t len = hdr[1] & 0x7Fu;
        if (len == 126) { uint8_t b2[2]; if (lv_conn_read_exact(&a->conn, b2, 2) != 0) break; len = ((uint64_t)b2[0] << 8) | b2[1]; }
        else if (len == 127) { uint8_t b8[8]; if (lv_conn_read_exact(&a->conn, b8, 8) != 0) break; len = 0; for (int i=0;i<8;i++) len = (len << 8) | b8[i]; }
        uint8_t mk[4] = {0};
        if (masked && lv_conn_read_exact(&a->conn, mk, 4) != 0) break;
        if (len > 2 * 1024 * 1024) break;
        if (len > 0 && lv_conn_read_exact(&a->conn, buf, (size_t)len) != 0) break;
        if (masked) for (size_t i = 0; i < len; i++) buf[i] ^= mk[i & 3];
        if (op == 0x08) break;
        if (op == 0x09) {
            __atomic_store_n(&a->last_rx_us, lv_now_us(), __ATOMIC_RELAXED);
            pthread_mutex_lock(&a->tx_mu);
            lv_ws_send_frame(&a->conn, 0x0A, buf, (size_t)len);
            pthread_mutex_unlock(&a->tx_mu);
            continue;
        }
        if (op == 0x0A) {
            __atomic_store_n(&a->last_rx_us, lv_now_us(), __ATOMIC_RELAXED);
            continue;
        }
        if (op != 0x02 || len < 16 || buf[0]!='B' || buf[1]!='D' || buf[2]!='K' || buf[3]!='1') continue;

        const uint8_t *cur = buf;
        uint8_t kind = cur[4], flags = cur[5];
        uint32_t seq = lv_u32le(cur + 8), plen = lv_u32le(cur + 12);
        if (16u + plen > len) continue;
        const uint8_t *pl = cur + 16;
        __atomic_store_n(&a->last_rx_us, lv_now_us(), __ATOMIC_RELAXED);

        if (kind == LV_KIND_ENCRYPTED) {
            int dl = -1;
            if (a->gcm.active) dl = lv_gcm_open(&a->gcm, seq, pl, plen, dec_b);
            else if (a->has_pin) {
                dl = lv_gcm_open(&a->pend_pin, seq, pl, plen, dec_b);
                if (dl > 0) { a->gcm = a->pend_pin; a->has_pin = 0; a->has_pass = 0; a->authed = 1; uint8_t q = 1; lv_send_bdk(a, LV_KIND_SET_QUALITY, 0, &q, 1); }
                else if (a->has_pass) {
                    dl = lv_gcm_open(&a->pend_pass, seq, pl, plen, dec_b);
                    if (dl > 0) { a->gcm = a->pend_pass; a->has_pin = 0; a->has_pass = 0; a->authed = 1; uint8_t q = 1; lv_send_bdk(a, LV_KIND_SET_QUALITY, 0, &q, 1); }
                }
            }
            if (dl < 16 || dec_b[0]!='B' || dec_b[1]!='D' || dec_b[2]!='K' || dec_b[3]!='1') continue;
            kind = dec_b[4]; flags = dec_b[5]; seq = lv_u32le(dec_b + 8); plen = lv_u32le(dec_b + 12);
            if (16u + plen > (size_t)dl) continue;
            pl = dec_b + 16;
        }

        if (kind == LV_KIND_AUTH_CHALLENGE && plen >= 65) {
            uint8_t csk[32], cpk[32], sh[32], base[32] = {9};
            lv_rand_bytes(csk, 32);
            lv_x25519(cpk, csk, base);
            lv_x25519(sh, csk, pl + 32);
            uint8_t p1[32], p2[32] = {0};
            lv_compute_proof(pl, (const uint8_t *)a->tgt.pin, strlen(a->tgt.pin), p1);
            uint8_t slen = pl[64];
            if (slen > 0 && 65u + slen <= plen && slen < 96) {
                char salt[96] = {0}; memcpy(salt, pl + 65, slen);
                char pm[256]; int pn = snprintf(pm, sizeof(pm), "BDK-PASS-V1:%s:%s", salt, a->tgt.pin);
                uint8_t pd[32]; lv_sha256((const uint8_t *)pm, (size_t)pn, pd);
                char phex[65]; for (int i = 0; i < 32; i++) snprintf(phex + i * 2, 3, "%02x", pd[i]);
                lv_compute_proof(pl, (const uint8_t *)phex, 64, p2);
                memset(&a->pend_pass, 0, sizeof(a->pend_pass));
                lv_derive_keys(sh, pl, p2, a->pend_pass.c2h, a->pend_pass.h2c);
                a->pend_pass.tx_seq = 1; a->pend_pass.active = 1; a->has_pass = 1;
            }
            memset(&a->pend_pin, 0, sizeof(a->pend_pin));
            lv_derive_keys(sh, pl, p1, a->pend_pin.c2h, a->pend_pin.h2c);
            a->pend_pin.tx_seq = 1; a->pend_pin.active = 1; a->has_pin = 1;
            uint8_t outp[96]; memcpy(outp, cpk, 32); memcpy(outp + 32, p1, 32); memcpy(outp + 64, p2, 32);
            lv_send_bdk(a, LV_KIND_AUTH_PROOF, 2, outp, 96);
        } else if (kind == LV_KIND_AUTH_OK && (flags & 1) == 0) {
            a->authed = 1;
            uint8_t q = 1; lv_send_bdk(a, LV_KIND_SET_QUALITY, 0, &q, 1);
        } else if (kind == LV_KIND_AUTH_REJECT) {
            size_t cl = plen < sizeof(a->auth_err) - 1 ? plen : sizeof(a->auth_err) - 1;
            if (cl > 0 && pl) memcpy(a->auth_err, pl, cl);
            a->auth_err[cl] = '\0';
            if (!a->auth_err[0]) {
                snprintf(a->auth_err, sizeof(a->auth_err),
                         "Authentication rejected (wrong PIN, locked out, or session busy)");
            }
            fprintf(stderr, "[blooddesk] Connection rejected: %s\n", a->auth_err);
            __atomic_store_n(&a->auth_rejected, 1, __ATOMIC_RELEASE);
            a->running = 0; break;
        } else if (kind == LV_KIND_PONG && plen >= 8) {
            uint64_t s = 0; for (int i = 0; i < 8; i++) s |= ((uint64_t)pl[i]) << (i * 8);
            uint64_t d = lv_now_us() - s;
            a->rtt_ms = (int)((d + 500ULL) / 1000ULL);
            if (a->rtt_ms < 1) a->rtt_ms = 1;
        } else if (kind == LV_KIND_JPEG_FRAME) {
            if (__atomic_exchange_n(&a->jpeg_warned, 1, __ATOMIC_RELAXED) == 0) {
                fprintf(stderr, "[blooddesk] %s\n", LV_JPEG_MSG);
            }
        } else if (kind == LV_KIND_H264_FRAME && plen >= 10) {
            uint8_t ab[4]; lv_put32(ab, seq); lv_send_bdk(a, LV_KIND_FRAME_ACK, 0, ab, 4);
            uint16_t fw = lv_u16le(pl), fh = lv_u16le(pl + 2);
            uint32_t nl = lv_u32le(pl + 6);
            if (10u + nl <= plen && a->dec.ctx) {
                if (a->dec.fNewPkt(a->dec.pkt, (int)nl) == 0) {
                    LvAvPktHead *pk = (LvAvPktHead *)a->dec.pkt;
                    memcpy(pk->data, pl + 10, nl);
                    if (a->dec.fSend(a->dec.ctx, a->dec.pkt) == 0) {
                        while (a->dec.fRecv(a->dec.ctx, a->dec.frame) == 0) {
                            LvAvFrameHead *fr = (LvAvFrameHead *)a->dec.frame;
                            if (fr->data[0] && fr->data[1]) {
                                pthread_mutex_lock(&a->fb_mu);
                                size_t need = (size_t)fw * fh * 4u;
                                if (a->bgra_cap < need) {
                                    uint8_t *nb = (uint8_t *)realloc(a->bgra, need);
                                    if (nb) { a->bgra = nb; a->bgra_cap = need; }
                                }
                                if (a->bgra) {
                                    lv_yuv_to_bgra(fr, fw, fh, a->bgra);
                                    a->fb_w = fw; a->fb_h = fh; a->fb_dirty = 1; a->frames++;
                                }
                                pthread_mutex_unlock(&a->fb_mu);
                            }
                            if (a->dec.fFrameUnref) a->dec.fFrameUnref(a->dec.frame);
                        }
                    }
                    if (a->dec.fPktUnref) a->dec.fPktUnref(a->dec.pkt);
                }
            }
        }
    }
    free(buf); free(dec_b);
    a->running = 0;
    return NULL;
}

int32_t bd_viewer_run(const uint8_t *target, size_t target_len, const uint8_t *pin, size_t pin_len) {
    char tbuf[320] = {0}, pbuf[128] = {0};
    if (target && target_len > 0) memcpy(tbuf, target, target_len < sizeof(tbuf) - 1 ? target_len : sizeof(tbuf) - 1);
    if (pin && pin_len > 0) memcpy(pbuf, pin, pin_len < sizeof(pbuf) - 1 ? pin_len : sizeof(pbuf) - 1);

    LvApp app;
    memset(&app, 0, sizeof(app));
    app.conn.fd = -1;
    if (lv_parse_target(tbuf, pbuf, &app.tgt) != 0) return -1;
    if (lv_load_openssl() != 0) { fprintf(stderr, "[blooddesk] libcrypto.so not found for E2EE viewer\n"); return -2; }

    void *lx = dlopen("libX11.so.6", RTLD_LAZY);
    if (!lx) { fprintf(stderr, "[blooddesk] libX11.so.6 not available\n"); return -3; }
    pXOpenDpy fOpen = (pXOpenDpy)dlsym(lx, "XOpenDisplay");
    pXCloseDpy fClose = (pXCloseDpy)dlsym(lx, "XCloseDisplay");
    pXDefScr fDefScr = (pXDefScr)dlsym(lx, "XDefaultScreen");
    pXRootWin fRoot = (pXRootWin)dlsym(lx, "XRootWindow");
    pXDefVis fDefVis = (pXDefVis)dlsym(lx, "XDefaultVisual");
    pXDefDep fDefDep = (pXDefDep)dlsym(lx, "XDefaultDepth");
    pXCreateWin fCreateWin = (pXCreateWin)dlsym(lx, "XCreateSimpleWindow");
    pXStoreName fStoreName = (pXStoreName)dlsym(lx, "XStoreName");
    pXChangeProp fChangeProp = (pXChangeProp)dlsym(lx, "XChangeProperty");
    pXSelectInput fSelIn = (pXSelectInput)dlsym(lx, "XSelectInput");
    pXMapWin fMap = (pXMapWin)dlsym(lx, "XMapWindow");
    pXFlush fFlush = (pXFlush)dlsym(lx, "XFlush");
    pXPending fPend = (pXPending)dlsym(lx, "XPending");
    pXNextEv fNext = (pXNextEv)dlsym(lx, "XNextEvent");
    pXCreateGC fCreateGC = (pXCreateGC)dlsym(lx, "XCreateGC");
    pXFreeGC fFreeGC = (pXFreeGC)dlsym(lx, "XFreeGC");
    pXCreateImage fCreateImg = (pXCreateImage)dlsym(lx, "XCreateImage");
    pXPutImage fPutImg = (pXPutImage)dlsym(lx, "XPutImage");
    pXGrabKeybd fGrab = (pXGrabKeybd)dlsym(lx, "XGrabKeyboard");
    pXUngrabKeybd fUngrab = (pXUngrabKeybd)dlsym(lx, "XUngrabKeyboard");
    pXInternAtom fIntern = (pXInternAtom)dlsym(lx, "XInternAtom");
    pXSetWMProto fWMProto = (pXSetWMProto)dlsym(lx, "XSetWMProtocols");
    pXSendEvent fSendEv = (pXSendEvent)dlsym(lx, "XSendEvent");
    pXLookupKeysym fKeysym = (pXLookupKeysym)dlsym(lx, "XLookupKeysym");
    pXSetFg fSetFg = (pXSetFg)dlsym(lx, "XSetForeground");
    pXFillRect fFillRect = (pXFillRect)dlsym(lx, "XFillRectangle");
    pXDrawStr fDrawStr = (pXDrawStr)dlsym(lx, "XDrawString");

    if (!fOpen || !fCreateWin || !fCreateGC || !fCreateImg || !fPutImg) return -4;
    LvDisplay *dpy = fOpen(NULL);
    if (!dpy) return -5;

    lv_h264_open(&app.dec);
    if (lv_ws_connect(&app.conn, &app.tgt) != 0) {
        fprintf(stderr, "[blooddesk] Could not connect to %s:%u\n", app.tgt.host, (unsigned)app.tgt.port);
        lv_conn_close(&app.conn);
        lv_h264_close(&app.dec);
        fClose(dpy);
        return -6;
    }

    int scr = fDefScr(dpy);
    LvXID root = fRoot(dpy, scr);
    int win_w = 1280, win_h = 720;
    LvXID win = fCreateWin(dpy, root, 60, 60, (unsigned int)win_w, (unsigned int)win_h, 0, 0x0B0C0Eul, 0x0B0C0Eul);
    LvXID wm_del = fIntern ? fIntern(dpy, "WM_DELETE_WINDOW", 0) : 0;
    LvXID wm_state = fIntern ? fIntern(dpy, "_NET_WM_STATE", 0) : 0;
    LvXID wm_fs = fIntern ? fIntern(dpy, "_NET_WM_STATE_FULLSCREEN", 0) : 0;
    LvXID atom_net_wm_name = fIntern ? fIntern(dpy, "_NET_WM_NAME", 0) : 0;
    LvXID atom_utf8 = fIntern ? fIntern(dpy, "UTF8_STRING", 0) : 0;
    char title[320];
    snprintf(title, sizeof(title), "BloodDesk Native Viewer — %s (F11 Full · Ctrl+Alt+Home Grab)", app.tgt.host);
    lv_set_title(dpy, win, fStoreName, fChangeProp, atom_net_wm_name, atom_utf8, title);
    fSelIn(dpy, win, (1L<<0)|(1L<<1)|(1L<<2)|(1L<<3)|(1L<<6)|(1L<<15)|(1L<<17)|(1L<<21));
    if (wm_del && fWMProto) fWMProto(dpy, win, &wm_del, 1);
    LvGC gc = fCreateGC(dpy, win, 0, NULL);
    fMap(dpy, win);
    fFlush(dpy);

    pthread_mutex_init(&app.tx_mu, NULL);
    pthread_mutex_init(&app.fb_mu, NULL);

    int grabbed = 0, fullscr = 0, ever_authed = 0, exit_code = 0;
    int backoff_ms = 1000;
    uint8_t held[256] = {0}; // keys the host still sees as pressed
    uint8_t *disp_buf = NULL;
    uint32_t disp_w = 0, disp_h = 0;
    uint8_t *scaled_buf = NULL;
    size_t scaled_cap = 0;
    int scaled_w = 0, scaled_h = 0;
    LvXImage *scaled_img = NULL;
    int need_scale = 0, need_redraw = 0, clear_bars = 1;
    uint64_t start_us = lv_now_us();
    const char *smoke = getenv("BDK_VIEWER_SMOKE_MS");
    int smoke_ms = smoke ? atoi(smoke) : 0;

    for (;;) {
        app.tx_seq = 1;
        app.authed = 0;
        app.has_pin = 0;
        app.has_pass = 0;
        app.need_reconnect = 0;
        memset(&app.gcm, 0, sizeof(app.gcm));
        memset(&app.pend_pin, 0, sizeof(app.pend_pin));
        memset(&app.pend_pass, 0, sizeof(app.pend_pass));
        app.running = 1;
        __atomic_store_n(&app.last_rx_us, lv_now_us(), __ATOMIC_RELAXED);

        pthread_t rx_tid;
        if (pthread_create(&rx_tid, NULL, lv_rx_thread, &app) != 0) {
            exit_code = -7;
            break;
        }

        int conn_lost_shown = 0, jpeg_drawn = 0, authed_this_conn = 0;
        uint64_t last_stat_us = lv_now_us();
        uint64_t last_ping_us = 0;
        int last_frames = app.frames;

        while (app.running) {
            uint64_t now_us = lv_now_us();
            if (smoke_ms > 0 && (int)((now_us - start_us) / 1000ULL) >= smoke_ms) {
                app.running = 0;
                break;
            }
            if (app.authed && !authed_this_conn) {
                authed_this_conn = 1;
                ever_authed = 1;
                backoff_ms = 1000;
            }
            if (app.authed && now_us - last_ping_us >= 2000000ULL) {
                last_ping_us = now_us;
                uint8_t pb[8]; lv_put64(pb, now_us);
                lv_send_bdk(&app, LV_KIND_PING, 0, pb, 8);
            }
            uint64_t last_rx = __atomic_load_n(&app.last_rx_us, __ATOMIC_RELAXED);
            uint64_t idle_us = (now_us >= last_rx) ? (now_us - last_rx) : 0ULL;
            if (idle_us >= 15000000ULL) {
                app.need_reconnect = 1;
                fprintf(stderr, "[blooddesk] Connection lost (no response for 15 s), closing socket.\n");
                app.running = 0;
                if (app.conn.fd >= 0) shutdown(app.conn.fd, SHUT_RDWR);
                break;
            } else if (idle_us >= 5000000ULL && !conn_lost_shown) {
                conn_lost_shown = 1;
                snprintf(title, sizeof(title), "BloodDesk — %s · Connection lost, reconnecting...", app.tgt.host);
                lv_set_title(dpy, win, fStoreName, fChangeProp, atom_net_wm_name, atom_utf8, title);
                fFlush(dpy);
                fprintf(stderr, "[blooddesk] Connection lost, reconnecting...\n");
            } else if (idle_us < 5000000ULL && conn_lost_shown) {
                conn_lost_shown = 0;
            }
            if (__atomic_load_n(&app.jpeg_warned, __ATOMIC_RELAXED) && app.frames == 0 && !jpeg_drawn) {
                jpeg_drawn = 1;
                snprintf(title, sizeof(title), "BloodDesk — %s", LV_JPEG_MSG);
                lv_set_title(dpy, win, fStoreName, fChangeProp, atom_net_wm_name, atom_utf8, title);
                if (fSetFg && fDrawStr) {
                    fSetFg(dpy, gc, 0xF2F3F6ul);
                    fDrawStr(dpy, win, gc, 40, win_h / 2, LV_JPEG_MSG, (int)strlen(LV_JPEG_MSG));
                }
                fFlush(dpy);
            }
            if (!conn_lost_shown && !(__atomic_load_n(&app.jpeg_warned, __ATOMIC_RELAXED) && app.frames == 0) &&
                app.authed && now_us - last_stat_us >= 1000000ULL) {
                int fnow = app.frames;
                int fps_now = fnow - last_frames;
                last_frames = fnow;
                last_stat_us = now_us;
                snprintf(title, sizeof(title), "BloodDesk — %s · %d FPS · %d ms · %s · %s (F11 Full · Ctrl+Alt+Home Grab)",
                    app.tgt.host, fps_now, app.rtt_ms, app.dec.is_hw ? "HW" : "H264", grabbed ? "Keys: Remote" : "Keys: Local");
                lv_set_title(dpy, win, fStoreName, fChangeProp, atom_net_wm_name, atom_utf8, title);
            }
            while (fPend(dpy) > 0) {
                LvXEvent ev;
                fNext(dpy, &ev);
                if (ev.type == 33 && wm_del && (LvXID)ev.xclient.data.l[0] == wm_del) {
                    app.user_quit = 1; app.running = 0; break;
                }
                if (ev.type == 22) { // ConfigureNotify
                    if (ev.xconfigure.width > 0 && ev.xconfigure.height > 0 &&
                        (ev.xconfigure.width != win_w || ev.xconfigure.height != win_h)) {
                        win_w = ev.xconfigure.width;
                        win_h = ev.xconfigure.height;
                        need_scale = 1;
                        need_redraw = 1;
                        clear_bars = 1;
                    }
                } else if (ev.type == 12) { // Expose
                    if (ev.xexpose.count == 0) {
                        need_redraw = 1;
                        clear_bars = 1;
                    }
                } else if (ev.type == 9 && ev.xfocus.mode != 1 && ev.xfocus.mode != 2 &&
                           fGrab && !grabbed && smoke_ms == 0) { // FocusIn (skip NotifyGrab/NotifyUngrab)
                    if (fGrab(dpy, win, 1, 1, 1, 0) == 0) grabbed = 1;
                } else if (ev.type == 10 && ev.xfocus.mode != 1 && ev.xfocus.mode != 2) { // FocusOut (skip NotifyGrab/NotifyUngrab)
                    if (grabbed && fUngrab) { fUngrab(dpy, 0); grabbed = 0; }
                    // The release of a key held now goes to another window, so release it on the host here.
                    for (int vk = 1; vk < 256; vk++) {
                        if (!held[vk]) continue;
                        held[vk] = 0;
                        uint8_t kb[6] = {0}; lv_put16(kb, (uint16_t)vk);
                        if (app.authed) lv_send_bdk(&app, LV_KIND_KEY_EVENT, 0, kb, 6);
                    }
                } else if ((ev.type == 2 || ev.type == 3) && fKeysym && app.authed) {
                    int down = (ev.type == 2);
                    unsigned long ks = fKeysym(&ev.xkey, 0);
                    if (ev.xkey.state & 16) { // Num Lock is on: the second keysym of a keypad key is the digit
                        unsigned long kp = fKeysym(&ev.xkey, 1);
                        if (kp >= 0xFFAA && kp <= 0xFFB9) ks = kp;
                    }
                    int ctrl = (ev.xkey.state & 4) != 0, alt = (ev.xkey.state & 8) != 0;
                    if (down && ks == 0xFFC8 && wm_state && wm_fs && fSendEv) { // F11 fullscreen toggle
                        fullscr = !fullscr;
                        LvXEvent fs; memset(&fs, 0, sizeof(fs));
                        fs.type = 33; fs.xclient.win = win; fs.xclient.msg_type = wm_state; fs.xclient.format = 32;
                        fs.xclient.data.l[0] = fullscr ? 1 : 0; fs.xclient.data.l[1] = (long)wm_fs;
                        fSendEv(dpy, root, 0, (1L<<20)|(1L<<19), &fs);
                    } else if (down && ctrl && alt && ks == 0xFF50) { // Ctrl+Alt+Home grab toggle
                        if (grabbed && fUngrab) { fUngrab(dpy, 0); grabbed = 0; }
                        else if (!grabbed && fGrab && fGrab(dpy, win, 1, 1, 1, 0) == 0) { grabbed = 1; }
                    } else {
                        uint16_t vk = keysym_to_vk(ks);
                        if (vk) {
                            uint8_t kb[6]; lv_put16(kb, vk); lv_put16(kb + 2, 0); kb[4] = down ? 1 : 0; kb[5] = 0;
                            held[vk & 255] = (uint8_t)down;
                            lv_send_bdk(&app, LV_KIND_KEY_EVENT, 0, kb, 6);
                        }
                    }
                } else if (ev.type == 6 && app.authed && disp_w > 0 && disp_h > 0) { // MotionNotify
                    uint16_t rx, ry;
                    lv_map_pointer(ev.xmotion.x, ev.xmotion.y, win_w, win_h, disp_w, disp_h, &rx, &ry);
                    uint8_t mb[8];
                    lv_put16(mb, rx); lv_put16(mb + 2, ry); lv_put16(mb + 4, (uint16_t)disp_w); lv_put16(mb + 6, (uint16_t)disp_h);
                    lv_send_bdk(&app, LV_KIND_MOUSE_MOVE, 0, mb, 8);
                } else if ((ev.type == 4 || ev.type == 5) && app.authed) { // ButtonPress/Release
                    int down = (ev.type == 4);
                    unsigned int b = ev.xbutton.button;
                    if (down && (b == 4 || b == 5)) {
                        uint8_t wb[4]; lv_put16(wb, 0); lv_put16(wb + 2, (uint16_t)(b == 4 ? 120 : -120));
                        lv_send_bdk(&app, LV_KIND_MOUSE_WHEEL, 0, wb, 4);
                    } else if (b >= 1 && b <= 3) {
                        if (disp_w > 0 && disp_h > 0) {
                            uint16_t rx, ry;
                            lv_map_pointer(ev.xbutton.x, ev.xbutton.y, win_w, win_h, disp_w, disp_h, &rx, &ry);
                            uint8_t mb[8];
                            lv_put16(mb, rx); lv_put16(mb + 2, ry); lv_put16(mb + 4, (uint16_t)disp_w); lv_put16(mb + 6, (uint16_t)disp_h);
                            lv_send_bdk(&app, LV_KIND_MOUSE_MOVE, 0, mb, 8);
                        }
                        uint8_t bb[2] = { (uint8_t)(b == 3 ? 1 : (b == 2 ? 2 : 0)), (uint8_t)(down ? 1 : 0) };
                        lv_send_bdk(&app, LV_KIND_MOUSE_BUTTON, 0, bb, 2);
                    }
                }
            }

            pthread_mutex_lock(&app.fb_mu);
            if (app.fb_dirty && app.bgra && app.fb_w > 0 && app.fb_h > 0) {
                uint32_t fw = app.fb_w, fh = app.fb_h;
                if (disp_w != fw || disp_h != fh) {
                    uint8_t *nd = (uint8_t *)realloc(disp_buf, (size_t)fw * fh * 4u);
                    if (nd) {
                        disp_buf = nd; disp_w = fw; disp_h = fh;
                        clear_bars = 1;
                    }
                }
                if (disp_buf && disp_w == fw && disp_h == fh) {
                    memcpy(disp_buf, app.bgra, (size_t)fw * fh * 4u);
                    need_scale = 1;
                    need_redraw = 1;
                }
                app.fb_dirty = 0;
            }
            pthread_mutex_unlock(&app.fb_mu);

            if (need_redraw && disp_buf && disp_w > 0 && disp_h > 0 && win_w > 0 && win_h > 0) {
                int dst_x, dst_y, dst_w, dst_h;
                lv_fit_rect(win_w, win_h, disp_w, disp_h, &dst_x, &dst_y, &dst_w, &dst_h);
                if (scaled_w != dst_w || scaled_h != dst_h || !scaled_img) {
                    if (scaled_img) { scaled_img->data = NULL; free(scaled_img); scaled_img = NULL; }
                    size_t need = (size_t)dst_w * (size_t)dst_h * 4u;
                    if (scaled_cap < need) {
                        uint8_t *ns = (uint8_t *)realloc(scaled_buf, need);
                        if (ns) { scaled_buf = ns; scaled_cap = need; }
                    }
                    if (scaled_buf && scaled_cap >= need) {
                        scaled_img = fCreateImg(dpy, fDefVis(dpy, scr), (unsigned int)fDefDep(dpy, scr), 2, 0,
                            (char *)scaled_buf, (unsigned int)dst_w, (unsigned int)dst_h, 32, dst_w * 4);
                        scaled_w = dst_w;
                        scaled_h = dst_h;
                        need_scale = 1;
                    }
                }
                if (clear_bars && fSetFg && fFillRect) {
                    fSetFg(dpy, gc, 0x0B0C0Eul);
                    if (dst_y > 0) fFillRect(dpy, win, gc, 0, 0, (unsigned int)win_w, (unsigned int)dst_y);
                    if (dst_y + dst_h < win_h) fFillRect(dpy, win, gc, 0, dst_y + dst_h, (unsigned int)win_w, (unsigned int)(win_h - (dst_y + dst_h)));
                    if (dst_x > 0) fFillRect(dpy, win, gc, 0, dst_y, (unsigned int)dst_x, (unsigned int)dst_h);
                    if (dst_x + dst_w < win_w) fFillRect(dpy, win, gc, dst_x + dst_w, dst_y, (unsigned int)(win_w - (dst_x + dst_w)), (unsigned int)dst_h);
                    clear_bars = 0;
                }
                if (scaled_img && scaled_buf) {
                    if (need_scale) {
                        lv_scale_bgra(disp_buf, disp_w, disp_h, scaled_buf, dst_w, dst_h);
                        need_scale = 0;
                    }
                    fPutImg(dpy, win, gc, scaled_img, 0, 0, dst_x, dst_y, (unsigned int)dst_w, (unsigned int)dst_h);
                }
                fFlush(dpy);
                need_redraw = 0;
            } else if (need_redraw) {
                if (clear_bars && fSetFg && fFillRect) {
                    fSetFg(dpy, gc, 0x0B0C0Eul);
                    fFillRect(dpy, win, gc, 0, 0, (unsigned int)win_w, (unsigned int)win_h);
                    clear_bars = 0;
                }
                if (__atomic_load_n(&app.jpeg_warned, __ATOMIC_RELAXED) && app.frames == 0 && fSetFg && fDrawStr) {
                    fSetFg(dpy, gc, 0xF2F3F6ul);
                    fDrawStr(dpy, win, gc, 40, win_h / 2, LV_JPEG_MSG, (int)strlen(LV_JPEG_MSG));
                }
                fFlush(dpy);
                need_redraw = 0;
            } else {
                usleep(2000);
            }
        }

        app.running = 0;
        if (grabbed && fUngrab) { fUngrab(dpy, 0); grabbed = 0; }
        if (app.conn.fd >= 0) shutdown(app.conn.fd, SHUT_RDWR);
        pthread_join(rx_tid, NULL);
        lv_conn_close(&app.conn);
        memset(held, 0, sizeof(held)); // the host releases held keys when a session ends

        if (__atomic_load_n(&app.auth_rejected, __ATOMIC_ACQUIRE)) {
            snprintf(title, sizeof(title), "BloodDesk — %s · %s", app.tgt.host, app.auth_err);
            lv_set_title(dpy, win, fStoreName, fChangeProp, atom_net_wm_name, atom_utf8, title);
            fFlush(dpy);
            if (smoke_ms == 0) usleep(400000);
            exit_code = 2;
            break;
        }
        if (app.user_quit) {
            exit_code = 0;
            break;
        }
        if (smoke_ms > 0 && (int)((lv_now_us() - start_us) / 1000ULL) >= smoke_ms) {
            exit_code = app.need_reconnect ? 3 : 0;
            break;
        }
        if (!ever_authed && !app.need_reconnect) {
            exit_code = -6;
            break;
        }

        // Reconnect loop with exponential backoff (1s -> 2s -> 4s -> 8s cap), polling X11 events
        int reconnected = 0;
        while (!app.user_quit && !reconnected) {
            snprintf(title, sizeof(title), "BloodDesk — %s · Connection lost, reconnecting...", app.tgt.host);
            lv_set_title(dpy, win, fStoreName, fChangeProp, atom_net_wm_name, atom_utf8, title);
            fFlush(dpy);
            fprintf(stderr, "[blooddesk] Connection lost, reconnecting in %d s...\n", backoff_ms / 1000);
            int waited = 0;
            while (waited < backoff_ms && !app.user_quit) {
                if (smoke_ms > 0 && (int)((lv_now_us() - start_us) / 1000ULL) >= smoke_ms) {
                    app.user_quit = 1;
                    break;
                }
                while (fPend(dpy) > 0) {
                    LvXEvent ev;
                    fNext(dpy, &ev);
                    if (ev.type == 33 && wm_del && (LvXID)ev.xclient.data.l[0] == wm_del) {
                        app.user_quit = 1; break;
                    } else if (ev.type == 2 && fKeysym && fKeysym(&ev.xkey, 0) == 0xFF1B) { // Escape quits reconnect
                        app.user_quit = 1; break;
                    } else if (ev.type == 22 && ev.xconfigure.width > 0 && ev.xconfigure.height > 0) {
                        if (ev.xconfigure.width != win_w || ev.xconfigure.height != win_h) {
                            win_w = ev.xconfigure.width; win_h = ev.xconfigure.height;
                            need_scale = 1; need_redraw = 1; clear_bars = 1;
                        }
                    } else if (ev.type == 12 && ev.xexpose.count == 0) {
                        need_redraw = 1; clear_bars = 1;
                    }
                }
                if (need_redraw && disp_buf && disp_w > 0 && disp_h > 0 && win_w > 0 && win_h > 0) {
                    int dst_x, dst_y, dst_w, dst_h;
                    lv_fit_rect(win_w, win_h, disp_w, disp_h, &dst_x, &dst_y, &dst_w, &dst_h);
                    if (scaled_w != dst_w || scaled_h != dst_h || !scaled_img) {
                        if (scaled_img) { scaled_img->data = NULL; free(scaled_img); scaled_img = NULL; }
                        size_t need = (size_t)dst_w * (size_t)dst_h * 4u;
                        if (scaled_cap < need) {
                            uint8_t *ns = (uint8_t *)realloc(scaled_buf, need);
                            if (ns) { scaled_buf = ns; scaled_cap = need; }
                        }
                        if (scaled_buf && scaled_cap >= need) {
                            scaled_img = fCreateImg(dpy, fDefVis(dpy, scr), (unsigned int)fDefDep(dpy, scr), 2, 0,
                                (char *)scaled_buf, (unsigned int)dst_w, (unsigned int)dst_h, 32, dst_w * 4);
                            scaled_w = dst_w; scaled_h = dst_h; need_scale = 1;
                        }
                    }
                    if (clear_bars && fSetFg && fFillRect) {
                        fSetFg(dpy, gc, 0x0B0C0Eul);
                        if (dst_y > 0) fFillRect(dpy, win, gc, 0, 0, (unsigned int)win_w, (unsigned int)dst_y);
                        if (dst_y + dst_h < win_h) fFillRect(dpy, win, gc, 0, dst_y + dst_h, (unsigned int)win_w, (unsigned int)(win_h - (dst_y + dst_h)));
                        if (dst_x > 0) fFillRect(dpy, win, gc, 0, dst_y, (unsigned int)dst_x, (unsigned int)dst_h);
                        if (dst_x + dst_w < win_w) fFillRect(dpy, win, gc, dst_x + dst_w, dst_y, (unsigned int)(win_w - (dst_x + dst_w)), (unsigned int)dst_h);
                        clear_bars = 0;
                    }
                    if (scaled_img && scaled_buf) {
                        if (need_scale) { lv_scale_bgra(disp_buf, disp_w, disp_h, scaled_buf, dst_w, dst_h); need_scale = 0; }
                        fPutImg(dpy, win, gc, scaled_img, 0, 0, dst_x, dst_y, (unsigned int)dst_w, (unsigned int)dst_h);
                    }
                    fFlush(dpy);
                    need_redraw = 0;
                }
                usleep(50000);
                waited += 50;
            }
            if (app.user_quit) break;
            if (lv_ws_connect(&app.conn, &app.tgt) == 0) {
                reconnected = 1;
            } else {
                lv_conn_close(&app.conn);
                if (backoff_ms < 8000) backoff_ms *= 2;
                if (backoff_ms > 8000) backoff_ms = 8000;
            }
        }
        if (!reconnected) {
            exit_code = 0;
            break;
        }
    }

    if (scaled_img) { scaled_img->data = NULL; free(scaled_img); }
    free(scaled_buf);
    lv_h264_close(&app.dec);
    free(disp_buf);
    free(app.bgra);
    if (fFreeGC) fFreeGC(dpy, gc);
    fClose(dpy);
    pthread_mutex_destroy(&app.tx_mu);
    pthread_mutex_destroy(&app.fb_mu);
    return exit_code;
}
#endif
