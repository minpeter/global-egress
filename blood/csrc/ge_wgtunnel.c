#define _GNU_SOURCE

#include "ge_wgtunnel.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>

/* =========================================================================
 * Constants
 * ========================================================================= */

#define GE_DEFAULT_MTU              1280u
#define GE_MIN_MTU                  576u
#define GE_MAX_MTU                  65535u
#define GE_MAX_PKT_BUF              65600u

/* WireGuard constants */
#define WG_TYPE_HANDSHAKE_INIT      1u
#define WG_TYPE_HANDSHAKE_RESP      2u
#define WG_TYPE_COOKIE_REPLY        3u
#define WG_TYPE_DATA                4u

#define WG_HANDSHAKE_INIT_LEN       148u
#define WG_HANDSHAKE_RESP_LEN       92u
#define WG_COOKIE_REPLY_LEN         64u
#define WG_DATA_HDR_LEN             16u
#define WG_AEAD_TAG_LEN             16u

#define WG_REKEY_AFTER_TIME_MS      120000LL
#define WG_REJECT_AFTER_TIME_MS     180000LL
#define WG_REKEY_TIMEOUT_MS         5000LL
#define WG_REKEY_ATTEMPT_TIME_MS    90000LL
#define WG_KEEPALIVE_TIMEOUT_MS     10000LL
#define WG_COOKIE_VALID_MS          120000LL
#define WG_REJECT_AFTER_MESSAGES    (UINT64_MAX - 16384ULL)
#define WG_REPLAY_WINDOW_SIZE       2048ULL
#define WG_REPLAY_WORDS             64u /* 4096-bit ring avoids partial-word aliasing for 2048 window */
#define WG_TX_QUEUE_CAP             128u
#define WG_UDP_BUF_BYTES            (4 * 1024 * 1024)

/* TCP constants (256 KiB per-stream RX/TX buffers matching commit 448e27a) */
#define TCP_RX_BUF_SIZE             (256u * 1024u)
#define TCP_TX_BUF_SIZE             (256u * 1024u)
#define TCP_WSCALE_SHIFT            4u
#define TCP_MAX_OOO                 64u
#define TCP_RTO_INIT_MS             500LL
#define TCP_RTO_MIN_MS              200LL
#define TCP_RTO_MAX_MS              10000LL
#define TCP_DELAYED_ACK_MS          40LL
#define TCP_LINGER_MS               5000LL
#define TCP_TIME_WAIT_MS            2000LL
#define TCP_MAX_RETRIES             12u
#define TCP_EPHEMERAL_START         49152u
#define TCP_EPHEMERAL_END           65534u

#define TCP_FLAG_FIN                0x01u
#define TCP_FLAG_SYN                0x02u
#define TCP_FLAG_RST                0x04u
#define TCP_FLAG_PSH                0x08u
#define TCP_FLAG_ACK                0x10u

/* DNS constants (matching commit 17bafda) */
#define DNS_CACHE_MAX_ENTRIES       2048u
#define DNS_DEFAULT_TTL_MS          300000LL
#define DNS_RETRY_INTERVAL_MS       500LL
#define DNS_MAX_SERVERS             8u
#define DNS_MAX_RESULTS             16u
#define DNS_MAX_NAME_LEN            255u

/* Epoll tags */
#define EPOLL_TAG_UDP               1ULL
#define EPOLL_TAG_WAKE              2ULL
#define EPOLL_TAG_CONN_BASE         0x10000ULL

/* =========================================================================
 * Time, Endian, Error Helpers
 * ========================================================================= */

static uint64_t mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int64_t mono_ms(void) {
    return (int64_t)(mono_ns() / 1000000ULL);
}

static void write_err(uint8_t *buf, size_t cap, size_t *len_out, const char *msg) {
    if (len_out) *len_out = 0;
    if (!buf || cap == 0 || !msg) return;
    size_t n = strlen(msg);
    if (n > cap) n = cap;
    memcpy(buf, msg, n);
    if (len_out) *len_out = n;
}

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void write_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xffu);
}

static void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xffu);
    p[2] = (uint8_t)((v >> 8) & 0xffu);
    p[3] = (uint8_t)(v & 0xffu);
}

static void write_be64(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t)(v & 0xffu);
        v >>= 8;
    }
}

static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t read_le64(const uint8_t *p) {
    return (uint64_t)read_le32(p) | ((uint64_t)read_le32(p + 4) << 32);
}

static void write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void write_le64(uint8_t *p, uint64_t v) {
    write_le32(p, (uint32_t)(v & 0xffffffffULL));
    write_le32(p + 4, (uint32_t)(v >> 32));
}

static inline bool seq_lt(uint32_t a, uint32_t b) { return (int32_t)(a - b) < 0; }
static inline bool seq_le(uint32_t a, uint32_t b) { return (int32_t)(a - b) <= 0; }
static inline bool seq_gt(uint32_t a, uint32_t b) { return (int32_t)(a - b) > 0; }
static inline bool seq_ge(uint32_t a, uint32_t b) { return (int32_t)(a - b) >= 0; }

/* =========================================================================
 * Strict RFC 4648 Base64 for 32-Byte WireGuard Keys (Secret-Free Errors)
 * ========================================================================= */

static int b64_val(uint8_t c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int decode_wg_key_b64(const uint8_t *in, size_t len, uint8_t out[32],
                             const char **err_out) {
    if (!in || len == 0) {
        if (err_out) *err_out = "wgtunnel: empty key";
        return -1;
    }
    while (len > 0 && (in[0] == ' ' || in[0] == '\t' || in[0] == '\r' || in[0] == '\n')) {
        in++;
        len--;
    }
    while (len > 0 && (in[len - 1] == ' ' || in[len - 1] == '\t' ||
                       in[len - 1] == '\r' || in[len - 1] == '\n')) {
        len--;
    }
    if (len == 0) {
        if (err_out) *err_out = "wgtunnel: empty key";
        return -1;
    }
    if (len % 4 != 0) {
        if (err_out) *err_out = "wgtunnel: key is not valid base64";
        return -1;
    }
    uint8_t tmp[48];
    size_t max_out = (len / 4) * 3;
    if (max_out > sizeof(tmp)) {
        /* Still verify base64 validity before reporting wrong length */
        for (size_t i = 0; i < len; i++) {
            if (in[i] == '=' && i >= len - 2) continue;
            if (b64_val(in[i]) < 0) {
                if (err_out) *err_out = "wgtunnel: key is not valid base64";
                return -1;
            }
        }
        if (err_out) *err_out = "wgtunnel: expected 32-byte key";
        return -1;
    }
    size_t out_n = 0;
    for (size_t i = 0; i < len; i += 4) {
        int a = b64_val(in[i]);
        int b = b64_val(in[i + 1]);
        if (a < 0 || b < 0) {
            if (err_out) *err_out = "wgtunnel: key is not valid base64";
            return -1;
        }
        bool pad2 = (in[i + 2] == '=');
        bool pad3 = (in[i + 3] == '=');
        if ((pad2 || pad3) && (i + 4 != len)) {
            if (err_out) *err_out = "wgtunnel: key is not valid base64";
            return -1;
        }
        if (pad2 && !pad3) {
            if (err_out) *err_out = "wgtunnel: key is not valid base64";
            return -1;
        }
        int c = pad2 ? 0 : b64_val(in[i + 2]);
        int d = pad3 ? 0 : b64_val(in[i + 3]);
        if (c < 0 || d < 0) {
            if (err_out) *err_out = "wgtunnel: key is not valid base64";
            return -1;
        }
        if (pad2 && (b & 0x0f) != 0) {
            if (err_out) *err_out = "wgtunnel: key is not valid base64";
            return -1;
        }
        if (pad3 && !pad2 && (c & 0x03) != 0) {
            if (err_out) *err_out = "wgtunnel: key is not valid base64";
            return -1;
        }
        uint32_t v = ((uint32_t)a << 18) | ((uint32_t)b << 12) |
                     ((uint32_t)c << 6) | (uint32_t)d;
        tmp[out_n++] = (uint8_t)((v >> 16) & 0xffu);
        if (!pad2) tmp[out_n++] = (uint8_t)((v >> 8) & 0xffu);
        if (!pad3) tmp[out_n++] = (uint8_t)(v & 0xffu);
    }
    if (out_n != 32) {
        OPENSSL_cleanse(tmp, sizeof(tmp));
        if (err_out) *err_out = "wgtunnel: expected 32-byte key";
        return -1;
    }
    memcpy(out, tmp, 32);
    OPENSSL_cleanse(tmp, sizeof(tmp));
    return 0;
}

static size_t encode_wg_key_b64(const uint8_t in[32], uint8_t out[44]) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < 30; i += 3) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = (uint8_t)tbl[(v >> 18) & 63u];
        out[o++] = (uint8_t)tbl[(v >> 12) & 63u];
        out[o++] = (uint8_t)tbl[(v >> 6) & 63u];
        out[o++] = (uint8_t)tbl[v & 63u];
    }
    uint32_t v = ((uint32_t)in[30] << 16) | ((uint32_t)in[31] << 8);
    out[o++] = (uint8_t)tbl[(v >> 18) & 63u];
    out[o++] = (uint8_t)tbl[(v >> 12) & 63u];
    out[o++] = (uint8_t)tbl[(v >> 6) & 63u];
    out[o++] = '=';
    return o; /* always 44 */
}

/* =========================================================================
 * OpenSSL 3.x Cryptographic Primitives
 * ========================================================================= */

static pthread_once_t g_ossl_once = PTHREAD_ONCE_INIT;
static EVP_MAC *g_blake2smac = NULL;
static uint8_t g_initial_chain_key[32];
static uint8_t g_initial_hash[32];

static int wg_hash2(const uint8_t *d1, size_t l1, const uint8_t *d2, size_t l2,
                    uint8_t out[32]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) return -1;
    unsigned int out_len = 0;
    int ok = EVP_DigestInit_ex(ctx, EVP_blake2s256(), NULL) == 1 &&
             (l1 == 0 || EVP_DigestUpdate(ctx, d1, l1) == 1) &&
             (l2 == 0 || EVP_DigestUpdate(ctx, d2, l2) == 1) &&
             EVP_DigestFinal_ex(ctx, out, &out_len) == 1 &&
             out_len == 32;
    EVP_MD_CTX_free(ctx);
    return ok ? 0 : -1;
}

static int wg_hash(const uint8_t *data, size_t len, uint8_t out[32]) {
    return wg_hash2(data, len, NULL, 0, out);
}

static void init_ossl_globals(void) {
    g_blake2smac = EVP_MAC_fetch(NULL, "BLAKE2SMAC", NULL);
    static const char construction[] = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
    static const char identifier[] = "WireGuard v1 zx2c4 Jason@zx2c4.com";
    wg_hash((const uint8_t *)construction, sizeof(construction) - 1, g_initial_chain_key);
    wg_hash2(g_initial_chain_key, 32, (const uint8_t *)identifier, sizeof(identifier) - 1,
             g_initial_hash);
}

static void ensure_ossl_init(void) {
    pthread_once(&g_ossl_once, init_ossl_globals);
}

static int wg_mac(const uint8_t *key, size_t key_len,
                  const uint8_t *msg, size_t msg_len,
                  uint8_t out[16]) {
    ensure_ossl_init();
    if (!g_blake2smac) return -1;
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(g_blake2smac);
    if (!ctx) return -1;
    size_t out_size = 16;
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE, &out_size);
    params[1] = OSSL_PARAM_construct_end();
    size_t actual = 0;
    int ok = EVP_MAC_init(ctx, key, key_len, params) == 1 &&
             (msg_len == 0 || EVP_MAC_update(ctx, msg, msg_len) == 1) &&
             EVP_MAC_final(ctx, out, &actual, 16) == 1 &&
             actual == 16;
    EVP_MAC_CTX_free(ctx);
    return ok ? 0 : -1;
}

static int wg_hmac2(const uint8_t *key, size_t key_len,
                    const uint8_t *d1, size_t l1,
                    const uint8_t *d2, size_t l2,
                    uint8_t out[32]) {
    uint8_t kblock[64];
    memset(kblock, 0, sizeof(kblock));
    if (key_len > 64) {
        if (wg_hash(key, key_len, kblock) != 0) return -1;
    } else if (key_len > 0) {
        memcpy(kblock, key, key_len);
    }

    uint8_t ipad[64], opad[64];
    for (size_t i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(kblock[i] ^ 0x36u);
        opad[i] = (uint8_t)(kblock[i] ^ 0x5cu);
    }

    uint8_t inner[32];
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        OPENSSL_cleanse(kblock, sizeof(kblock));
        OPENSSL_cleanse(ipad, sizeof(ipad));
        OPENSSL_cleanse(opad, sizeof(opad));
        return -1;
    }
    unsigned int out_len = 0;
    int ok = EVP_DigestInit_ex(ctx, EVP_blake2s256(), NULL) == 1 &&
             EVP_DigestUpdate(ctx, ipad, 64) == 1 &&
             (l1 == 0 || EVP_DigestUpdate(ctx, d1, l1) == 1) &&
             (l2 == 0 || EVP_DigestUpdate(ctx, d2, l2) == 1) &&
             EVP_DigestFinal_ex(ctx, inner, &out_len) == 1 &&
             out_len == 32;
    if (ok) {
        ok = EVP_DigestInit_ex(ctx, EVP_blake2s256(), NULL) == 1 &&
             EVP_DigestUpdate(ctx, opad, 64) == 1 &&
             EVP_DigestUpdate(ctx, inner, 32) == 1 &&
             EVP_DigestFinal_ex(ctx, out, &out_len) == 1 &&
             out_len == 32;
    }
    EVP_MD_CTX_free(ctx);
    OPENSSL_cleanse(kblock, sizeof(kblock));
    OPENSSL_cleanse(ipad, sizeof(ipad));
    OPENSSL_cleanse(opad, sizeof(opad));
    OPENSSL_cleanse(inner, sizeof(inner));
    return ok ? 0 : -1;
}

static int wg_kdf1(const uint8_t key[32], const uint8_t *in, size_t in_len,
                   uint8_t t1[32]) {
    uint8_t prk[32];
    uint8_t one = 0x01u;
    int rc = wg_hmac2(key, 32, in, in_len, NULL, 0, prk);
    if (rc == 0) rc = wg_hmac2(prk, 32, &one, 1, NULL, 0, t1);
    OPENSSL_cleanse(prk, sizeof(prk));
    return rc;
}

static int wg_kdf2(const uint8_t key[32], const uint8_t *in, size_t in_len,
                   uint8_t t1[32], uint8_t t2[32]) {
    uint8_t prk[32], out1[32];
    uint8_t one = 0x01u, two = 0x02u;
    int rc = wg_hmac2(key, 32, in, in_len, NULL, 0, prk);
    if (rc == 0) rc = wg_hmac2(prk, 32, &one, 1, NULL, 0, out1);
    if (rc == 0) rc = wg_hmac2(prk, 32, out1, 32, &two, 1, t2);
    if (rc == 0) memcpy(t1, out1, 32);
    OPENSSL_cleanse(prk, sizeof(prk));
    OPENSSL_cleanse(out1, sizeof(out1));
    return rc;
}

static int wg_kdf3(const uint8_t key[32], const uint8_t *in, size_t in_len,
                   uint8_t t1[32], uint8_t t2[32], uint8_t t3[32]) {
    uint8_t prk[32], out1[32], out2[32];
    uint8_t one = 0x01u, two = 0x02u, three = 0x03u;
    int rc = wg_hmac2(key, 32, in, in_len, NULL, 0, prk);
    if (rc == 0) rc = wg_hmac2(prk, 32, &one, 1, NULL, 0, out1);
    if (rc == 0) rc = wg_hmac2(prk, 32, out1, 32, &two, 1, out2);
    if (rc == 0) rc = wg_hmac2(prk, 32, out2, 32, &three, 1, t3);
    if (rc == 0) {
        memcpy(t1, out1, 32);
        memcpy(t2, out2, 32);
    }
    OPENSSL_cleanse(prk, sizeof(prk));
    OPENSSL_cleanse(out1, sizeof(out1));
    OPENSSL_cleanse(out2, sizeof(out2));
    return rc;
}

static int wg_x25519_pubkey(const uint8_t priv[32], uint8_t pub[32]) {
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, priv, 32);
    if (!pkey) return -1;
    size_t len = 32;
    int ok = EVP_PKEY_get_raw_public_key(pkey, pub, &len) == 1 && len == 32;
    EVP_PKEY_free(pkey);
    return ok ? 0 : -1;
}

static int wg_x25519_keygen(uint8_t priv[32], uint8_t pub[32]) {
    if (RAND_bytes(priv, 32) != 1) return -1;
    priv[0] &= 248u;
    priv[31] &= 127u;
    priv[31] |= 64u;
    return wg_x25519_pubkey(priv, pub);
}

static int wg_x25519_dh(const uint8_t priv[32], const uint8_t peer_pub[32],
                        uint8_t shared[32]) {
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, priv, 32);
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer_pub, 32);
    if (!pkey || !peer) {
        EVP_PKEY_free(pkey);
        EVP_PKEY_free(peer);
        return -1;
    }
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pkey, NULL);
    size_t out_len = 32;
    int ok = ctx != NULL &&
             EVP_PKEY_derive_init(ctx) == 1 &&
             EVP_PKEY_derive_set_peer(ctx, peer) == 1 &&
             EVP_PKEY_derive(ctx, shared, &out_len) == 1 &&
             out_len == 32;
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    EVP_PKEY_free(peer);
    if (!ok) return -1;
    uint8_t acc = 0;
    for (size_t i = 0; i < 32; i++) acc |= shared[i];
    if (acc == 0) return -1;
    return 0;
}

static int wg_aead_encrypt_nonce12(const uint8_t key[32], const uint8_t nonce12[12],
                                   const uint8_t *pt, size_t pt_len,
                                   const uint8_t *aad, size_t aad_len,
                                   uint8_t *ct_out) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    int len = 0, flen = 0;
    int ok = EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1 &&
             EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce12) == 1 &&
             (aad_len == 0 || EVP_EncryptUpdate(ctx, NULL, &len, aad, (int)aad_len) == 1) &&
             (pt_len == 0 || EVP_EncryptUpdate(ctx, ct_out, &len, pt, (int)pt_len) == 1) &&
             EVP_EncryptFinal_ex(ctx, ct_out + pt_len, &flen) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, ct_out + pt_len) == 1;
    EVP_CIPHER_CTX_free(ctx);
    return ok ? 0 : -1;
}

static int wg_aead_decrypt_nonce12(const uint8_t key[32], const uint8_t nonce12[12],
                                   const uint8_t *ct, size_t ct_len,
                                   const uint8_t *aad, size_t aad_len,
                                   uint8_t *pt_out) {
    if (ct_len < 16) return -1;
    size_t pt_len = ct_len - 16;
    uint8_t tag[16];
    memcpy(tag, ct + pt_len, 16);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    int len = 0, flen = 0;
    int ok = EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL) == 1 &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) == 1 &&
             EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce12) == 1 &&
             (aad_len == 0 || EVP_DecryptUpdate(ctx, NULL, &len, aad, (int)aad_len) == 1) &&
             (pt_len == 0 || EVP_DecryptUpdate(ctx, pt_out, &len, ct, (int)pt_len) == 1) &&
             EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag) == 1 &&
             EVP_DecryptFinal_ex(ctx, pt_out + pt_len, &flen) == 1;
    EVP_CIPHER_CTX_free(ctx);
    return ok ? 0 : -1;
}

static int wg_aead_encrypt(const uint8_t key[32], uint64_t counter,
                           const uint8_t *pt, size_t pt_len,
                           const uint8_t *aad, size_t aad_len,
                           uint8_t *ct_out) {
    uint8_t nonce[12];
    memset(nonce, 0, 4);
    write_le64(nonce + 4, counter);
    return wg_aead_encrypt_nonce12(key, nonce, pt, pt_len, aad, aad_len, ct_out);
}

static int wg_aead_decrypt(const uint8_t key[32], uint64_t counter,
                           const uint8_t *ct, size_t ct_len,
                           const uint8_t *aad, size_t aad_len,
                           uint8_t *pt_out) {
    uint8_t nonce[12];
    memset(nonce, 0, 4);
    write_le64(nonce + 4, counter);
    return wg_aead_decrypt_nonce12(key, nonce, ct, ct_len, aad, aad_len, pt_out);
}

static inline uint32_t rotl32(uint32_t v, int n) {
    return (v << n) | (v >> (32 - n));
}

#define CHACHA_QR(a, b, c, d) do { \
    a += b; d ^= a; d = rotl32(d, 16); \
    c += d; b ^= c; b = rotl32(b, 12); \
    a += b; d ^= a; d = rotl32(d, 8);  \
    c += d; b ^= c; b = rotl32(b, 7);  \
} while (0)

static void wg_hchacha20(const uint8_t key[32], const uint8_t nonce16[16],
                         uint8_t subkey[32]) {
    uint32_t x[16];
    x[0] = 0x61707865u;
    x[1] = 0x3320646eu;
    x[2] = 0x79622d32u;
    x[3] = 0x6b206574u;
    for (int i = 0; i < 8; i++) x[4 + i] = read_le32(key + i * 4);
    for (int i = 0; i < 4; i++) x[12 + i] = read_le32(nonce16 + i * 4);
    for (int i = 0; i < 10; i++) {
        CHACHA_QR(x[0], x[4], x[8],  x[12]);
        CHACHA_QR(x[1], x[5], x[9],  x[13]);
        CHACHA_QR(x[2], x[6], x[10], x[14]);
        CHACHA_QR(x[3], x[7], x[11], x[15]);
        CHACHA_QR(x[0], x[5], x[10], x[15]);
        CHACHA_QR(x[1], x[6], x[11], x[12]);
        CHACHA_QR(x[2], x[7], x[8],  x[13]);
        CHACHA_QR(x[3], x[4], x[9],  x[14]);
    }
    for (int i = 0; i < 4; i++) write_le32(subkey + i * 4, x[i]);
    for (int i = 0; i < 4; i++) write_le32(subkey + 16 + i * 4, x[12 + i]);
    OPENSSL_cleanse(x, sizeof(x));
}

static int wg_xaead_decrypt(const uint8_t key[32], const uint8_t nonce24[24],
                            const uint8_t *ct, size_t ct_len,
                            const uint8_t *aad, size_t aad_len,
                            uint8_t *pt_out) {
    uint8_t subkey[32];
    uint8_t subnonce[12];
    wg_hchacha20(key, nonce24, subkey);
    memset(subnonce, 0, 4);
    memcpy(subnonce + 4, nonce24 + 16, 8);
    int rc = wg_aead_decrypt_nonce12(subkey, subnonce, ct, ct_len, aad, aad_len, pt_out);
    OPENSSL_cleanse(subkey, sizeof(subkey));
    return rc;
}

static uint32_t rand_u32(void) {
    uint32_t v = 0;
    if (RAND_bytes((uint8_t *)&v, sizeof(v)) != 1) {
        v = (uint32_t)mono_ns();
    }
    return v;
}

static uint32_t rand_nonzero_u32(void) {
    uint32_t v = rand_u32();
    return v == 0 ? 1u : v;
}

/* =========================================================================
 * IP Address & Ring Buffer Helpers
 * ========================================================================= */

typedef struct {
    uint8_t family; /* 4 or 6 */
    uint8_t addr[16];
} ge_ip_t;

static bool ge_ip_eq(const ge_ip_t *a, const ge_ip_t *b) {
    if (a->family != b->family) return false;
    return memcmp(a->addr, b->addr, a->family == 4 ? 4u : 16u) == 0;
}

static bool parse_ip_literal(const char *s, size_t len, ge_ip_t *out) {
    if (!s || len == 0 || len >= 64) return false;
    while (len > 0 && (*s == '[' || *s == ' ')) { s++; len--; }
    while (len > 0 && (s[len - 1] == ']' || s[len - 1] == ' ')) { len--; }
    if (len == 0 || len >= 64) return false;
    char tmp[64];
    memcpy(tmp, s, len);
    tmp[len] = '\0';
    memset(out, 0, sizeof(*out));
    if (inet_pton(AF_INET, tmp, out->addr) == 1) {
        out->family = 4;
        return true;
    }
    if (inet_pton(AF_INET6, tmp, out->addr) == 1) {
        out->family = 6;
        return true;
    }
    return false;
}

typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t head;
    size_t len;
} ge_ring_t;

static int ring_init(ge_ring_t *r, size_t cap) {
    r->buf = (uint8_t *)malloc(cap);
    if (!r->buf) return -1;
    r->cap = cap;
    r->head = 0;
    r->len = 0;
    return 0;
}

static void ring_free(ge_ring_t *r) {
    free(r->buf);
    r->buf = NULL;
    r->cap = 0;
    r->head = 0;
    r->len = 0;
}

static inline size_t ring_free_space(const ge_ring_t *r) {
    return r->cap - r->len;
}

static size_t ring_write(ge_ring_t *r, const uint8_t *data, size_t n) {
    size_t avail = ring_free_space(r);
    if (n > avail) n = avail;
    if (n == 0) return 0;
    size_t tail = (r->head + r->len) % r->cap;
    size_t first = r->cap - tail;
    if (first > n) first = n;
    memcpy(r->buf + tail, data, first);
    if (n > first) {
        memcpy(r->buf, data + first, n - first);
    }
    r->len += n;
    return n;
}

static void ring_peek_at(const ge_ring_t *r, size_t offset, uint8_t *dst, size_t n) {
    if (n == 0) return;
    size_t pos = (r->head + offset) % r->cap;
    size_t first = r->cap - pos;
    if (first > n) first = n;
    memcpy(dst, r->buf + pos, first);
    if (n > first) {
        memcpy(dst + first, r->buf, n - first);
    }
}

static void ring_consume(ge_ring_t *r, size_t n) {
    if (n >= r->len) {
        r->head = 0;
        r->len = 0;
    } else {
        r->head = (r->head + n) % r->cap;
        r->len -= n;
    }
}

/* =========================================================================
 * WireGuard Session & Replay Window
 * ========================================================================= */

typedef struct {
    bool valid;
    bool is_initiator;
    uint32_t local_idx;
    uint32_t remote_idx;
    uint8_t send_key[32];
    uint8_t recv_key[32];
    uint64_t send_counter;
    int64_t created_ms;
    bool replay_seen;
    uint64_t replay_max;
    uint64_t replay_bitmap[WG_REPLAY_WORDS];
} wg_session_t;

static void wg_session_clear(wg_session_t *s) {
    OPENSSL_cleanse(s, sizeof(*s));
}

static bool wg_replay_check(const wg_session_t *s, uint64_t counter) {
    if (counter >= WG_REJECT_AFTER_MESSAGES) return false;
    if (!s->replay_seen) return true;
    if (counter > s->replay_max) return true;
    uint64_t diff = s->replay_max - counter;
    if (diff >= WG_REPLAY_WINDOW_SIZE) return false;
    uint64_t word = (counter >> 6) & (WG_REPLAY_WORDS - 1u);
    uint64_t bit = 1ULL << (counter & 63u);
    return (s->replay_bitmap[word] & bit) == 0;
}

static void wg_replay_commit(wg_session_t *s, uint64_t counter) {
    if (!s->replay_seen) {
        memset(s->replay_bitmap, 0, sizeof(s->replay_bitmap));
        s->replay_seen = true;
        s->replay_max = counter;
        s->replay_bitmap[(counter >> 6) & (WG_REPLAY_WORDS - 1u)] = 1ULL << (counter & 63u);
        return;
    }
    if (counter > s->replay_max) {
        uint64_t old_blk = s->replay_max >> 6;
        uint64_t new_blk = counter >> 6;
        uint64_t diff_blk = new_blk - old_blk;
        if (diff_blk >= WG_REPLAY_WORDS) {
            memset(s->replay_bitmap, 0, sizeof(s->replay_bitmap));
        } else {
            for (uint64_t b = old_blk + 1; b <= new_blk; b++) {
                s->replay_bitmap[b & (WG_REPLAY_WORDS - 1u)] = 0;
            }
        }
        s->replay_max = counter;
    }
    s->replay_bitmap[(counter >> 6) & (WG_REPLAY_WORDS - 1u)] |= 1ULL << (counter & 63u);
}

typedef struct {
    uint8_t *data;
    size_t len;
} wg_queued_pkt_t;

typedef struct {
    uint8_t local_priv[32];
    uint8_t local_pub[32];
    uint8_t peer_pub[32];
    uint8_t psk[32];
    uint8_t static_static[32];
    uint8_t peer_mac1_key[32];
    uint8_t local_mac1_key[32];
    uint8_t peer_cookie_key[32];

    /* Active outbound handshake initiation state */
    bool hs_active;
    uint32_t hs_sender_idx;
    uint8_t hs_ephem_priv[32];
    uint8_t hs_chain[32];
    uint8_t hs_hash[32];
    int64_t hs_sent_ms;
    int64_t hs_retry_at_ms;
    int64_t hs_attempt_started_ms;

    /* Cookie reply state */
    uint32_t last_mac1_sender_idx;
    uint8_t last_mac1[16];
    bool has_last_mac1;
    uint8_t cookie[16];
    int64_t cookie_valid_until_ms;

    /* Monotonic TAI64N TX + peer replay RX */
    uint64_t tx_tai_sec;
    uint32_t tx_tai_nsec;
    bool has_peer_tai;
    uint8_t last_peer_tai[12];

    /* Sessions */
    wg_session_t current;
    wg_session_t prev;
    wg_session_t next;

    /* Timers */
    uint16_t keepalive_secs;
    int64_t last_tx_ms;
    int64_t last_rx_data_ms;
    bool need_passive_keepalive;

    /* Outbound packet queue while handshake completes */
    wg_queued_pkt_t tx_queue[WG_TX_QUEUE_CAP];
    size_t tx_q_head;
    size_t tx_q_len;
} wg_state_t;

/* =========================================================================
 * DNS Cache & In-Tunnel Pending DNS Queries
 * ========================================================================= */

typedef struct {
    bool used;
    char name[DNS_MAX_NAME_LEN + 1];
    ge_ip_t addrs[DNS_MAX_RESULTS];
    size_t count;
    int64_t expires_ms;
} dns_cache_entry_t;

typedef struct {
    pthread_mutex_t mu;
    dns_cache_entry_t *entries;
    size_t cap;
} dns_cache_t;

/* Forward declarations */
struct ge_wg_tunnel;
struct ge_cmd;

typedef struct ge_dns_query {
    struct ge_dns_query *next;
    char name[DNS_MAX_NAME_LEN + 1];
    uint16_t local_port;
    uint16_t txid;
    uint16_t qtype;
    uint16_t fallback_qtype;
    size_t server_idx;
    int64_t deadline_ms;
    int64_t next_retry_ms;
    struct ge_cmd *cmd;
} ge_dns_query_t;

/* =========================================================================
 * TCP Connection Structures
 * ========================================================================= */

typedef enum {
    TCP_CLOSED = 0,
    TCP_LISTEN,
    TCP_SYN_SENT,
    TCP_SYN_RECV,
    TCP_ESTABLISHED,
    TCP_FIN_WAIT_1,
    TCP_FIN_WAIT_2,
    TCP_CLOSE_WAIT,
    TCP_CLOSING,
    TCP_LAST_ACK,
    TCP_TIME_WAIT
} tcp_state_t;

typedef struct {
    bool used;
    uint32_t seq;
    uint16_t len;
    bool fin;
    uint8_t *data;
} tcp_ooo_seg_t;

typedef struct ge_tcp_conn {
    struct ge_tcp_conn *next;
    uint64_t id;
    tcp_state_t state;
    bool is_listener;

    uint8_t family; /* 0 (wildcard listen), 4, or 6 */
    ge_ip_t local_ip;
    ge_ip_t remote_ip;
    uint16_t local_port;
    uint16_t remote_port;

    /* Sequence numbers & windows */
    uint32_t snd_una;
    uint32_t snd_nxt;
    uint32_t snd_wnd;
    uint32_t rcv_nxt;
    uint32_t last_adv_wnd;
    uint8_t snd_wscale;
    uint8_t rcv_wscale;
    bool wscale_enabled;
    uint16_t local_mss;
    uint16_t peer_mss;
    uint16_t eff_mss;

    /* Congestion control & RTT/RTO */
    uint32_t cwnd;
    uint32_t ssthresh;
    uint32_t cwnd_acc;
    uint32_t dup_ack_count;
    bool has_rtt;
    double srtt_ms;
    double rttvar_ms;
    int64_t rto_ms;
    bool rtt_measuring;
    uint32_t rtt_seq;
    int64_t rtt_start_ms;

    /* Timers */
    int64_t rto_deadline_ms;
    uint32_t retransmit_count;
    int64_t delayed_ack_at_ms;
    uint32_t unacked_rx_segs;
    int64_t persist_deadline_ms;
    int64_t time_wait_deadline_ms;
    int64_t linger_deadline_ms;
    int64_t connect_deadline_ms;

    /* Buffers & OOO */
    ge_ring_t rx_ring;
    ge_ring_t tx_ring;
    tcp_ooo_seg_t ooo[TCP_MAX_OOO];

    /* Half-close & socketpair state */
    bool fin_queued;
    bool fin_sent;
    bool fin_acked;
    bool peer_fin_received;
    bool app_wr_eof;
    bool app_rd_closed;
    bool pair_wr_shutdown;
    int pair_fd;
    uint32_t epoll_events;

    /* Pending dial/listen command */
    struct ge_cmd *pending_cmd;
} ge_tcp_conn_t;

/* =========================================================================
 * Command Queue Structures
 * ========================================================================= */

typedef enum {
    CMD_DIAL_TCP = 1,
    CMD_LISTEN_TCP,
    CMD_RESOLVE_DNS,
    CMD_SET_ENDPOINT
} ge_cmd_type_t;

typedef struct ge_cmd {
    struct ge_cmd *next;
    ge_cmd_type_t type;

    pthread_mutex_t mu;
    pthread_cond_t cv;
    int refcount;
    bool done;
    bool cancelled;

    /* Inputs */
    ge_ip_t remote_ip;
    uint16_t port;
    int64_t deadline_ms;
    char dns_name[DNS_MAX_NAME_LEN + 1];
    struct sockaddr_storage ep_addr;
    socklen_t ep_len;

    /* Outputs */
    int32_t result_code; /* fd >= 0 or negative GE_WG_ERR_* */
    char err_msg[256];
    ge_ip_t dns_addrs[DNS_MAX_RESULTS];
    size_t dns_addr_count;
} ge_cmd_t;

static ge_cmd_t *cmd_alloc(ge_cmd_type_t type) {
    ge_cmd_t *c = (ge_cmd_t *)calloc(1, sizeof(*c));
    if (!c) return NULL;
    c->type = type;
    c->refcount = 2;
    c->result_code = GE_WG_ERR_OTHER;
    pthread_mutex_init(&c->mu, NULL);
    pthread_condattr_t attr;
    pthread_condattr_init(&attr);
    pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    pthread_cond_init(&c->cv, &attr);
    pthread_condattr_destroy(&attr);
    return c;
}

static void cmd_unref(ge_cmd_t *c) {
    if (!c) return;
    pthread_mutex_lock(&c->mu);
    c->refcount--;
    bool destroy = (c->refcount == 0);
    pthread_mutex_unlock(&c->mu);
    if (destroy) {
        pthread_cond_destroy(&c->cv);
        pthread_mutex_destroy(&c->mu);
        free(c);
    }
}

static void cmd_complete_fd(ge_cmd_t *c, int32_t fd_or_err, const char *err_msg) {
    if (!c) return;
    pthread_mutex_lock(&c->mu);
    if (c->cancelled) {
        if (fd_or_err >= 0) close(fd_or_err);
    } else if (!c->done) {
        c->result_code = fd_or_err;
        if (err_msg) {
            snprintf(c->err_msg, sizeof(c->err_msg), "%s", err_msg);
        }
        c->done = true;
        pthread_cond_signal(&c->cv);
    }
    pthread_mutex_unlock(&c->mu);
    cmd_unref(c);
}

static void cmd_complete_dns(ge_cmd_t *c, int32_t rc, const ge_ip_t *addrs,
                             size_t count, const char *err_msg) {
    if (!c) return;
    pthread_mutex_lock(&c->mu);
    if (!c->cancelled && !c->done) {
        c->result_code = rc;
        if (addrs && count > 0) {
            if (count > DNS_MAX_RESULTS) count = DNS_MAX_RESULTS;
            memcpy(c->dns_addrs, addrs, count * sizeof(ge_ip_t));
            c->dns_addr_count = count;
        }
        if (err_msg) {
            snprintf(c->err_msg, sizeof(c->err_msg), "%s", err_msg);
        }
        c->done = true;
        pthread_cond_signal(&c->cv);
    }
    pthread_mutex_unlock(&c->mu);
    cmd_unref(c);
}

static bool cmd_is_cancelled(ge_cmd_t *c) {
    if (!c) return true;
    pthread_mutex_lock(&c->mu);
    bool cancelled = c->cancelled;
    pthread_mutex_unlock(&c->mu);
    return cancelled;
}

/* =========================================================================
 * Tunnel Handle
 * ========================================================================= */

typedef struct ge_wg_tunnel {
    int udp_fd;
    int epoll_fd;
    int wake_fd;
    uint16_t bound_local_port;
    int udp_family;

    bool peer_has_endpoint;
    struct sockaddr_storage peer_addr;
    socklen_t peer_addr_len;

    bool has_v4;
    uint8_t local_v4[4];
    bool has_v6;
    uint8_t local_v6[16];
    uint16_t mtu;
    uint16_t ipv4_id_seq;

    ge_ip_t dns_servers[DNS_MAX_SERVERS];
    size_t dns_server_count;
    dns_cache_t dns_cache;

    wg_state_t wg;

    ge_tcp_conn_t *conns;
    uint64_t next_conn_id;
    uint16_t next_ephemeral_port;
    ge_dns_query_t *dns_queries;

    pthread_mutex_t cmd_mu;
    ge_cmd_t *cmd_head;
    ge_cmd_t *cmd_tail;

    pthread_t thread;
    bool thread_started;

    _Atomic int32_t refs;
    _Atomic int32_t shutting_down;
    _Atomic int32_t handshake_ready;
    _Atomic uint64_t bytes_sent;
    _Atomic uint64_t bytes_received;
    _Atomic uint64_t active_conns;
} ge_wg_tunnel_t;

static void tunnel_wake(ge_wg_tunnel_t *t) {
    uint64_t one = 1;
    ssize_t r = write(t->wake_fd, &one, sizeof(one));
    (void)r;
}

/* =========================================================================
 * DNS Cache Implementation
 * ========================================================================= */

static void normalize_dns_name(const uint8_t *in, size_t len, char out[DNS_MAX_NAME_LEN + 1]) {
    while (len > 0 && in[len - 1] == '.') len--;
    if (len > DNS_MAX_NAME_LEN) len = DNS_MAX_NAME_LEN;
    for (size_t i = 0; i < len; i++) {
        uint8_t c = in[i];
        if (c >= 'A' && c <= 'Z') c = (uint8_t)(c + ('a' - 'A'));
        out[i] = (char)c;
    }
    out[len] = '\0';
}

static int dns_cache_init(dns_cache_t *c, size_t cap) {
    pthread_mutex_init(&c->mu, NULL);
    c->entries = (dns_cache_entry_t *)calloc(cap, sizeof(dns_cache_entry_t));
    if (!c->entries) {
        pthread_mutex_destroy(&c->mu);
        return -1;
    }
    c->cap = cap;
    return 0;
}

static void dns_cache_destroy(dns_cache_t *c) {
    free(c->entries);
    c->entries = NULL;
    c->cap = 0;
    pthread_mutex_destroy(&c->mu);
}

static size_t dns_cache_get(dns_cache_t *c, const char *norm_name,
                            ge_ip_t out[DNS_MAX_RESULTS]) {
    int64_t now = mono_ms();
    size_t found = 0;
    pthread_mutex_lock(&c->mu);
    for (size_t i = 0; i < c->cap; i++) {
        if (!c->entries[i].used) continue;
        if (strcmp(c->entries[i].name, norm_name) == 0) {
            if (c->entries[i].expires_ms > now) {
                found = c->entries[i].count;
                memcpy(out, c->entries[i].addrs, found * sizeof(ge_ip_t));
            } else {
                c->entries[i].used = false;
            }
            break;
        }
    }
    pthread_mutex_unlock(&c->mu);
    return found;
}

static void dns_cache_insert(dns_cache_t *c, const char *norm_name,
                             const ge_ip_t *addrs, size_t count, int64_t ttl_ms) {
    if (!norm_name[0] || !addrs || count == 0 || ttl_ms <= 0 || c->cap == 0) return;
    if (count > DNS_MAX_RESULTS) count = DNS_MAX_RESULTS;
    int64_t now = mono_ms();
    int64_t exp = now + ttl_ms;
    pthread_mutex_lock(&c->mu);
    size_t free_idx = c->cap;
    size_t oldest_idx = 0;
    int64_t oldest_exp = INT64_MAX;
    for (size_t i = 0; i < c->cap; i++) {
        if (c->entries[i].used) {
            if (strcmp(c->entries[i].name, norm_name) == 0) {
                free_idx = i;
                break;
            }
            if (c->entries[i].expires_ms <= now) {
                c->entries[i].used = false;
                if (free_idx == c->cap) free_idx = i;
            } else if (c->entries[i].expires_ms < oldest_exp) {
                oldest_exp = c->entries[i].expires_ms;
                oldest_idx = i;
            }
        } else if (free_idx == c->cap) {
            free_idx = i;
        }
    }
    size_t idx = (free_idx < c->cap) ? free_idx : oldest_idx;
    c->entries[idx].used = true;
    snprintf(c->entries[idx].name, sizeof(c->entries[idx].name), "%s", norm_name);
    memcpy(c->entries[idx].addrs, addrs, count * sizeof(ge_ip_t));
    c->entries[idx].count = count;
    c->entries[idx].expires_ms = exp;
    pthread_mutex_unlock(&c->mu);
}

static void dns_cache_invalidate(dns_cache_t *c, const char *norm_name) {
    pthread_mutex_lock(&c->mu);
    for (size_t i = 0; i < c->cap; i++) {
        if (c->entries[i].used && strcmp(c->entries[i].name, norm_name) == 0) {
            c->entries[i].used = false;
            break;
        }
    }
    pthread_mutex_unlock(&c->mu);
}

/* =========================================================================
 * Checksums & IPv4/IPv6 Packet Helpers
 * ========================================================================= */

static uint32_t csum_add(uint32_t sum, const uint8_t *data, size_t len) {
    size_t i = 0;
    while (i + 1 < len) {
        sum += ((uint32_t)data[i] << 8) | (uint32_t)data[i + 1];
        i += 2;
    }
    if (i < len) {
        sum += (uint32_t)data[i] << 8;
    }
    return sum;
}

static uint16_t csum_finish(uint32_t sum) {
    while (sum >> 16) {
        sum = (sum & 0xffffu) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xffffu);
}

static uint16_t l4_checksum(uint8_t family, const uint8_t *src, const uint8_t *dst,
                            uint8_t proto, const uint8_t *l4, size_t l4_len) {
    uint32_t sum = 0;
    if (family == 4) {
        sum = csum_add(sum, src, 4);
        sum = csum_add(sum, dst, 4);
        uint8_t pseudo[4] = {0, proto, (uint8_t)(l4_len >> 8), (uint8_t)(l4_len & 0xffu)};
        sum = csum_add(sum, pseudo, 4);
    } else {
        sum = csum_add(sum, src, 16);
        sum = csum_add(sum, dst, 16);
        uint8_t pseudo[8];
        write_be32(pseudo, (uint32_t)l4_len);
        pseudo[4] = 0; pseudo[5] = 0; pseudo[6] = 0; pseudo[7] = proto;
        sum = csum_add(sum, pseudo, 8);
    }
    sum = csum_add(sum, l4, l4_len);
    return csum_finish(sum);
}

/* =========================================================================
 * WireGuard Protocol Engine (Noise_IKpsk2 + Cookie Reply + Transport)
 * ========================================================================= */

static void wg_udp_send_raw(ge_wg_tunnel_t *t, const uint8_t *pkt, size_t len) {
    if (!t->peer_has_endpoint || t->udp_fd < 0) return;
    ssize_t r;
    do {
        r = sendto(t->udp_fd, pkt, len, MSG_DONTWAIT | MSG_NOSIGNAL,
                   (const struct sockaddr *)&t->peer_addr, t->peer_addr_len);
    } while (r < 0 && errno == EINTR);
}

static void wg_next_tai64n(wg_state_t *wg, uint8_t out[12]) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t sec = (uint64_t)ts.tv_sec + 0x400000000000000aULL;
    uint32_t nsec = (uint32_t)ts.tv_nsec;
    if (sec < wg->tx_tai_sec || (sec == wg->tx_tai_sec && nsec <= wg->tx_tai_nsec)) {
        sec = wg->tx_tai_sec;
        nsec = wg->tx_tai_nsec + 1u;
        if (nsec >= 1000000000u) {
            nsec = 0;
            sec++;
        }
    }
    wg->tx_tai_sec = sec;
    wg->tx_tai_nsec = nsec;
    write_be64(out, sec);
    write_be32(out + 8, nsec);
}

static void wg_append_macs(wg_state_t *wg, uint8_t *msg, size_t mac1_off,
                           uint32_t sender_idx, int64_t now) {
    wg_mac(wg->peer_mac1_key, 32, msg, mac1_off, msg + mac1_off);
    memcpy(wg->last_mac1, msg + mac1_off, 16);
    wg->last_mac1_sender_idx = sender_idx;
    wg->has_last_mac1 = true;

    if (wg->cookie_valid_until_ms > now) {
        wg_mac(wg->cookie, 16, msg, mac1_off + 16, msg + mac1_off + 16);
    } else {
        memset(msg + mac1_off + 16, 0, 16);
    }
}

static int wg_send_handshake_init(ge_wg_tunnel_t *t, int64_t now) {
    if (!t->peer_has_endpoint) return -1;
    wg_state_t *wg = &t->wg;
    uint8_t C[32], H[32], K[32], dh_ep[32], e_priv[32], e_pub[32], tai[12];
    uint8_t msg[WG_HANDSHAKE_INIT_LEN];

    memcpy(C, g_initial_chain_key, 32);
    if (wg_hash2(g_initial_hash, 32, wg->peer_pub, 32, H) != 0) return -1;
    if (wg_x25519_keygen(e_priv, e_pub) != 0) return -1;

    uint32_t sender_idx = rand_nonzero_u32();
    write_le32(msg, WG_TYPE_HANDSHAKE_INIT);
    write_le32(msg + 4, sender_idx);
    memcpy(msg + 8, e_pub, 32);

    if (wg_kdf1(C, e_pub, 32, C) != 0) goto fail;
    if (wg_hash2(H, 32, e_pub, 32, H) != 0) goto fail;

    if (wg_x25519_dh(e_priv, wg->peer_pub, dh_ep) != 0) goto fail;
    if (wg_kdf2(C, dh_ep, 32, C, K) != 0) goto fail;
    if (wg_aead_encrypt(K, 0, wg->local_pub, 32, H, 32, msg + 40) != 0) goto fail;
    if (wg_hash2(H, 32, msg + 40, 48, H) != 0) goto fail;

    if (wg_kdf2(C, wg->static_static, 32, C, K) != 0) goto fail;
    wg_next_tai64n(wg, tai);
    if (wg_aead_encrypt(K, 0, tai, 12, H, 32, msg + 88) != 0) goto fail;
    if (wg_hash2(H, 32, msg + 88, 28, H) != 0) goto fail;

    wg_append_macs(wg, msg, 116, sender_idx, now);

    wg->hs_active = true;
    wg->hs_sender_idx = sender_idx;
    memcpy(wg->hs_ephem_priv, e_priv, 32);
    memcpy(wg->hs_chain, C, 32);
    memcpy(wg->hs_hash, H, 32);
    wg->hs_sent_ms = now;
    if (wg->hs_attempt_started_ms == 0) wg->hs_attempt_started_ms = now;
    wg->hs_retry_at_ms = now + WG_REKEY_TIMEOUT_MS + (int64_t)(rand_u32() % 334u);

    wg_udp_send_raw(t, msg, sizeof(msg));

    OPENSSL_cleanse(C, sizeof(C));
    OPENSSL_cleanse(H, sizeof(H));
    OPENSSL_cleanse(K, sizeof(K));
    OPENSSL_cleanse(dh_ep, sizeof(dh_ep));
    OPENSSL_cleanse(e_priv, sizeof(e_priv));
    return 0;

fail:
    OPENSSL_cleanse(C, sizeof(C));
    OPENSSL_cleanse(H, sizeof(H));
    OPENSSL_cleanse(K, sizeof(K));
    OPENSSL_cleanse(dh_ep, sizeof(dh_ep));
    OPENSSL_cleanse(e_priv, sizeof(e_priv));
    return -1;
}

static void wg_send_data_on_session(ge_wg_tunnel_t *t, wg_session_t *s,
                                    const uint8_t *ip_pkt, size_t ip_len, int64_t now) {
    if (!s->valid || s->send_counter >= WG_REJECT_AFTER_MESSAGES) return;

    size_t padded_len = (ip_len + 15u) & ~((size_t)15u);
    if (ip_len <= t->mtu && padded_len > t->mtu) {
        padded_len = t->mtu;
    }
    uint8_t plain_stack[2048];
    uint8_t wire_stack[2048 + WG_DATA_HDR_LEN + WG_AEAD_TAG_LEN];
    uint8_t *plain = plain_stack;
    uint8_t *wire = wire_stack;
    bool heap = false;
    if (padded_len > sizeof(plain_stack)) {
        plain = (uint8_t *)malloc(padded_len);
        wire = (uint8_t *)malloc(padded_len + WG_DATA_HDR_LEN + WG_AEAD_TAG_LEN);
        if (!plain || !wire) {
            free(plain);
            free(wire);
            return;
        }
        heap = true;
    }
    if (ip_len > 0) memcpy(plain, ip_pkt, ip_len);
    if (padded_len > ip_len) memset(plain + ip_len, 0, padded_len - ip_len);

    uint64_t counter = s->send_counter++;
    write_le32(wire, WG_TYPE_DATA);
    write_le32(wire + 4, s->remote_idx);
    write_le64(wire + 8, counter);

    if (wg_aead_encrypt(s->send_key, counter, plain, padded_len, NULL, 0,
                        wire + WG_DATA_HDR_LEN) == 0) {
        wg_udp_send_raw(t, wire, WG_DATA_HDR_LEN + padded_len + WG_AEAD_TAG_LEN);
        t->wg.last_tx_ms = now;
        t->wg.need_passive_keepalive = false;
        if (ip_len > 0) {
            atomic_fetch_add_explicit(&t->bytes_sent, (uint64_t)ip_len, memory_order_relaxed);
        }
    }

    if (heap) {
        free(plain);
        free(wire);
    }
}

static void wg_flush_tx_queue(ge_wg_tunnel_t *t, int64_t now) {
    wg_state_t *wg = &t->wg;
    if (!wg->current.valid) return;
    while (wg->tx_q_len > 0) {
        wg_queued_pkt_t *q = &wg->tx_queue[wg->tx_q_head];
        wg_send_data_on_session(t, &wg->current, q->data, q->len, now);
        free(q->data);
        q->data = NULL;
        q->len = 0;
        wg->tx_q_head = (wg->tx_q_head + 1u) % WG_TX_QUEUE_CAP;
        wg->tx_q_len--;
    }
}

static void wg_queue_outbound_ip(ge_wg_tunnel_t *t, const uint8_t *ip_pkt, size_t ip_len) {
    int64_t now = mono_ms();
    wg_state_t *wg = &t->wg;

    if (wg->current.valid && (now - wg->current.created_ms >= WG_REJECT_AFTER_TIME_MS)) {
        wg_session_clear(&wg->current);
    }

    if (wg->current.valid) {
        if (now - wg->current.created_ms >= WG_REKEY_AFTER_TIME_MS && !wg->hs_active) {
            wg->hs_attempt_started_ms = now;
            wg_send_handshake_init(t, now);
        }
        wg_send_data_on_session(t, &wg->current, ip_pkt, ip_len, now);
        return;
    }

    /* Queue packet while handshake completes */
    if (wg->tx_q_len == WG_TX_QUEUE_CAP) {
        /* Drop oldest */
        free(wg->tx_queue[wg->tx_q_head].data);
        wg->tx_queue[wg->tx_q_head].data = NULL;
        wg->tx_queue[wg->tx_q_head].len = 0;
        wg->tx_q_head = (wg->tx_q_head + 1u) % WG_TX_QUEUE_CAP;
        wg->tx_q_len--;
    }
    size_t tail = (wg->tx_q_head + wg->tx_q_len) % WG_TX_QUEUE_CAP;
    uint8_t *copy = (uint8_t *)malloc(ip_len);
    if (copy) {
        memcpy(copy, ip_pkt, ip_len);
        wg->tx_queue[tail].data = copy;
        wg->tx_queue[tail].len = ip_len;
        wg->tx_q_len++;
    }

    if (!wg->hs_active && t->peer_has_endpoint) {
        wg->hs_attempt_started_ms = now;
        wg_send_handshake_init(t, now);
    }
}

static void wg_handle_handshake_init(ge_wg_tunnel_t *t, const uint8_t *pkt, size_t len,
                                     const struct sockaddr_storage *src, socklen_t src_len,
                                     int64_t now) {
    if (len != WG_HANDSHAKE_INIT_LEN) return;
    wg_state_t *wg = &t->wg;

    uint8_t expected_mac1[16];
    if (wg_mac(wg->local_mac1_key, 32, pkt, 116, expected_mac1) != 0) return;
    if (CRYPTO_memcmp(expected_mac1, pkt + 116, 16) != 0) return;

    uint8_t C[32], H[32], K[32], dh_es[32], dec_static[32], dec_tai[12];
    uint8_t e_resp_priv[32], e_resp_pub[32], dh_ee[32], dh_es2[32], tau[32];
    uint8_t resp[WG_HANDSHAKE_RESP_LEN];

    uint32_t peer_sender_idx = read_le32(pkt + 4);
    const uint8_t *e_peer = pkt + 8;

    memcpy(C, g_initial_chain_key, 32);
    if (wg_hash2(g_initial_hash, 32, wg->local_pub, 32, H) != 0) goto cleanup;
    if (wg_kdf1(C, e_peer, 32, C) != 0) goto cleanup;
    if (wg_hash2(H, 32, e_peer, 32, H) != 0) goto cleanup;

    if (wg_x25519_dh(wg->local_priv, e_peer, dh_es) != 0) goto cleanup;
    if (wg_kdf2(C, dh_es, 32, C, K) != 0) goto cleanup;
    if (wg_aead_decrypt(K, 0, pkt + 40, 48, H, 32, dec_static) != 0) goto cleanup;
    if (CRYPTO_memcmp(dec_static, wg->peer_pub, 32) != 0) goto cleanup;
    if (wg_hash2(H, 32, pkt + 40, 48, H) != 0) goto cleanup;

    if (wg_kdf2(C, wg->static_static, 32, C, K) != 0) goto cleanup;
    if (wg_aead_decrypt(K, 0, pkt + 88, 28, H, 32, dec_tai) != 0) goto cleanup;
    if (wg->has_peer_tai && memcmp(dec_tai, wg->last_peer_tai, 12) <= 0) goto cleanup;
    if (wg_hash2(H, 32, pkt + 88, 28, H) != 0) goto cleanup;

    /* Valid authenticated initiation from our peer: allow endpoint roaming */
    memcpy(&t->peer_addr, src, src_len);
    t->peer_addr_len = src_len;
    t->peer_has_endpoint = true;

    memcpy(wg->last_peer_tai, dec_tai, 12);
    wg->has_peer_tai = true;

    /* Construct Type 2 Handshake Response */
    if (wg_x25519_keygen(e_resp_priv, e_resp_pub) != 0) goto cleanup;
    uint32_t local_idx = rand_nonzero_u32();
    write_le32(resp, WG_TYPE_HANDSHAKE_RESP);
    write_le32(resp + 4, local_idx);
    write_le32(resp + 8, peer_sender_idx);
    memcpy(resp + 12, e_resp_pub, 32);

    if (wg_kdf1(C, e_resp_pub, 32, C) != 0) goto cleanup;
    if (wg_hash2(H, 32, e_resp_pub, 32, H) != 0) goto cleanup;

    if (wg_x25519_dh(e_resp_priv, e_peer, dh_ee) != 0) goto cleanup;
    if (wg_kdf1(C, dh_ee, 32, C) != 0) goto cleanup;

    if (wg_x25519_dh(e_resp_priv, wg->peer_pub, dh_es2) != 0) goto cleanup;
    if (wg_kdf1(C, dh_es2, 32, C) != 0) goto cleanup;

    if (wg_kdf3(C, wg->psk, 32, C, tau, K) != 0) goto cleanup;
    if (wg_hash2(H, 32, tau, 32, H) != 0) goto cleanup;

    if (wg_aead_encrypt(K, 0, NULL, 0, H, 32, resp + 44) != 0) goto cleanup;
    if (wg_hash2(H, 32, resp + 44, 16, H) != 0) goto cleanup;

    wg_append_macs(wg, resp, 60, local_idx, now);

    /* Derive Responder transport keys: (T_i_send, T_i_recv) -> recv=T1, send=T2 */
    wg_session_t new_sess;
    memset(&new_sess, 0, sizeof(new_sess));
    if (wg_kdf2(C, NULL, 0, new_sess.recv_key, new_sess.send_key) != 0) goto cleanup;
    new_sess.valid = true;
    new_sess.is_initiator = false;
    new_sess.local_idx = local_idx;
    new_sess.remote_idx = peer_sender_idx;
    new_sess.created_ms = now;

    wg_session_clear(&wg->next);
    wg->next = new_sess;
    OPENSSL_cleanse(&new_sess, sizeof(new_sess));

    wg_udp_send_raw(t, resp, sizeof(resp));

cleanup:
    OPENSSL_cleanse(C, sizeof(C));
    OPENSSL_cleanse(H, sizeof(H));
    OPENSSL_cleanse(K, sizeof(K));
    OPENSSL_cleanse(dh_es, sizeof(dh_es));
    OPENSSL_cleanse(dec_static, sizeof(dec_static));
    OPENSSL_cleanse(e_resp_priv, sizeof(e_resp_priv));
    OPENSSL_cleanse(dh_ee, sizeof(dh_ee));
    OPENSSL_cleanse(dh_es2, sizeof(dh_es2));
    OPENSSL_cleanse(tau, sizeof(tau));
}

static void wg_handle_handshake_resp(ge_wg_tunnel_t *t, const uint8_t *pkt, size_t len,
                                     const struct sockaddr_storage *src, socklen_t src_len,
                                     int64_t now) {
    if (len != WG_HANDSHAKE_RESP_LEN) return;
    wg_state_t *wg = &t->wg;
    if (!wg->hs_active) return;

    uint32_t peer_sender_idx = read_le32(pkt + 4);
    uint32_t recv_idx = read_le32(pkt + 8);
    if (recv_idx != wg->hs_sender_idx) return;

    uint8_t expected_mac1[16];
    if (wg_mac(wg->local_mac1_key, 32, pkt, 60, expected_mac1) != 0) return;
    if (CRYPTO_memcmp(expected_mac1, pkt + 60, 16) != 0) return;

    uint8_t C[32], H[32], K[32], tau[32], dh_ee[32], dh_se[32];
    const uint8_t *e_resp = pkt + 12;

    memcpy(C, wg->hs_chain, 32);
    memcpy(H, wg->hs_hash, 32);

    if (wg_kdf1(C, e_resp, 32, C) != 0) goto cleanup;
    if (wg_hash2(H, 32, e_resp, 32, H) != 0) goto cleanup;

    if (wg_x25519_dh(wg->hs_ephem_priv, e_resp, dh_ee) != 0) goto cleanup;
    if (wg_kdf1(C, dh_ee, 32, C) != 0) goto cleanup;

    if (wg_x25519_dh(wg->local_priv, e_resp, dh_se) != 0) goto cleanup;
    if (wg_kdf1(C, dh_se, 32, C) != 0) goto cleanup;

    if (wg_kdf3(C, wg->psk, 32, C, tau, K) != 0) goto cleanup;
    if (wg_hash2(H, 32, tau, 32, H) != 0) goto cleanup;

    uint8_t empty_pt[1];
    if (wg_aead_decrypt(K, 0, pkt + 44, 16, H, 32, empty_pt) != 0) goto cleanup;

    /* Valid authenticated response: install session as current */
    memcpy(&t->peer_addr, src, src_len);
    t->peer_addr_len = src_len;
    t->peer_has_endpoint = true;

    wg_session_t new_sess;
    memset(&new_sess, 0, sizeof(new_sess));
    if (wg_kdf2(C, NULL, 0, new_sess.send_key, new_sess.recv_key) != 0) goto cleanup;
    new_sess.valid = true;
    new_sess.is_initiator = true;
    new_sess.local_idx = wg->hs_sender_idx;
    new_sess.remote_idx = peer_sender_idx;
    new_sess.created_ms = now;

    wg_session_clear(&wg->prev);
    wg->prev = wg->current;
    wg->current = new_sess;
    OPENSSL_cleanse(&new_sess, sizeof(new_sess));

    wg->hs_active = false;
    wg->hs_attempt_started_ms = 0;
    OPENSSL_cleanse(wg->hs_ephem_priv, 32);
    OPENSSL_cleanse(wg->hs_chain, 32);
    OPENSSL_cleanse(wg->hs_hash, 32);

    atomic_store_explicit(&t->handshake_ready, 1, memory_order_release);

    if (wg->tx_q_len > 0) {
        wg_flush_tx_queue(t, now);
    } else {
        /* Confirm handshake to Responder immediately with empty Type 4 keepalive */
        wg_send_data_on_session(t, &wg->current, NULL, 0, now);
    }

cleanup:
    OPENSSL_cleanse(C, sizeof(C));
    OPENSSL_cleanse(H, sizeof(H));
    OPENSSL_cleanse(K, sizeof(K));
    OPENSSL_cleanse(tau, sizeof(tau));
    OPENSSL_cleanse(dh_ee, sizeof(dh_ee));
    OPENSSL_cleanse(dh_se, sizeof(dh_se));
}

static void wg_handle_cookie_reply(ge_wg_tunnel_t *t, const uint8_t *pkt, size_t len,
                                   int64_t now) {
    if (len != WG_COOKIE_REPLY_LEN) return;
    wg_state_t *wg = &t->wg;
    if (!wg->has_last_mac1) return;
    uint32_t recv_idx = read_le32(pkt + 4);
    if (recv_idx != wg->last_mac1_sender_idx) return;

    uint8_t dec_cookie[16];
    if (wg_xaead_decrypt(wg->peer_cookie_key, pkt + 8, pkt + 32, 32,
                         wg->last_mac1, 16, dec_cookie) != 0) {
        return;
    }
    memcpy(wg->cookie, dec_cookie, 16);
    wg->cookie_valid_until_ms = now + WG_COOKIE_VALID_MS;
    OPENSSL_cleanse(dec_cookie, sizeof(dec_cookie));
}

/* Forward declaration for IP ingress */
static void ip_handle_rx(ge_wg_tunnel_t *t, const uint8_t *pkt, size_t len, int64_t now);

static void wg_handle_data(ge_wg_tunnel_t *t, const uint8_t *pkt, size_t len,
                           const struct sockaddr_storage *src, socklen_t src_len,
                           int64_t now) {
    if (len < WG_DATA_HDR_LEN + WG_AEAD_TAG_LEN) return;
    wg_state_t *wg = &t->wg;

    uint32_t recv_idx = read_le32(pkt + 4);
    uint64_t counter = read_le64(pkt + 8);

    wg_session_t *sess = NULL;
    bool is_next = false;
    if (wg->current.valid && wg->current.local_idx == recv_idx) {
        sess = &wg->current;
    } else if (wg->next.valid && wg->next.local_idx == recv_idx) {
        sess = &wg->next;
        is_next = true;
    } else if (wg->prev.valid && wg->prev.local_idx == recv_idx) {
        sess = &wg->prev;
    } else {
        return;
    }

    if (now - sess->created_ms >= WG_REJECT_AFTER_TIME_MS) return;
    if (!wg_replay_check(sess, counter)) return;

    size_t ct_len = len - WG_DATA_HDR_LEN;
    size_t pt_len = ct_len - WG_AEAD_TAG_LEN;
    uint8_t pt_stack[2048];
    uint8_t *pt = pt_stack;
    bool heap = false;
    if (pt_len > sizeof(pt_stack)) {
        pt = (uint8_t *)malloc(pt_len);
        if (!pt) return;
        heap = true;
    }

    if (wg_aead_decrypt(sess->recv_key, counter, pkt + WG_DATA_HDR_LEN, ct_len,
                        NULL, 0, pt) != 0) {
        if (heap) free(pt);
        return;
    }

    wg_replay_commit(sess, counter);

    /* Update roaming peer endpoint on authenticated packet */
    memcpy(&t->peer_addr, src, src_len);
    t->peer_addr_len = src_len;
    t->peer_has_endpoint = true;

    if (is_next) {
        wg_session_clear(&wg->prev);
        wg->prev = wg->current;
        wg->current = wg->next;
        wg_session_clear(&wg->next);
        atomic_store_explicit(&t->handshake_ready, 1, memory_order_release);
        wg_flush_tx_queue(t, now);
    }

    if (pt_len == 0) {
        /* Valid keepalive */
        if (heap) free(pt);
        return;
    }

    /* Strip WireGuard trailing 16-byte padding using IPv4/IPv6 header length */
    size_t ip_len = 0;
    uint8_t ver = (uint8_t)(pt[0] >> 4);
    if (ver == 4 && pt_len >= 20) {
        uint16_t tot = read_be16(pt + 2);
        if (tot >= 20 && tot <= pt_len) ip_len = tot;
    } else if (ver == 6 && pt_len >= 40) {
        uint16_t plen = read_be16(pt + 4);
        if ((size_t)40 + plen <= pt_len) ip_len = (size_t)40 + plen;
    }

    if (ip_len > 0) {
        wg->last_rx_data_ms = now;
        wg->need_passive_keepalive = true;
        atomic_fetch_add_explicit(&t->bytes_received, (uint64_t)ip_len, memory_order_relaxed);
        ip_handle_rx(t, pt, ip_len, now);
    }

    if (heap) free(pt);
}

static void wg_handle_udp_packet(ge_wg_tunnel_t *t, const uint8_t *pkt, size_t len,
                                 const struct sockaddr_storage *src, socklen_t src_len,
                                 int64_t now) {
    if (len < 4) return;
    uint32_t type = read_le32(pkt);
    switch (type) {
    case WG_TYPE_HANDSHAKE_INIT:
        wg_handle_handshake_init(t, pkt, len, src, src_len, now);
        break;
    case WG_TYPE_HANDSHAKE_RESP:
        wg_handle_handshake_resp(t, pkt, len, src, src_len, now);
        break;
    case WG_TYPE_COOKIE_REPLY:
        wg_handle_cookie_reply(t, pkt, len, now);
        break;
    case WG_TYPE_DATA:
        wg_handle_data(t, pkt, len, src, src_len, now);
        break;
    default:
        break;
    }
}

static void wg_tick_timers(ge_wg_tunnel_t *t, int64_t now) {
    wg_state_t *wg = &t->wg;

    if (wg->current.valid && (now - wg->current.created_ms >= WG_REJECT_AFTER_TIME_MS)) {
        wg_session_clear(&wg->current);
    }
    if (wg->prev.valid && (now - wg->prev.created_ms >= WG_REJECT_AFTER_TIME_MS)) {
        wg_session_clear(&wg->prev);
    }
    if (wg->next.valid && (now - wg->next.created_ms >= WG_REJECT_AFTER_TIME_MS)) {
        wg_session_clear(&wg->next);
    }

    /* Handshake retransmission */
    if (wg->hs_active && now >= wg->hs_retry_at_ms) {
        if (wg->hs_attempt_started_ms > 0 &&
            (now - wg->hs_attempt_started_ms >= WG_REKEY_ATTEMPT_TIME_MS) &&
            wg->tx_q_len == 0 && wg->keepalive_secs == 0) {
            wg->hs_active = false;
            wg->hs_attempt_started_ms = 0;
        } else {
            wg_send_handshake_init(t, now);
        }
    }

    /* Initiator rekey at 120s */
    if (wg->current.valid && wg->current.is_initiator &&
        (now - wg->current.created_ms >= WG_REKEY_AFTER_TIME_MS) &&
        !wg->hs_active && t->peer_has_endpoint) {
        wg->hs_attempt_started_ms = now;
        wg_send_handshake_init(t, now);
    }

    /* Passive keepalive (10s after receiving data if we sent nothing) */
    if (wg->current.valid && wg->need_passive_keepalive &&
        (now - wg->last_rx_data_ms >= WG_KEEPALIVE_TIMEOUT_MS) &&
        (now - wg->last_tx_ms >= WG_KEEPALIVE_TIMEOUT_MS)) {
        wg_send_data_on_session(t, &wg->current, NULL, 0, now);
    }

    /* Persistent keepalive */
    if (wg->keepalive_secs > 0 && t->peer_has_endpoint) {
        int64_t ka_ms = (int64_t)wg->keepalive_secs * 1000LL;
        if (wg->current.valid) {
            if (now - wg->last_tx_ms >= ka_ms) {
                wg_send_data_on_session(t, &wg->current, NULL, 0, now);
            }
        } else if (!wg->hs_active && (now - wg->hs_sent_ms >= ka_ms)) {
            wg->hs_attempt_started_ms = now;
            wg_send_handshake_init(t, now);
        }
    }
}

/* =========================================================================
 * IPv4 / IPv6 TX Encapsulation
 * ========================================================================= */

static void ip_send_l4(ge_wg_tunnel_t *t, uint8_t family,
                       const uint8_t *src, const uint8_t *dst,
                       uint8_t proto, const uint8_t *l4, size_t l4_len) {
    uint8_t pkt_stack[2048];
    size_t hdr_len = (family == 4) ? 20u : 40u;
    size_t tot_len = hdr_len + l4_len;
    if (tot_len > 65535u) return;

    uint8_t *pkt = (tot_len <= sizeof(pkt_stack)) ? pkt_stack : (uint8_t *)malloc(tot_len);
    if (!pkt) return;

    if (family == 4) {
        pkt[0] = 0x45u;
        pkt[1] = 0x00u;
        write_be16(pkt + 2, (uint16_t)tot_len);
        write_be16(pkt + 4, t->ipv4_id_seq++);
        write_be16(pkt + 6, 0x4000u); /* DF */
        pkt[8] = 64u;
        pkt[9] = proto;
        pkt[10] = 0; pkt[11] = 0;
        memcpy(pkt + 12, src, 4);
        memcpy(pkt + 16, dst, 4);
        uint16_t hcsum = csum_finish(csum_add(0, pkt, 20));
        write_be16(pkt + 10, hcsum);
    } else {
        pkt[0] = 0x60u;
        pkt[1] = 0; pkt[2] = 0; pkt[3] = 0;
        write_be16(pkt + 4, (uint16_t)l4_len);
        pkt[6] = proto;
        pkt[7] = 64u;
        memcpy(pkt + 8, src, 16);
        memcpy(pkt + 24, dst, 16);
    }
    memcpy(pkt + hdr_len, l4, l4_len);
    wg_queue_outbound_ip(t, pkt, tot_len);

    if (pkt != pkt_stack) free(pkt);
}

/* =========================================================================
 * TCP Implementation (RFC 793 / RFC 7323 / Jacobson-Karels / OOO / Linger)
 * ========================================================================= */

static uint16_t tcp_local_mss(const ge_wg_tunnel_t *t, uint8_t family) {
    uint16_t overhead = (family == 4) ? 40u : 60u;
    uint16_t mss = (t->mtu > overhead) ? (uint16_t)(t->mtu - overhead) : 536u;
    if (mss < 536u) mss = 536u;
    if (mss > 1460u) mss = 1460u;
    return mss;
}

static uint16_t tcp_alloc_ephemeral_port(ge_wg_tunnel_t *t) {
    uint32_t span = (uint32_t)(TCP_EPHEMERAL_END - TCP_EPHEMERAL_START) + 1u;
    for (uint32_t i = 0; i < span; i++) {
        uint16_t cand = t->next_ephemeral_port;
        t->next_ephemeral_port = (cand >= TCP_EPHEMERAL_END)
                                     ? TCP_EPHEMERAL_START
                                     : (uint16_t)(cand + 1u);
        bool in_use = false;
        for (ge_tcp_conn_t *c = t->conns; c; c = c->next) {
            if (c->local_port == cand) {
                in_use = true;
                break;
            }
        }
        if (!in_use) return cand;
    }
    return 0;
}

static void tcp_clear_ooo(ge_tcp_conn_t *c) {
    for (size_t i = 0; i < TCP_MAX_OOO; i++) {
        if (c->ooo[i].used) {
            free(c->ooo[i].data);
            c->ooo[i].data = NULL;
            c->ooo[i].used = false;
        }
    }
}

static void tcp_close_pair_fd(ge_wg_tunnel_t *t, ge_tcp_conn_t *c) {
    if (c->pair_fd >= 0) {
        epoll_ctl(t->epoll_fd, EPOLL_CTL_DEL, c->pair_fd, NULL);
        close(c->pair_fd);
        c->pair_fd = -1;
        c->epoll_events = 0;
    }
}

static void tcp_update_pair_epoll(ge_wg_tunnel_t *t, ge_tcp_conn_t *c) {
    if (c->pair_fd < 0) return;
    uint32_t ev = 0;
    if (!c->app_wr_eof && ring_free_space(&c->tx_ring) > 0) {
        ev |= EPOLLIN | EPOLLRDHUP;
    }
    if (!c->app_rd_closed && c->rx_ring.len > 0) {
        ev |= EPOLLOUT;
    }
    if (ev != c->epoll_events) {
        struct epoll_event ee;
        memset(&ee, 0, sizeof(ee));
        ee.events = ev;
        ee.data.u64 = EPOLL_TAG_CONN_BASE + c->id;
        if (epoll_ctl(t->epoll_fd, EPOLL_CTL_MOD, c->pair_fd, &ee) == 0) {
            c->epoll_events = ev;
        }
    }
}

static void tcp_destroy_conn(ge_wg_tunnel_t *t, ge_tcp_conn_t *c) {
    ge_tcp_conn_t **pp = &t->conns;
    while (*pp) {
        if (*pp == c) {
            *pp = c->next;
            break;
        }
        pp = &(*pp)->next;
    }
    if (c->pending_cmd) {
        cmd_complete_fd(c->pending_cmd, GE_WG_ERR_OTHER, "wgtunnel connection closed");
        c->pending_cmd = NULL;
    }
    tcp_close_pair_fd(t, c);
    tcp_clear_ooo(c);
    ring_free(&c->rx_ring);
    ring_free(&c->tx_ring);
    free(c);
    atomic_fetch_sub_explicit(&t->active_conns, 1, memory_order_relaxed);
}

static uint16_t tcp_advertised_wnd_field(const ge_tcp_conn_t *c, bool is_syn) {
    size_t avail = ring_free_space(&c->rx_ring);
    if (is_syn) {
        return (avail > 65535u) ? 65535u : (uint16_t)avail;
    }
    size_t scaled = avail >> c->rcv_wscale;
    return (scaled > 65535u) ? 65535u : (uint16_t)scaled;
}

static void tcp_send_segment(ge_wg_tunnel_t *t, ge_tcp_conn_t *c,
                             uint8_t flags, uint32_t seq, uint32_t ack,
                             const uint8_t *payload, size_t payload_len,
                             int64_t now) {
    bool is_syn = (flags & TCP_FLAG_SYN) != 0;
    size_t opt_len = is_syn ? 8u : 0u;
    size_t hdr_len = 20u + opt_len;
    size_t seg_len = hdr_len + payload_len;
    uint8_t seg[1600];
    if (seg_len > sizeof(seg)) return;

    write_be16(seg + 0, c->local_port);
    write_be16(seg + 2, c->remote_port);
    write_be32(seg + 4, seq);
    write_be32(seg + 8, ack);
    seg[12] = (uint8_t)((hdr_len / 4u) << 4);
    seg[13] = flags;
    uint16_t wnd_field = tcp_advertised_wnd_field(c, is_syn);
    write_be16(seg + 14, wnd_field);
    seg[16] = 0; seg[17] = 0; /* checksum placeholder */
    seg[18] = 0; seg[19] = 0; /* urgent */

    if (is_syn) {
        /* MSS option (4 bytes) + NOP (1) + WScale (3 bytes) = 8 bytes */
        seg[20] = 2u; seg[21] = 4u; write_be16(seg + 22, c->local_mss);
        seg[24] = 1u;
        seg[25] = 3u; seg[26] = 3u; seg[27] = TCP_WSCALE_SHIFT;
    }

    if (payload_len > 0) {
        memcpy(seg + hdr_len, payload, payload_len);
    }

    uint16_t csum = l4_checksum(c->family, c->local_ip.addr, c->remote_ip.addr,
                                IPPROTO_TCP, seg, seg_len);
    write_be16(seg + 16, csum);

    c->last_adv_wnd = is_syn ? (uint32_t)wnd_field
                             : ((uint32_t)wnd_field << c->rcv_wscale);
    if (flags & TCP_FLAG_ACK) {
        c->delayed_ack_at_ms = 0;
        c->unacked_rx_segs = 0;
    }

    ip_send_l4(t, c->family, c->local_ip.addr, c->remote_ip.addr,
               IPPROTO_TCP, seg, seg_len);
    (void)now;
}

static void tcp_send_raw_rst(ge_wg_tunnel_t *t, uint8_t family,
                             const uint8_t *local_ip, const uint8_t *remote_ip,
                             uint16_t local_port, uint16_t remote_port,
                             uint8_t in_flags, uint32_t in_seq, uint32_t in_ack,
                             size_t in_payload_len) {
    uint8_t seg[20];
    memset(seg, 0, sizeof(seg));
    write_be16(seg + 0, local_port);
    write_be16(seg + 2, remote_port);
    seg[12] = 0x50u;
    if (in_flags & TCP_FLAG_ACK) {
        write_be32(seg + 4, in_ack);
        write_be32(seg + 8, 0);
        seg[13] = TCP_FLAG_RST;
    } else {
        uint32_t ack = in_seq + (uint32_t)in_payload_len +
                       ((in_flags & TCP_FLAG_SYN) ? 1u : 0u) +
                       ((in_flags & TCP_FLAG_FIN) ? 1u : 0u);
        write_be32(seg + 4, 0);
        write_be32(seg + 8, ack);
        seg[13] = TCP_FLAG_RST | TCP_FLAG_ACK;
    }
    uint16_t csum = l4_checksum(family, local_ip, remote_ip, IPPROTO_TCP, seg, sizeof(seg));
    write_be16(seg + 16, csum);
    ip_send_l4(t, family, local_ip, remote_ip, IPPROTO_TCP, seg, sizeof(seg));
}

static void tcp_update_rtt(ge_tcp_conn_t *c, int64_t sample_ms) {
    if (sample_ms < 1) sample_ms = 1;
    double r = (double)sample_ms;
    if (!c->has_rtt) {
        c->srtt_ms = r;
        c->rttvar_ms = r / 2.0;
        c->has_rtt = true;
    } else {
        double diff = c->srtt_ms - r;
        if (diff < 0.0) diff = -diff;
        c->rttvar_ms = 0.75 * c->rttvar_ms + 0.25 * diff;
        c->srtt_ms = 0.875 * c->srtt_ms + 0.125 * r;
    }
    double g = 4.0 * c->rttvar_ms;
    if (g < 50.0) g = 50.0;
    int64_t rto = (int64_t)(c->srtt_ms + g);
    if (rto < TCP_RTO_MIN_MS) rto = TCP_RTO_MIN_MS;
    if (rto > TCP_RTO_MAX_MS) rto = TCP_RTO_MAX_MS;
    c->rto_ms = rto;
}

static void tcp_parse_options(const uint8_t *opts, size_t len,
                              uint16_t *mss_out, bool *has_wscale_out,
                              uint8_t *wscale_out) {
    *mss_out = 536u;
    *has_wscale_out = false;
    *wscale_out = 0;
    size_t i = 0;
    while (i < len) {
        uint8_t kind = opts[i];
        if (kind == 0u) break;
        if (kind == 1u) { i++; continue; }
        if (i + 1 >= len) break;
        uint8_t olen = opts[i + 1];
        if (olen < 2 || i + olen > len) break;
        if (kind == 2u && olen == 4u) {
            uint16_t m = read_be16(opts + i + 2);
            if (m >= 536u) *mss_out = m;
        } else if (kind == 3u && olen == 3u) {
            *has_wscale_out = true;
            *wscale_out = opts[i + 2] > 14u ? 14u : opts[i + 2];
        }
        i += olen;
    }
}

static void tcp_transmit(ge_wg_tunnel_t *t, ge_tcp_conn_t *c, int64_t now) {
    if (c->state != TCP_ESTABLISHED && c->state != TCP_CLOSE_WAIT &&
        c->state != TCP_FIN_WAIT_1 && c->state != TCP_LAST_ACK) {
        return;
    }

    uint32_t data_in_flight = (uint32_t)(c->snd_nxt - c->snd_una) - (c->fin_sent ? 1u : 0u);
    uint32_t eff_wnd = c->cwnd < c->snd_wnd ? c->cwnd : c->snd_wnd;

    /* Zero-window persist check */
    if (c->snd_wnd == 0 && c->tx_ring.len > data_in_flight) {
        if (data_in_flight == 0 && c->persist_deadline_ms == 0) {
            c->persist_deadline_ms = now + (c->rto_ms < 500 ? 500 : c->rto_ms);
        }
        return;
    }
    c->persist_deadline_ms = 0;

    uint8_t payload[1500];
    while (data_in_flight < c->tx_ring.len && data_in_flight < eff_wnd) {
        size_t unsent = c->tx_ring.len - data_in_flight;
        size_t wnd_rem = eff_wnd - data_in_flight;
        size_t chunk = unsent;
        if (chunk > wnd_rem) chunk = wnd_rem;
        if (chunk > c->eff_mss) chunk = c->eff_mss;
        if (chunk == 0) break;

        ring_peek_at(&c->tx_ring, data_in_flight, payload, chunk);
        uint32_t seg_seq = c->snd_nxt;
        uint8_t flags = TCP_FLAG_ACK;
        if (data_in_flight + chunk == c->tx_ring.len) flags |= TCP_FLAG_PSH;

        /* Piggyback FIN if all TX data is now sent and app closed write half */
        bool send_fin = (c->fin_queued && !c->fin_sent &&
                         data_in_flight + chunk == c->tx_ring.len);
        if (send_fin) flags |= TCP_FLAG_FIN;

        tcp_send_segment(t, c, flags, seg_seq, c->rcv_nxt, payload, chunk, now);

        c->snd_nxt += (uint32_t)chunk + (send_fin ? 1u : 0u);
        data_in_flight += (uint32_t)chunk;
        if (send_fin) {
            c->fin_sent = true;
            if (c->state == TCP_ESTABLISHED) c->state = TCP_FIN_WAIT_1;
            else if (c->state == TCP_CLOSE_WAIT) c->state = TCP_LAST_ACK;
        }
        if (!c->rtt_measuring) {
            c->rtt_measuring = true;
            c->rtt_seq = c->snd_nxt;
            c->rtt_start_ms = now;
        }
        if (c->rto_deadline_ms == 0) {
            c->rto_deadline_ms = now + c->rto_ms;
        }
    }

    /* Standalone FIN when TX buffer is completely sent */
    if (c->fin_queued && !c->fin_sent && data_in_flight == c->tx_ring.len) {
        uint32_t seg_seq = c->snd_nxt;
        tcp_send_segment(t, c, TCP_FLAG_FIN | TCP_FLAG_ACK, seg_seq, c->rcv_nxt,
                         NULL, 0, now);
        c->snd_nxt += 1u;
        c->fin_sent = true;
        if (c->state == TCP_ESTABLISHED) c->state = TCP_FIN_WAIT_1;
        else if (c->state == TCP_CLOSE_WAIT) c->state = TCP_LAST_ACK;
        if (c->rto_deadline_ms == 0) {
            c->rto_deadline_ms = now + c->rto_ms;
        }
    }
}

static void tcp_retransmit_earliest(ge_wg_tunnel_t *t, ge_tcp_conn_t *c, int64_t now) {
    if (c->state == TCP_SYN_SENT) {
        tcp_send_segment(t, c, TCP_FLAG_SYN, c->snd_una, 0, NULL, 0, now);
        return;
    }
    if (c->state == TCP_SYN_RECV) {
        tcp_send_segment(t, c, TCP_FLAG_SYN | TCP_FLAG_ACK, c->snd_una, c->rcv_nxt,
                         NULL, 0, now);
        return;
    }
    uint32_t data_in_flight = (uint32_t)(c->snd_nxt - c->snd_una) - (c->fin_sent ? 1u : 0u);
    if (data_in_flight > 0 && c->tx_ring.len > 0) {
        size_t chunk = data_in_flight;
        if (chunk > c->tx_ring.len) chunk = c->tx_ring.len;
        if (chunk > c->eff_mss) chunk = c->eff_mss;
        uint8_t payload[1500];
        ring_peek_at(&c->tx_ring, 0, payload, chunk);
        uint8_t flags = TCP_FLAG_ACK | TCP_FLAG_PSH;
        if (c->fin_sent && chunk == c->tx_ring.len) flags |= TCP_FLAG_FIN;
        tcp_send_segment(t, c, flags, c->snd_una, c->rcv_nxt, payload, chunk, now);
    } else if (c->fin_sent && !c->fin_acked) {
        tcp_send_segment(t, c, TCP_FLAG_FIN | TCP_FLAG_ACK, c->snd_una, c->rcv_nxt,
                         NULL, 0, now);
    }
}

static void tcp_flush_rx_to_pair(ge_wg_tunnel_t *t, ge_tcp_conn_t *c, int64_t now) {
    if (c->pair_fd < 0 || c->app_rd_closed) {
        if (c->linger_deadline_ms > 0 && c->rx_ring.len > 0) {
            /* App closed socket; discard incoming RX bytes while lingering TX/FIN */
            ring_consume(&c->rx_ring, c->rx_ring.len);
        }
        return;
    }

    size_t total_sent = 0;
    while (c->rx_ring.len > 0) {
        size_t contig = c->rx_ring.cap - c->rx_ring.head;
        if (contig > c->rx_ring.len) contig = c->rx_ring.len;
        ssize_t n = send(c->pair_fd, c->rx_ring.buf + c->rx_ring.head, contig,
                         MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n > 0) {
            ring_consume(&c->rx_ring, (size_t)n);
            total_sent += (size_t)n;
        } else if (n < 0 && EINTR == errno) {
            continue;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else {
            /* EPIPE / ECONNRESET: caller closed its fd */
            c->app_rd_closed = true;
            if (c->app_wr_eof) {
                tcp_close_pair_fd(t, c);
                if (c->linger_deadline_ms == 0) {
                    c->linger_deadline_ms = now + TCP_LINGER_MS;
                }
            }
            break;
        }
    }

    /* Send window update ACK if receive buffer opened up significantly */
    if (total_sent > 0 &&
        (c->state == TCP_ESTABLISHED || c->state == TCP_FIN_WAIT_1 ||
         c->state == TCP_FIN_WAIT_2)) {
        uint32_t new_adv = (uint32_t)tcp_advertised_wnd_field(c, false) << c->rcv_wscale;
        uint32_t threshold = c->eff_mss > 32768u ? c->eff_mss : 32768u;
        if ((c->last_adv_wnd < c->eff_mss && new_adv >= c->eff_mss) ||
            (new_adv >= c->last_adv_wnd + threshold)) {
            tcp_send_segment(t, c, TCP_FLAG_ACK, c->snd_nxt, c->rcv_nxt, NULL, 0, now);
        }
    }

    /* Deliver clean EOF to caller after all buffered RX bytes are drained */
    if (c->peer_fin_received && c->rx_ring.len == 0 && !c->pair_wr_shutdown && c->pair_fd >= 0) {
        shutdown(c->pair_fd, SHUT_WR);
        c->pair_wr_shutdown = true;
    }

    tcp_update_pair_epoll(t, c);
}

static void tcp_drain_pair_to_tx(ge_wg_tunnel_t *t, ge_tcp_conn_t *c, uint32_t ev, int64_t now) {
    if (c->pair_fd < 0) return;

    if (!c->app_wr_eof && (ev & (EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR))) {
        uint8_t tmp[32768];
        while (ring_free_space(&c->tx_ring) > 0) {
            size_t want = ring_free_space(&c->tx_ring);
            if (want > sizeof(tmp)) want = sizeof(tmp);
            ssize_t n = recv(c->pair_fd, tmp, want, MSG_DONTWAIT);
            if (n > 0) {
                ring_write(&c->tx_ring, tmp, (size_t)n);
            } else if (n == 0) {
                c->app_wr_eof = true;
                c->fin_queued = true;
                break;
            } else if (errno == EINTR) {
                continue;
            } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            } else {
                c->app_wr_eof = true;
                c->app_rd_closed = true;
                c->fin_queued = true;
                break;
            }
        }
    }

    if (ev & (EPOLLHUP | EPOLLERR)) {
        /* Caller closed the UNIX socket fd completely (not just SHUT_WR).
         * Keep lingering TCP TX/FIN drain up to 5s instead of RST-truncating! */
        c->app_wr_eof = true;
        c->app_rd_closed = true;
        c->fin_queued = true;
        tcp_close_pair_fd(t, c);
        if (c->linger_deadline_ms == 0) {
            c->linger_deadline_ms = now + TCP_LINGER_MS;
        }
    }

    if (ev & EPOLLOUT) {
        tcp_flush_rx_to_pair(t, c, now);
    }

    tcp_transmit(t, c, now);
    tcp_update_pair_epoll(t, c);
}

static int tcp_attach_socketpair(ge_wg_tunnel_t *t, ge_tcp_conn_t *c) {
    int pair[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair) != 0) {
        return -1;
    }
    int buf_sz = (int)TCP_RX_BUF_SIZE;
    setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
    setsockopt(pair[0], SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
    setsockopt(pair[1], SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
    setsockopt(pair[1], SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));

    c->pair_fd = pair[0];
    c->epoll_events = EPOLLIN | EPOLLRDHUP;
    struct epoll_event ee;
    memset(&ee, 0, sizeof(ee));
    ee.events = c->epoll_events;
    ee.data.u64 = EPOLL_TAG_CONN_BASE + c->id;
    if (epoll_ctl(t->epoll_fd, EPOLL_CTL_ADD, c->pair_fd, &ee) != 0) {
        close(pair[0]);
        close(pair[1]);
        c->pair_fd = -1;
        c->epoll_events = 0;
        return -1;
    }
    return pair[1];
}

static void tcp_store_ooo(ge_tcp_conn_t *c, uint32_t seq, const uint8_t *data,
                          size_t len, bool fin) {
    if (len == 0 && !fin) return;
    /* Check duplicate */
    for (size_t i = 0; i < TCP_MAX_OOO; i++) {
        if (c->ooo[i].used && c->ooo[i].seq == seq && c->ooo[i].len == len &&
            c->ooo[i].fin == fin) {
            return;
        }
    }
    size_t slot = TCP_MAX_OOO;
    size_t highest_idx = 0;
    uint32_t highest_seq = 0;
    bool have_highest = false;
    for (size_t i = 0; i < TCP_MAX_OOO; i++) {
        if (!c->ooo[i].used) {
            slot = i;
            break;
        }
        if (!have_highest || seq_gt(c->ooo[i].seq, highest_seq)) {
            highest_seq = c->ooo[i].seq;
            highest_idx = i;
            have_highest = true;
        }
    }
    if (slot == TCP_MAX_OOO) {
        if (!seq_lt(seq, highest_seq)) return;
        free(c->ooo[highest_idx].data);
        c->ooo[highest_idx].data = NULL;
        c->ooo[highest_idx].used = false;
        slot = highest_idx;
    }
    uint8_t *copy = NULL;
    if (len > 0) {
        copy = (uint8_t *)malloc(len);
        if (!copy) return;
        memcpy(copy, data, len);
    }
    c->ooo[slot].used = true;
    c->ooo[slot].seq = seq;
    c->ooo[slot].len = (uint16_t)len;
    c->ooo[slot].fin = fin;
    c->ooo[slot].data = copy;
}

static void tcp_apply_peer_fin(ge_tcp_conn_t *c, int64_t now) {
    if (c->peer_fin_received) return;
    c->peer_fin_received = true;
    c->rcv_nxt += 1u;
    if (c->state == TCP_ESTABLISHED) {
        c->state = TCP_CLOSE_WAIT;
    } else if (c->state == TCP_FIN_WAIT_1) {
        if (c->fin_acked) {
            c->state = TCP_TIME_WAIT;
            c->time_wait_deadline_ms = now + TCP_TIME_WAIT_MS;
        } else {
            c->state = TCP_CLOSING;
        }
    } else if (c->state == TCP_FIN_WAIT_2) {
        c->state = TCP_TIME_WAIT;
        c->time_wait_deadline_ms = now + TCP_TIME_WAIT_MS;
    }
}

static void tcp_reassemble_ooo(ge_tcp_conn_t *c, int64_t now) {
    bool progress = true;
    while (progress) {
        progress = false;
        for (size_t i = 0; i < TCP_MAX_OOO; i++) {
            if (!c->ooo[i].used) continue;
            if (seq_le(c->ooo[i].seq, c->rcv_nxt)) {
                uint32_t overlap = c->rcv_nxt - c->ooo[i].seq;
                if (overlap < c->ooo[i].len) {
                    size_t rem = c->ooo[i].len - overlap;
                    size_t avail = ring_free_space(&c->rx_ring);
                    if (rem > avail) {
                        /* Wait for RX buffer space */
                        continue;
                    }
                    ring_write(&c->rx_ring, c->ooo[i].data + overlap, rem);
                    c->rcv_nxt += (uint32_t)rem;
                }
                bool fin = c->ooo[i].fin;
                free(c->ooo[i].data);
                c->ooo[i].data = NULL;
                c->ooo[i].used = false;
                if (fin) tcp_apply_peer_fin(c, now);
                progress = true;
            }
        }
    }
}

static void tcp_handle_rx(ge_wg_tunnel_t *t, uint8_t family,
                          const uint8_t *src_ip, const uint8_t *dst_ip,
                          const uint8_t *seg, size_t seg_len, int64_t now) {
    if (seg_len < 20) return;
    size_t hdr_len = (size_t)((seg[12] >> 4) & 0x0fu) * 4u;
    if (hdr_len < 20 || hdr_len > seg_len) return;
    if (l4_checksum(family, src_ip, dst_ip, IPPROTO_TCP, seg, seg_len) != 0) return;

    uint16_t src_port = read_be16(seg + 0);
    uint16_t dst_port = read_be16(seg + 2);
    uint32_t seq_num = read_be32(seg + 4);
    uint32_t ack_num = read_be32(seg + 8);
    uint8_t flags = seg[13];
    uint16_t raw_wnd = read_be16(seg + 14);
    const uint8_t *opts = seg + 20;
    size_t opts_len = hdr_len - 20;
    const uint8_t *payload = seg + hdr_len;
    size_t payload_len = seg_len - hdr_len;

    ge_ip_t remote_ip, local_ip;
    memset(&remote_ip, 0, sizeof(remote_ip));
    memset(&local_ip, 0, sizeof(local_ip));
    remote_ip.family = family;
    local_ip.family = family;
    memcpy(remote_ip.addr, src_ip, family == 4 ? 4u : 16u);
    memcpy(local_ip.addr, dst_ip, family == 4 ? 4u : 16u);

    /* Find exact matching 4-tuple first, then wildcard TCP_LISTEN */
    ge_tcp_conn_t *c = NULL;
    ge_tcp_conn_t *listener = NULL;
    for (ge_tcp_conn_t *it = t->conns; it; it = it->next) {
        if (it->state == TCP_LISTEN) {
            if (it->local_port == dst_port && !listener) {
                listener = it;
            }
            continue;
        }
        if (it->family == family && it->local_port == dst_port &&
            it->remote_port == src_port && ge_ip_eq(&it->remote_ip, &remote_ip)) {
            c = it;
            break;
        }
    }

    if (!c && listener && (flags & TCP_FLAG_SYN) && !(flags & TCP_FLAG_ACK) &&
        !(flags & TCP_FLAG_RST)) {
        c = listener;
        c->family = family;
        c->local_ip = local_ip;
        c->remote_ip = remote_ip;
        c->remote_port = src_port;
        c->local_mss = tcp_local_mss(t, family);

        uint16_t pmss = 536u;
        bool has_ws = false;
        uint8_t pws = 0;
        tcp_parse_options(opts, opts_len, &pmss, &has_ws, &pws);
        c->peer_mss = pmss;
        c->eff_mss = c->local_mss < pmss ? c->local_mss : pmss;
        c->wscale_enabled = has_ws;
        c->snd_wscale = has_ws ? pws : 0;
        c->rcv_wscale = has_ws ? TCP_WSCALE_SHIFT : 0;
        c->cwnd = (uint32_t)c->eff_mss * 10u;
        if (c->cwnd > TCP_TX_BUF_SIZE) c->cwnd = TCP_TX_BUF_SIZE;
        c->ssthresh = TCP_TX_BUF_SIZE;

        uint32_t iss = rand_u32();
        c->snd_una = iss;
        c->snd_nxt = iss + 1u;
        c->snd_wnd = raw_wnd;
        c->rcv_nxt = seq_num + 1u;
        c->state = TCP_SYN_RECV;
        c->rto_deadline_ms = now + c->rto_ms;
        c->retransmit_count = 0;
        tcp_send_segment(t, c, TCP_FLAG_SYN | TCP_FLAG_ACK, iss, c->rcv_nxt,
                         NULL, 0, now);
        return;
    }

    if (!c) {
        if (!(flags & TCP_FLAG_RST)) {
            tcp_send_raw_rst(t, family, dst_ip, src_ip, dst_port, src_port,
                             flags, seq_num, ack_num, payload_len);
        }
        return;
    }

    /* Handle TCP_SYN_SENT */
    if (c->state == TCP_SYN_SENT) {
        if (flags & TCP_FLAG_RST) {
            if ((flags & TCP_FLAG_ACK) && ack_num == c->snd_nxt) {
                if (c->pending_cmd) {
                    cmd_complete_fd(c->pending_cmd, GE_WG_ERR_REFUSED,
                                    "wgtunnel TCP connection refused");
                    c->pending_cmd = NULL;
                }
                tcp_destroy_conn(t, c);
            }
            return;
        }
        if ((flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == (TCP_FLAG_SYN | TCP_FLAG_ACK) &&
            ack_num == c->snd_nxt) {
            uint16_t pmss = 536u;
            bool has_ws = false;
            uint8_t pws = 0;
            tcp_parse_options(opts, opts_len, &pmss, &has_ws, &pws);
            c->peer_mss = pmss;
            c->eff_mss = c->local_mss < pmss ? c->local_mss : pmss;
            c->wscale_enabled = has_ws;
            c->snd_wscale = has_ws ? pws : 0;
            c->rcv_wscale = has_ws ? TCP_WSCALE_SHIFT : 0;
            c->cwnd = (uint32_t)c->eff_mss * 10u;
            if (c->cwnd > TCP_TX_BUF_SIZE) c->cwnd = TCP_TX_BUF_SIZE;
            c->ssthresh = TCP_TX_BUF_SIZE;

            c->snd_una = ack_num;
            c->rcv_nxt = seq_num + 1u;
            c->snd_wnd = raw_wnd; /* SYN-ACK window is unscaled */
            c->rto_deadline_ms = 0;
            c->retransmit_count = 0;
            if (c->rtt_measuring) {
                tcp_update_rtt(c, now - c->rtt_start_ms);
                c->rtt_measuring = false;
            }
            c->state = TCP_ESTABLISHED;
            tcp_send_segment(t, c, TCP_FLAG_ACK, c->snd_nxt, c->rcv_nxt, NULL, 0, now);

            if (c->pending_cmd) {
                if (cmd_is_cancelled(c->pending_cmd)) {
                    cmd_complete_fd(c->pending_cmd, GE_WG_ERR_TIMEOUT,
                                    "wgtunnel TCP dial timed out");
                    c->pending_cmd = NULL;
                    tcp_send_segment(t, c, TCP_FLAG_RST | TCP_FLAG_ACK,
                                     c->snd_nxt, c->rcv_nxt, NULL, 0, now);
                    tcp_destroy_conn(t, c);
                    return;
                }
                int caller_fd = tcp_attach_socketpair(t, c);
                if (caller_fd < 0) {
                    cmd_complete_fd(c->pending_cmd, GE_WG_ERR_OTHER,
                                    "wgtunnel socketpair failed");
                    c->pending_cmd = NULL;
                    tcp_destroy_conn(t, c);
                    return;
                }
                cmd_complete_fd(c->pending_cmd, caller_fd, NULL);
                c->pending_cmd = NULL;
            }
        }
        return;
    }

    /* Handle TCP_TIME_WAIT */
    if (c->state == TCP_TIME_WAIT) {
        if (flags & TCP_FLAG_RST) {
            tcp_destroy_conn(t, c);
            return;
        }
        if ((flags & TCP_FLAG_FIN) || payload_len > 0) {
            tcp_send_segment(t, c, TCP_FLAG_ACK, c->snd_nxt, c->rcv_nxt, NULL, 0, now);
            c->time_wait_deadline_ms = now + TCP_TIME_WAIT_MS;
        }
        return;
    }

    /* Handle RST in established / closing / SYN_RECV states */
    if (flags & TCP_FLAG_RST) {
        uint32_t rcv_wnd = (uint32_t)ring_free_space(&c->rx_ring);
        if (seq_ge(seq_num, c->rcv_nxt) && seq_le(seq_num, c->rcv_nxt + rcv_wnd + 1u)) {
            if (c->pending_cmd) {
                cmd_complete_fd(c->pending_cmd, GE_WG_ERR_REFUSED,
                                "wgtunnel TCP connection reset");
                c->pending_cmd = NULL;
            }
            tcp_flush_rx_to_pair(t, c, now);
            tcp_destroy_conn(t, c);
        }
        return;
    }

    /* Handle SYN_RECV -> ESTABLISHED */
    if (c->state == TCP_SYN_RECV) {
        if (flags & TCP_FLAG_SYN) {
            /* Retransmitted SYN */
            tcp_send_segment(t, c, TCP_FLAG_SYN | TCP_FLAG_ACK, c->snd_una, c->rcv_nxt,
                             NULL, 0, now);
            return;
        }
        if (!(flags & TCP_FLAG_ACK) || ack_num != c->snd_nxt) return;
        c->snd_una = ack_num;
        c->snd_wnd = (uint32_t)raw_wnd << c->snd_wscale;
        c->rto_deadline_ms = 0;
        c->retransmit_count = 0;
        c->state = TCP_ESTABLISHED;
        if (c->pending_cmd) {
            if (cmd_is_cancelled(c->pending_cmd)) {
                cmd_complete_fd(c->pending_cmd, GE_WG_ERR_TIMEOUT,
                                "wgtunnel TCP accept timed out");
                c->pending_cmd = NULL;
                tcp_send_segment(t, c, TCP_FLAG_RST | TCP_FLAG_ACK,
                                 c->snd_nxt, c->rcv_nxt, NULL, 0, now);
                tcp_destroy_conn(t, c);
                return;
            }
            int caller_fd = tcp_attach_socketpair(t, c);
            if (caller_fd < 0) {
                cmd_complete_fd(c->pending_cmd, GE_WG_ERR_OTHER,
                                "wgtunnel socketpair failed");
                c->pending_cmd = NULL;
                tcp_destroy_conn(t, c);
                return;
            }
            cmd_complete_fd(c->pending_cmd, caller_fd, NULL);
            c->pending_cmd = NULL;
        }
        /* Fall through to process any piggybacked payload/FIN */
    }

    /* Process ACK in ESTABLISHED / FIN_WAIT_* / CLOSE_WAIT / CLOSING / LAST_ACK */
    if (flags & TCP_FLAG_ACK) {
        uint32_t new_wnd = (uint32_t)raw_wnd << c->snd_wscale;
        bool wnd_changed = (new_wnd != c->snd_wnd);
        c->snd_wnd = new_wnd;

        if (seq_gt(ack_num, c->snd_una) && seq_le(ack_num, c->snd_nxt)) {
            uint32_t acked = ack_num - c->snd_una;
            size_t data_acked = acked;
            if (data_acked > c->tx_ring.len) data_acked = c->tx_ring.len;
            if (data_acked > 0) {
                ring_consume(&c->tx_ring, data_acked);
            }
            if (c->fin_sent && acked > data_acked) {
                c->fin_acked = true;
            }
            c->snd_una = ack_num;
            c->retransmit_count = 0;

            if (c->rtt_measuring && seq_ge(ack_num, c->rtt_seq)) {
                tcp_update_rtt(c, now - c->rtt_start_ms);
                c->rtt_measuring = false;
            }

            if (c->dup_ack_count >= 3) {
                c->cwnd = c->ssthresh;
            }
            c->dup_ack_count = 0;

            if (data_acked > 0) {
                if (c->cwnd < c->ssthresh) {
                    uint32_t inc = (uint32_t)data_acked;
                    if (inc > c->eff_mss) inc = c->eff_mss;
                    c->cwnd += inc;
                } else {
                    c->cwnd_acc += (uint32_t)data_acked * (uint32_t)c->eff_mss;
                    while (c->cwnd_acc >= c->cwnd && c->cwnd > 0) {
                        c->cwnd_acc -= c->cwnd;
                        c->cwnd++;
                    }
                }
                if (c->cwnd > TCP_TX_BUF_SIZE) c->cwnd = TCP_TX_BUF_SIZE;
            }

            if (c->snd_una == c->snd_nxt) {
                c->rto_deadline_ms = 0;
            } else {
                c->rto_deadline_ms = now + c->rto_ms;
            }

            if (c->fin_acked) {
                if (c->state == TCP_FIN_WAIT_1) {
                    c->state = TCP_FIN_WAIT_2;
                } else if (c->state == TCP_CLOSING) {
                    c->state = TCP_TIME_WAIT;
                    c->time_wait_deadline_ms = now + TCP_TIME_WAIT_MS;
                } else if (c->state == TCP_LAST_ACK) {
                    c->state = TCP_CLOSED;
                    tcp_flush_rx_to_pair(t, c, now);
                    if (c->rx_ring.len == 0 || c->app_rd_closed) {
                        tcp_destroy_conn(t, c);
                    }
                    return;
                }
            }
        } else if (ack_num == c->snd_una && payload_len == 0 &&
                   !(flags & TCP_FLAG_FIN) && !wnd_changed &&
                   seq_gt(c->snd_nxt, c->snd_una)) {
            /* Duplicate ACK */
            c->dup_ack_count++;
            if (c->dup_ack_count == 3) {
                uint32_t in_flight = c->snd_nxt - c->snd_una;
                uint32_t half = in_flight / 2u;
                uint32_t min_ss = (uint32_t)c->eff_mss * 2u;
                c->ssthresh = half > min_ss ? half : min_ss;
                c->cwnd = c->ssthresh + 3u * (uint32_t)c->eff_mss;
                if (c->cwnd > TCP_TX_BUF_SIZE) c->cwnd = TCP_TX_BUF_SIZE;
                c->rtt_measuring = false;
                tcp_retransmit_earliest(t, c, now);
            } else if (c->dup_ack_count > 3) {
                c->cwnd += c->eff_mss;
                if (c->cwnd > TCP_TX_BUF_SIZE) c->cwnd = TCP_TX_BUF_SIZE;
            }
        }
    }

    /* Process incoming payload & FIN */
    bool need_ack_now = false;
    bool got_fin = (flags & TCP_FLAG_FIN) != 0;

    if (payload_len > 0 || got_fin) {
        if (seq_le(seq_num, c->rcv_nxt)) {
            uint32_t overlap = c->rcv_nxt - seq_num;
            if (overlap < payload_len) {
                const uint8_t *fresh = payload + overlap;
                size_t fresh_len = payload_len - overlap;
                size_t avail = ring_free_space(&c->rx_ring);
                bool truncated = false;
                if (fresh_len > avail) {
                    fresh_len = avail;
                    truncated = true;
                }
                if (fresh_len > 0) {
                    ring_write(&c->rx_ring, fresh, fresh_len);
                    c->rcv_nxt += (uint32_t)fresh_len;
                    c->unacked_rx_segs++;
                }
                if (got_fin && !truncated) {
                    tcp_apply_peer_fin(c, now);
                    need_ack_now = true;
                }
                tcp_reassemble_ooo(c, now);
                if (c->unacked_rx_segs >= 2 || truncated) {
                    need_ack_now = true;
                } else if (c->delayed_ack_at_ms == 0) {
                    c->delayed_ack_at_ms = now + TCP_DELAYED_ACK_MS;
                }
            } else if (overlap == payload_len && got_fin) {
                tcp_apply_peer_fin(c, now);
                need_ack_now = true;
            } else {
                /* Old duplicate segment: re-ACK immediately so peer knows our rcv_nxt */
                need_ack_now = true;
            }
        } else {
            /* Out-of-order future segment */
            uint32_t wnd = (uint32_t)ring_free_space(&c->rx_ring);
            uint32_t gap = seq_num - c->rcv_nxt;
            if (gap < wnd) {
                size_t keep = payload_len;
                bool keep_fin = got_fin;
                if (gap + keep > wnd) {
                    keep = wnd - gap;
                    keep_fin = false;
                }
                tcp_store_ooo(c, seq_num, payload, keep, keep_fin);
            }
            need_ack_now = true;
        }
    }

    /* Flush newly received data to pair_fd (and potentially pull more TX data) */
    uint32_t tx_before = c->snd_nxt;
    tcp_flush_rx_to_pair(t, c, now);
    if (c->pair_fd >= 0 && !c->app_wr_eof && ring_free_space(&c->tx_ring) > 0) {
        tcp_drain_pair_to_tx(t, c, EPOLLIN, now);
    }

    /* Transmit new data or piggybacked ACK */
    tcp_transmit(t, c, now);
    if (need_ack_now && c->snd_nxt == tx_before) {
        tcp_send_segment(t, c, TCP_FLAG_ACK, c->snd_nxt, c->rcv_nxt, NULL, 0, now);
    }
    tcp_update_pair_epoll(t, c);
}

static void tcp_tick_timers(ge_wg_tunnel_t *t, int64_t now) {
    ge_tcp_conn_t *c = t->conns;
    while (c) {
        ge_tcp_conn_t *next = c->next;

        /* Check cancelled or timed-out pending dial/listen */
        if (c->pending_cmd) {
            if (cmd_is_cancelled(c->pending_cmd) || now >= c->connect_deadline_ms) {
                cmd_complete_fd(c->pending_cmd, GE_WG_ERR_TIMEOUT,
                                c->is_listener ? "wgtunnel TCP accept timed out"
                                               : "wgtunnel TCP dial timed out");
                c->pending_cmd = NULL;
                tcp_destroy_conn(t, c);
                c = next;
                continue;
            }
        }

        /* Graceful linger check after caller closed socketpair */
        if (c->linger_deadline_ms > 0) {
            bool drained = (c->tx_ring.len == 0 && c->fin_acked);
            bool done_state = (c->state == TCP_CLOSED || c->state == TCP_TIME_WAIT);
            if ((drained && done_state) || now >= c->linger_deadline_ms) {
                if (!done_state && c->state != TCP_LISTEN && c->state != TCP_SYN_SENT) {
                    tcp_send_segment(t, c, TCP_FLAG_RST | TCP_FLAG_ACK,
                                     c->snd_nxt, c->rcv_nxt, NULL, 0, now);
                }
                tcp_destroy_conn(t, c);
                c = next;
                continue;
            }
        }

        /* CLOSED / TIME_WAIT expiry (wait for unread RX bytes to flush to pair_fd first) */
        if (c->state == TCP_CLOSED) {
            tcp_flush_rx_to_pair(t, c, now);
            if (c->rx_ring.len == 0 || c->app_rd_closed) {
                tcp_destroy_conn(t, c);
                c = next;
                continue;
            }
        }
        if (c->state == TCP_TIME_WAIT && now >= c->time_wait_deadline_ms) {
            tcp_flush_rx_to_pair(t, c, now);
            if (c->rx_ring.len == 0 || c->app_rd_closed) {
                tcp_destroy_conn(t, c);
                c = next;
                continue;
            }
        }

        /* Delayed ACK */
        if (c->delayed_ack_at_ms > 0 && now >= c->delayed_ack_at_ms) {
            tcp_send_segment(t, c, TCP_FLAG_ACK, c->snd_nxt, c->rcv_nxt, NULL, 0, now);
        }

        /* RTO retransmission */
        if (c->rto_deadline_ms > 0 && now >= c->rto_deadline_ms) {
            c->retransmit_count++;
            if (c->retransmit_count > TCP_MAX_RETRIES) {
                if (c->pending_cmd) {
                    cmd_complete_fd(c->pending_cmd, GE_WG_ERR_TIMEOUT,
                                    "wgtunnel TCP connect retries exhausted");
                    c->pending_cmd = NULL;
                }
                tcp_send_segment(t, c, TCP_FLAG_RST | TCP_FLAG_ACK,
                                 c->snd_nxt, c->rcv_nxt, NULL, 0, now);
                tcp_destroy_conn(t, c);
                c = next;
                continue;
            }
            c->rto_ms *= 2;
            if (c->rto_ms > TCP_RTO_MAX_MS) c->rto_ms = TCP_RTO_MAX_MS;
            c->rto_deadline_ms = now + c->rto_ms;
            uint32_t half = c->cwnd / 2u;
            uint32_t min_ss = (uint32_t)c->eff_mss * 2u;
            c->ssthresh = half > min_ss ? half : min_ss;
            c->cwnd = c->eff_mss;
            c->dup_ack_count = 0;
            c->rtt_measuring = false;
            tcp_retransmit_earliest(t, c, now);
        }

        /* Zero-window persist probe */
        if (c->persist_deadline_ms > 0 && now >= c->persist_deadline_ms) {
            if (c->snd_wnd == 0 && c->tx_ring.len > 0) {
                /* Send 1-byte zero-window probe */
                uint8_t b = 0;
                ring_peek_at(&c->tx_ring, 0, &b, 1);
                tcp_send_segment(t, c, TCP_FLAG_ACK, c->snd_una, c->rcv_nxt, &b, 1, now);
                c->persist_deadline_ms = now + (c->rto_ms < 500 ? 500 : c->rto_ms);
            } else {
                c->persist_deadline_ms = 0;
            }
        }

        c = next;
    }
}

/* =========================================================================
 * In-Tunnel RFC 1035 UDP DNS Resolver
 * ========================================================================= */

static size_t dns_build_query(uint8_t *out, size_t cap, uint16_t txid,
                              const char *name, uint16_t qtype) {
    if (cap < 512) return 0;
    memset(out, 0, 12);
    write_be16(out + 0, txid);
    write_be16(out + 2, 0x0100u); /* RD=1 */
    write_be16(out + 4, 1u);      /* QDCOUNT=1 */

    size_t pos = 12;
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t llen = dot ? (size_t)(dot - p) : strlen(p);
        if (llen == 0 || llen > 63 || pos + 1 + llen + 5 > cap) return 0;
        out[pos++] = (uint8_t)llen;
        memcpy(out + pos, p, llen);
        pos += llen;
        if (!dot) break;
        p = dot + 1;
    }
    out[pos++] = 0u;
    write_be16(out + pos, qtype); pos += 2;
    write_be16(out + pos, 1u);    pos += 2; /* IN */
    return pos;
}

static bool dns_skip_name(const uint8_t *msg, size_t len, size_t *pos_io) {
    size_t pos = *pos_io;
    int jumps = 0;
    bool jumped = false;
    size_t orig_end = 0;
    while (pos < len) {
        uint8_t b = msg[pos];
        if (b == 0u) {
            pos++;
            *pos_io = jumped ? orig_end : pos;
            return true;
        }
        if ((b & 0xc0u) == 0xc0u) {
            if (pos + 1 >= len) return false;
            if (!jumped) orig_end = pos + 2;
            uint16_t ptr = (uint16_t)(((uint16_t)(b & 0x3fu) << 8) | msg[pos + 1]);
            if (ptr >= len || ++jumps > 16) return false;
            pos = ptr;
            jumped = true;
        } else if ((b & 0xc0u) == 0u) {
            pos += 1u + b;
            if (pos > len) return false;
        } else {
            return false;
        }
    }
    return false;
}

static int dns_parse_reply(const uint8_t *msg, size_t len, uint16_t expected_txid,
                           ge_ip_t out[DNS_MAX_RESULTS], size_t *count_out) {
    *count_out = 0;
    if (len < 12) return -1;
    uint16_t txid = read_be16(msg + 0);
    if (txid != expected_txid) return -1;
    uint16_t flags = read_be16(msg + 2);
    if ((flags & 0x8000u) == 0) return -1; /* not a response */
    uint8_t rcode = (uint8_t)(flags & 0x000fu);
    if (rcode != 0u) return -2; /* NXDOMAIN / SERVFAIL / etc. */

    uint16_t qdcount = read_be16(msg + 4);
    uint16_t ancount = read_be16(msg + 6);
    size_t pos = 12;

    for (uint16_t i = 0; i < qdcount; i++) {
        if (!dns_skip_name(msg, len, &pos)) return -1;
        if (pos + 4 > len) return -1;
        pos += 4;
    }

    size_t n = 0;
    for (uint16_t i = 0; i < ancount; i++) {
        if (!dns_skip_name(msg, len, &pos)) return -1;
        if (pos + 10 > len) return -1;
        uint16_t rtype = read_be16(msg + pos);
        uint16_t rclass = read_be16(msg + pos + 2);
        uint16_t rdlen = read_be16(msg + pos + 8);
        pos += 10;
        if (pos + rdlen > len) return -1;
        if (rclass == 1u && rtype == 1u && rdlen == 4u && n < DNS_MAX_RESULTS) {
            memset(&out[n], 0, sizeof(out[n]));
            out[n].family = 4;
            memcpy(out[n].addr, msg + pos, 4);
            n++;
        } else if (rclass == 1u && rtype == 28u && rdlen == 16u && n < DNS_MAX_RESULTS) {
            memset(&out[n], 0, sizeof(out[n]));
            out[n].family = 6;
            memcpy(out[n].addr, msg + pos, 16);
            n++;
        }
        /* CNAME (type 5) and other records are skipped; following A/AAAA records are collected */
        pos += rdlen;
    }
    *count_out = n;
    return 0;
}

static bool dns_pick_server(const ge_wg_tunnel_t *t, size_t start_idx,
                            ge_ip_t *srv_out, size_t *next_idx_out) {
    if (t->dns_server_count == 0) return false;
    for (size_t i = 0; i < t->dns_server_count; i++) {
        size_t idx = (start_idx + i) % t->dns_server_count;
        const ge_ip_t *s = &t->dns_servers[idx];
        if ((s->family == 4 && t->has_v4) || (s->family == 6 && t->has_v6)) {
            *srv_out = *s;
            *next_idx_out = (idx + 1u) % t->dns_server_count;
            return true;
        }
    }
    return false;
}

static void dns_send_query_udp(ge_wg_tunnel_t *t, ge_dns_query_t *q, int64_t now) {
    ge_ip_t srv;
    size_t next_idx = 0;
    if (!dns_pick_server(t, q->server_idx, &srv, &next_idx)) return;
    q->server_idx = next_idx;

    uint8_t udp_buf[600];
    size_t qlen = dns_build_query(udp_buf + 8, sizeof(udp_buf) - 8,
                                  q->txid, q->name, q->qtype);
    if (qlen == 0) return;

    size_t udp_len = 8u + qlen;
    write_be16(udp_buf + 0, q->local_port);
    write_be16(udp_buf + 2, 53u);
    write_be16(udp_buf + 4, (uint16_t)udp_len);
    udp_buf[6] = 0; udp_buf[7] = 0;

    const uint8_t *local_ip = (srv.family == 4) ? t->local_v4 : t->local_v6;
    uint16_t csum = l4_checksum(srv.family, local_ip, srv.addr, IPPROTO_UDP,
                                udp_buf, udp_len);
    if (csum == 0) csum = 0xffffu;
    write_be16(udp_buf + 6, csum);

    ip_send_l4(t, srv.family, local_ip, srv.addr, IPPROTO_UDP, udp_buf, udp_len);
    q->next_retry_ms = now + DNS_RETRY_INTERVAL_MS;
}

static void dns_destroy_query(ge_wg_tunnel_t *t, ge_dns_query_t *q) {
    ge_dns_query_t **pp = &t->dns_queries;
    while (*pp) {
        if (*pp == q) {
            *pp = q->next;
            break;
        }
        pp = &(*pp)->next;
    }
    if (q->cmd) {
        cmd_complete_dns(q->cmd, GE_WG_ERR_DNS, NULL, 0, "in-tunnel DNS cancelled");
        q->cmd = NULL;
    }
    free(q);
}

static void udp_handle_rx(ge_wg_tunnel_t *t, uint8_t family,
                          const uint8_t *src_ip, const uint8_t *dst_ip,
                          const uint8_t *udp, size_t len, int64_t now) {
    if (len < 8) return;
    uint16_t src_port = read_be16(udp + 0);
    uint16_t dst_port = read_be16(udp + 2);
    uint16_t ulen = read_be16(udp + 4);
    uint16_t csum = read_be16(udp + 6);
    if (ulen < 8 || ulen > len) return;
    if (family == 6 || csum != 0) {
        if (l4_checksum(family, src_ip, dst_ip, IPPROTO_UDP, udp, ulen) != 0) return;
    }
    if (src_port != 53u) return;

    const uint8_t *dns_msg = udp + 8;
    size_t dns_len = ulen - 8;
    if (dns_len < 12) return;
    uint16_t txid = read_be16(dns_msg);

    ge_dns_query_t *q = t->dns_queries;
    while (q) {
        ge_dns_query_t *next = q->next;
        if (q->local_port == dst_port && q->txid == txid) {
            ge_ip_t addrs[DNS_MAX_RESULTS];
            size_t count = 0;
            int rc = dns_parse_reply(dns_msg, dns_len, q->txid, addrs, &count);
            if (rc == 0 && count > 0) {
                cmd_complete_dns(q->cmd, 0, addrs, count, NULL);
                q->cmd = NULL;
                dns_destroy_query(t, q);
            } else if (rc == 0 || rc == -2) {
                if (q->fallback_qtype != 0) {
                    q->qtype = q->fallback_qtype;
                    q->fallback_qtype = 0;
                    q->txid = (uint16_t)(rand_u32() & 0xffffu);
                    if (q->txid == 0) q->txid = 1u;
                    dns_send_query_udp(t, q, now);
                } else {
                    cmd_complete_dns(q->cmd, GE_WG_ERR_DNS, NULL, 0,
                                     "in-tunnel DNS lookup failed");
                    q->cmd = NULL;
                    dns_destroy_query(t, q);
                }
            }
            return;
        }
        q = next;
    }
}

static void dns_tick_timers(ge_wg_tunnel_t *t, int64_t now) {
    ge_dns_query_t *q = t->dns_queries;
    while (q) {
        ge_dns_query_t *next = q->next;
        if (cmd_is_cancelled(q->cmd) || now >= q->deadline_ms) {
            cmd_complete_dns(q->cmd, GE_WG_ERR_TIMEOUT, NULL, 0,
                             "in-tunnel DNS timed out");
            q->cmd = NULL;
            dns_destroy_query(t, q);
        } else if (now >= q->next_retry_ms) {
            dns_send_query_udp(t, q, now);
        }
        q = next;
    }
}

/* =========================================================================
 * IPv4 / IPv6 RX Dispatch
 * ========================================================================= */

static void ip_handle_rx(ge_wg_tunnel_t *t, const uint8_t *pkt, size_t len, int64_t now) {
    if (len < 20) return;
    uint8_t ver = (uint8_t)(pkt[0] >> 4);
    if (ver == 4) {
        if (!t->has_v4) return;
        size_t ihl = (size_t)(pkt[0] & 0x0fu) * 4u;
        if (ihl < 20 || ihl > len) return;
        uint16_t tot = read_be16(pkt + 2);
        if (tot < ihl || tot > len) return;
        if (csum_finish(csum_add(0, pkt, ihl)) != 0) return;
        uint16_t frag = read_be16(pkt + 6);
        if ((frag & 0x3fffu) != 0) return; /* ignore fragments */
        if (memcmp(pkt + 16, t->local_v4, 4) != 0) return;
        uint8_t proto = pkt[9];
        if (proto == IPPROTO_TCP) {
            tcp_handle_rx(t, 4, pkt + 12, pkt + 16, pkt + ihl, tot - ihl, now);
        } else if (proto == IPPROTO_UDP) {
            udp_handle_rx(t, 4, pkt + 12, pkt + 16, pkt + ihl, tot - ihl, now);
        }
    } else if (ver == 6) {
        if (!t->has_v6 || len < 40) return;
        uint16_t plen = read_be16(pkt + 4);
        if ((size_t)40 + plen > len) return;
        if (memcmp(pkt + 24, t->local_v6, 16) != 0) return;
        uint8_t next_hdr = pkt[6];
        size_t off = 40;
        size_t end = (size_t)40 + plen;
        /* Skip simple IPv6 extension headers if present */
        int hops = 0;
        while ((next_hdr == 0 || next_hdr == 43 || next_hdr == 60) && hops++ < 4) {
            if (off + 2 > end) return;
            uint8_t nh = pkt[off];
            size_t ext_len = ((size_t)pkt[off + 1] + 1u) * 8u;
            if (off + ext_len > end) return;
            next_hdr = nh;
            off += ext_len;
        }
        if (next_hdr == IPPROTO_TCP) {
            tcp_handle_rx(t, 6, pkt + 8, pkt + 24, pkt + off, end - off, now);
        } else if (next_hdr == IPPROTO_UDP) {
            udp_handle_rx(t, 6, pkt + 8, pkt + 24, pkt + off, end - off, now);
        }
    }
}

/* =========================================================================
 * Reactor Command Processing & Epoll Event Loop
 * ========================================================================= */

static void reactor_handle_cmd(ge_wg_tunnel_t *t, ge_cmd_t *cmd, int64_t now) {
    if (cmd_is_cancelled(cmd)) {
        cmd_unref(cmd);
        return;
    }

    switch (cmd->type) {
    case CMD_SET_ENDPOINT: {
        memcpy(&t->peer_addr, &cmd->ep_addr, cmd->ep_len);
        t->peer_addr_len = cmd->ep_len;
        t->peer_has_endpoint = true;
        if (!t->wg.current.valid && !t->wg.hs_active) {
            t->wg.hs_attempt_started_ms = now;
            wg_send_handshake_init(t, now);
        }
        cmd_complete_fd(cmd, 0, NULL);
        break;
    }

    case CMD_DIAL_TCP: {
        if (cmd->remote_ip.family == 4 && !t->has_v4) {
            cmd_complete_fd(cmd, GE_WG_ERR_OTHER, "wgtunnel has no IPv4 tunnel address");
            break;
        }
        if (cmd->remote_ip.family == 6 && !t->has_v6) {
            cmd_complete_fd(cmd, GE_WG_ERR_OTHER, "wgtunnel has no IPv6 tunnel address");
            break;
        }
        uint16_t lport = tcp_alloc_ephemeral_port(t);
        if (lport == 0) {
            cmd_complete_fd(cmd, GE_WG_ERR_OTHER, "wgtunnel ephemeral port space exhausted");
            break;
        }
        ge_tcp_conn_t *c = (ge_tcp_conn_t *)calloc(1, sizeof(*c));
        if (!c || ring_init(&c->rx_ring, TCP_RX_BUF_SIZE) != 0 ||
            ring_init(&c->tx_ring, TCP_TX_BUF_SIZE) != 0) {
            if (c) {
                ring_free(&c->rx_ring);
                ring_free(&c->tx_ring);
                free(c);
            }
            cmd_complete_fd(cmd, GE_WG_ERR_OTHER, "wgtunnel out of memory");
            break;
        }
        c->id = ++t->next_conn_id;
        c->state = TCP_SYN_SENT;
        c->family = cmd->remote_ip.family;
        c->local_ip.family = c->family;
        memcpy(c->local_ip.addr, c->family == 4 ? t->local_v4 : t->local_v6,
               c->family == 4 ? 4u : 16u);
        c->remote_ip = cmd->remote_ip;
        c->local_port = lport;
        c->remote_port = cmd->port;
        c->local_mss = tcp_local_mss(t, c->family);
        c->peer_mss = 536u;
        c->eff_mss = c->local_mss < 536u ? c->local_mss : 536u;
        c->rto_ms = TCP_RTO_INIT_MS;
        c->pair_fd = -1;
        c->pending_cmd = cmd;
        c->connect_deadline_ms = cmd->deadline_ms;

        uint32_t iss = rand_u32();
        c->snd_una = iss;
        c->snd_nxt = iss + 1u;
        c->rtt_measuring = true;
        c->rtt_seq = c->snd_nxt;
        c->rtt_start_ms = now;
        c->rto_deadline_ms = now + c->rto_ms;

        c->next = t->conns;
        t->conns = c;
        atomic_fetch_add_explicit(&t->active_conns, 1, memory_order_relaxed);

        tcp_send_segment(t, c, TCP_FLAG_SYN, iss, 0, NULL, 0, now);
        break;
    }

    case CMD_LISTEN_TCP: {
        ge_tcp_conn_t *c = (ge_tcp_conn_t *)calloc(1, sizeof(*c));
        if (!c || ring_init(&c->rx_ring, TCP_RX_BUF_SIZE) != 0 ||
            ring_init(&c->tx_ring, TCP_TX_BUF_SIZE) != 0) {
            if (c) {
                ring_free(&c->rx_ring);
                ring_free(&c->tx_ring);
                free(c);
            }
            cmd_complete_fd(cmd, GE_WG_ERR_OTHER, "wgtunnel out of memory");
            break;
        }
        c->id = ++t->next_conn_id;
        c->state = TCP_LISTEN;
        c->is_listener = true;
        c->local_port = cmd->port;
        c->rto_ms = TCP_RTO_INIT_MS;
        c->pair_fd = -1;
        c->pending_cmd = cmd;
        c->connect_deadline_ms = cmd->deadline_ms;

        c->next = t->conns;
        t->conns = c;
        atomic_fetch_add_explicit(&t->active_conns, 1, memory_order_relaxed);
        break;
    }

    case CMD_RESOLVE_DNS: {
        ge_ip_t dummy;
        size_t dummy_idx = 0;
        if (!dns_pick_server(t, 0, &dummy, &dummy_idx)) {
            cmd_complete_dns(cmd, GE_WG_ERR_DNS, NULL, 0,
                             "wgtunnel has no usable DNS servers configured");
            break;
        }
        ge_dns_query_t *q = (ge_dns_query_t *)calloc(1, sizeof(*q));
        if (!q) {
            cmd_complete_dns(cmd, GE_WG_ERR_OTHER, NULL, 0, "wgtunnel out of memory");
            break;
        }
        snprintf(q->name, sizeof(q->name), "%s", cmd->dns_name);
        q->local_port = (uint16_t)(TCP_EPHEMERAL_START +
                                   (rand_u32() % (TCP_EPHEMERAL_END - TCP_EPHEMERAL_START + 1u)));
        q->txid = (uint16_t)(rand_u32() & 0xffffu);
        if (q->txid == 0) q->txid = 1u;
        if (!t->has_v4 && t->has_v6) {
            q->qtype = 28u; /* AAAA */
            q->fallback_qtype = 1u; /* A */
        } else {
            q->qtype = 1u;  /* A */
            q->fallback_qtype = 28u; /* AAAA */
        }
        q->server_idx = 0;
        q->deadline_ms = cmd->deadline_ms;
        q->cmd = cmd;

        q->next = t->dns_queries;
        t->dns_queries = q;

        dns_send_query_udp(t, q, now);
        break;
    }
    }
}

static void reactor_drain_cmds(ge_wg_tunnel_t *t, int64_t now) {
    ge_cmd_t *batch = NULL;
    pthread_mutex_lock(&t->cmd_mu);
    batch = t->cmd_head;
    t->cmd_head = NULL;
    t->cmd_tail = NULL;
    pthread_mutex_unlock(&t->cmd_mu);

    while (batch) {
        ge_cmd_t *next = batch->next;
        batch->next = NULL;
        reactor_handle_cmd(t, batch, now);
        batch = next;
    }
}

static int reactor_compute_timeout_ms(const ge_wg_tunnel_t *t, int64_t now) {
    int64_t soonest = now + 250; /* baseline WG timer cadence */
    if (t->wg.hs_active && t->wg.hs_retry_at_ms < soonest) {
        soonest = t->wg.hs_retry_at_ms;
    }
    for (const ge_tcp_conn_t *c = t->conns; c; c = c->next) {
        if (c->pending_cmd && c->connect_deadline_ms < soonest) soonest = c->connect_deadline_ms;
        if (c->delayed_ack_at_ms > 0 && c->delayed_ack_at_ms < soonest) soonest = c->delayed_ack_at_ms;
        if (c->rto_deadline_ms > 0 && c->rto_deadline_ms < soonest) soonest = c->rto_deadline_ms;
        if (c->persist_deadline_ms > 0 && c->persist_deadline_ms < soonest) soonest = c->persist_deadline_ms;
        if (c->linger_deadline_ms > 0 && c->linger_deadline_ms < soonest) soonest = c->linger_deadline_ms;
        if (c->state == TCP_TIME_WAIT && c->time_wait_deadline_ms < soonest) soonest = c->time_wait_deadline_ms;
    }
    for (const ge_dns_query_t *q = t->dns_queries; q; q = q->next) {
        if (q->next_retry_ms < soonest) soonest = q->next_retry_ms;
        if (q->deadline_ms < soonest) soonest = q->deadline_ms;
    }
    int64_t diff = soonest - now;
    if (diff < 1) return 1;
    if (diff > 250) return 250;
    return (int)diff;
}

static ge_tcp_conn_t *find_conn_by_id(ge_wg_tunnel_t *t, uint64_t id) {
    for (ge_tcp_conn_t *c = t->conns; c; c = c->next) {
        if (c->id == id) return c;
    }
    return NULL;
}

static void *reactor_thread_main(void *arg) {
    ge_wg_tunnel_t *t = (ge_wg_tunnel_t *)arg;
    uint8_t udp_buf[GE_MAX_PKT_BUF];
    struct epoll_event events[64];

    int64_t now = mono_ms();
    if (t->peer_has_endpoint) {
        t->wg.hs_attempt_started_ms = now;
        wg_send_handshake_init(t, now);
    }

    while (!atomic_load_explicit(&t->shutting_down, memory_order_acquire)) {
        now = mono_ms();
        reactor_drain_cmds(t, now);
        wg_tick_timers(t, now);
        tcp_tick_timers(t, now);
        dns_tick_timers(t, now);

        if (atomic_load_explicit(&t->shutting_down, memory_order_acquire)) break;

        int wait_ms = reactor_compute_timeout_ms(t, mono_ms());
        int nfds = epoll_wait(t->epoll_fd, events, 64, wait_ms);
        if (nfds < 0) {
            if (errno == EINTR) continue;
            break;
        }
        now = mono_ms();

        for (int i = 0; i < nfds; i++) {
            uint64_t tag = events[i].data.u64;
            if (tag == EPOLL_TAG_WAKE) {
                uint64_t v = 0;
                while (read(t->wake_fd, &v, sizeof(v)) > 0) {}
                reactor_drain_cmds(t, now);
            } else if (tag == EPOLL_TAG_UDP) {
                for (int batch = 0; batch < 128; batch++) {
                    struct sockaddr_storage src;
                    socklen_t src_len = sizeof(src);
                    ssize_t n = recvfrom(t->udp_fd, udp_buf, sizeof(udp_buf), MSG_DONTWAIT,
                                         (struct sockaddr *)&src, &src_len);
                    if (n <= 0) break;
                    wg_handle_udp_packet(t, udp_buf, (size_t)n, &src, src_len, now);
                }
            } else if (tag >= EPOLL_TAG_CONN_BASE) {
                ge_tcp_conn_t *c = find_conn_by_id(t, tag - EPOLL_TAG_CONN_BASE);
                if (c) {
                    tcp_drain_pair_to_tx(t, c, events[i].events, now);
                }
            }
        }
    }

    /* Clean up any remaining commands, DNS queries, and connections */
    pthread_mutex_lock(&t->cmd_mu);
    ge_cmd_t *rem_cmd = t->cmd_head;
    t->cmd_head = NULL;
    t->cmd_tail = NULL;
    pthread_mutex_unlock(&t->cmd_mu);
    while (rem_cmd) {
        ge_cmd_t *next = rem_cmd->next;
        cmd_complete_fd(rem_cmd, GE_WG_ERR_OTHER, "wgtunnel closed");
        rem_cmd = next;
    }
    while (t->dns_queries) {
        dns_destroy_query(t, t->dns_queries);
    }
    while (t->conns) {
        tcp_destroy_conn(t, t->conns);
    }
    for (size_t i = 0; i < WG_TX_QUEUE_CAP; i++) {
        free(t->wg.tx_queue[i].data);
        t->wg.tx_queue[i].data = NULL;
    }
    return NULL;
}

static int submit_cmd_and_wait(ge_wg_tunnel_t *t, ge_cmd_t *cmd, int64_t deadline_ms) {
    if (atomic_load_explicit(&t->shutting_down, memory_order_acquire)) {
        cmd_unref(cmd); /* drop reactor ref */
        return -1;
    }
    pthread_mutex_lock(&t->cmd_mu);
    if (t->cmd_tail) {
        t->cmd_tail->next = cmd;
        t->cmd_tail = cmd;
    } else {
        t->cmd_head = cmd;
        t->cmd_tail = cmd;
    }
    pthread_mutex_unlock(&t->cmd_mu);
    tunnel_wake(t);

    struct timespec ts;
    ts.tv_sec = (time_t)(deadline_ms / 1000LL);
    ts.tv_nsec = (long)((deadline_ms % 1000LL) * 1000000LL);

    pthread_mutex_lock(&cmd->mu);
    while (!cmd->done) {
        int rc = pthread_cond_timedwait(&cmd->cv, &cmd->mu, &ts);
        if (rc == ETIMEDOUT && !cmd->done) {
            cmd->cancelled = true;
            pthread_mutex_unlock(&cmd->mu);
            tunnel_wake(t);
            return GE_WG_ERR_TIMEOUT;
        }
    }
    pthread_mutex_unlock(&cmd->mu);
    return 0;
}

/* =========================================================================
 * Endpoint / CSV Parsing Helpers
 * ========================================================================= */

static int parse_and_resolve_endpoint(const uint8_t *ep, size_t ep_len,
                                      struct sockaddr_storage *out_addr,
                                      socklen_t *out_len,
                                      char *err_out, size_t err_cap) {
    while (ep_len > 0 && (*ep == ' ' || *ep == '\t' || *ep == '\r' || *ep == '\n')) {
        ep++; ep_len--;
    }
    while (ep_len > 0 && (ep[ep_len - 1] == ' ' || ep[ep_len - 1] == '\t' ||
                          ep[ep_len - 1] == '\r' || ep[ep_len - 1] == '\n')) {
        ep_len--;
    }
    if (ep_len == 0) return 1; /* empty endpoint (deferred) */
    if (ep_len >= 300) {
        snprintf(err_out, err_cap, "wgtunnel: endpoint too long");
        return -1;
    }
    char buf[320];
    memcpy(buf, ep, ep_len);
    buf[ep_len] = '\0';

    char host[260];
    char port_str[16];
    if (buf[0] == '[') {
        char *rb = strchr(buf, ']');
        if (!rb || rb[1] != ':' || rb[2] == '\0') {
            snprintf(err_out, err_cap, "wgtunnel: invalid IPv6 endpoint");
            return -1;
        }
        size_t hlen = (size_t)(rb - (buf + 1));
        if (hlen == 0 || hlen >= sizeof(host)) {
            snprintf(err_out, err_cap, "wgtunnel: invalid IPv6 endpoint host");
            return -1;
        }
        memcpy(host, buf + 1, hlen);
        host[hlen] = '\0';
        snprintf(port_str, sizeof(port_str), "%s", rb + 2);
    } else {
        char *colon = strrchr(buf, ':');
        if (!colon || colon == buf || colon[1] == '\0') {
            snprintf(err_out, err_cap, "wgtunnel: endpoint missing port");
            return -1;
        }
        size_t hlen = (size_t)(colon - buf);
        if (hlen >= sizeof(host)) {
            snprintf(err_out, err_cap, "wgtunnel: endpoint host too long");
            return -1;
        }
        memcpy(host, buf, hlen);
        host[hlen] = '\0';
        snprintf(port_str, sizeof(port_str), "%s", colon + 1);
    }

    char *endp = NULL;
    long port = strtol(port_str, &endp, 10);
    if (!endp || *endp != '\0' || port < 0 || port > 65535) {
        snprintf(err_out, err_cap, "wgtunnel: invalid endpoint port");
        return -1;
    }
    if (port == 0) return 1; /* port 0 treated as deferred */

    memset(out_addr, 0, sizeof(*out_addr));
    struct sockaddr_in *s4 = (struct sockaddr_in *)out_addr;
    if (inet_pton(AF_INET, host, &s4->sin_addr) == 1) {
        s4->sin_family = AF_INET;
        s4->sin_port = htons((uint16_t)port);
        *out_len = sizeof(struct sockaddr_in);
        return 0;
    }
    struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)out_addr;
    if (inet_pton(AF_INET6, host, &s6->sin6_addr) == 1) {
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons((uint16_t)port);
        *out_len = sizeof(struct sockaddr_in6);
        return 0;
    }

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_family = AF_UNSPEC;
    int gai = getaddrinfo(host, port_str, &hints, &res);
    if (gai != 0 || !res) {
        snprintf(err_out, err_cap, "wgtunnel: resolve endpoint failed");
        return -1;
    }
    /* Prefer IPv4 matching Rust resolve_endpoint */
    struct addrinfo *chosen = res;
    for (struct addrinfo *it = res; it; it = it->ai_next) {
        if (it->ai_family == AF_INET) {
            chosen = it;
            break;
        }
    }
    memcpy(out_addr, chosen->ai_addr, chosen->ai_addrlen);
    *out_len = chosen->ai_addrlen;
    freeaddrinfo(res);
    return 0;
}

static void parse_addresses_csv(const uint8_t *csv, size_t len, ge_wg_tunnel_t *t) {
    size_t i = 0;
    while (i < len) {
        while (i < len && (csv[i] == ',' || csv[i] == ' ' || csv[i] == '\t')) i++;
        size_t start = i;
        while (i < len && csv[i] != ',') i++;
        size_t tok_len = i - start;
        while (tok_len > 0 && (csv[start + tok_len - 1] == ' ' ||
                               csv[start + tok_len - 1] == '\t')) {
            tok_len--;
        }
        /* Strip optional /prefix */
        for (size_t k = 0; k < tok_len; k++) {
            if (csv[start + k] == '/') {
                tok_len = k;
                break;
            }
        }
        ge_ip_t ip;
        if (parse_ip_literal((const char *)(csv + start), tok_len, &ip)) {
            if (ip.family == 4 && !t->has_v4) {
                t->has_v4 = true;
                memcpy(t->local_v4, ip.addr, 4);
            } else if (ip.family == 6 && !t->has_v6) {
                t->has_v6 = true;
                memcpy(t->local_v6, ip.addr, 16);
            }
        }
    }
}

static void parse_dns_csv(const uint8_t *csv, size_t len, ge_wg_tunnel_t *t) {
    size_t i = 0;
    while (i < len && t->dns_server_count < DNS_MAX_SERVERS) {
        while (i < len && (csv[i] == ',' || csv[i] == ' ' || csv[i] == '\t')) i++;
        size_t start = i;
        while (i < len && csv[i] != ',') i++;
        size_t tok_len = i - start;
        while (tok_len > 0 && (csv[start + tok_len - 1] == ' ' ||
                               csv[start + tok_len - 1] == '\t')) {
            tok_len--;
        }
        /* Handle optional [ipv6]:port or ipv4:port or bare IP */
        const char *tok = (const char *)(csv + start);
        if (tok_len > 0 && tok[0] == '[') {
            const char *rb = (const char *)memchr(tok, ']', tok_len);
            if (rb) tok_len = (size_t)(rb - tok) + 1u;
        } else {
            /* Only strip :port if there is a single ':' (IPv4:port) */
            const char *c1 = (const char *)memchr(tok, ':', tok_len);
            if (c1) {
                const char *c2 = (const char *)memchr(c1 + 1, ':',
                                                      tok_len - (size_t)(c1 + 1 - tok));
                if (!c2) tok_len = (size_t)(c1 - tok);
            }
        }
        ge_ip_t ip;
        if (parse_ip_literal(tok, tok_len, &ip)) {
            t->dns_servers[t->dns_server_count++] = ip;
        }
    }

    if (len == 0 && t->dns_server_count == 0) {
        /* Default DNS servers when dns_csv is empty */
        if (t->has_v4 && t->dns_server_count < DNS_MAX_SERVERS) {
            ge_ip_t d4;
            if (parse_ip_literal("10.64.0.1", 9, &d4)) {
                t->dns_servers[t->dns_server_count++] = d4;
            }
        }
        if (t->has_v6 && t->dns_server_count < DNS_MAX_SERVERS) {
            ge_ip_t d6;
            if (parse_ip_literal("fc00:bbbb:bbbb:bb01::1", 22, &d6)) {
                t->dns_servers[t->dns_server_count++] = d6;
            }
        }
    }
}

static bool select_tunnel_ip(const ge_ip_t *addrs, size_t count,
                             bool has_v4, bool has_v6, ge_ip_t *out) {
    if (count == 0) return false;
    if (has_v4) {
        for (size_t i = 0; i < count; i++) {
            if (addrs[i].family == 4) { *out = addrs[i]; return true; }
        }
        if (has_v6) { *out = addrs[0]; return true; }
        return false;
    }
    if (has_v6) {
        for (size_t i = 0; i < count; i++) {
            if (addrs[i].family == 6) { *out = addrs[i]; return true; }
        }
    }
    return false;
}

/* =========================================================================
 * Public C API (`ge_wg_*`)
 * ========================================================================= */

int32_t ge_wg_validate_key_b64(const uint8_t *b64, size_t len) {
    uint8_t raw[32];
    int rc = decode_wg_key_b64(b64, len, raw, NULL);
    OPENSSL_cleanse(raw, sizeof(raw));
    return rc == 0 ? 0 : -1;
}

int32_t ge_wg_derive_pubkey_b64(
    const uint8_t *priv_b64, size_t priv_len,
    uint8_t *out_b64, size_t out_cap, size_t *out_len) {
    if (out_len) *out_len = 0;
    if (!out_b64 || out_cap < 44) return -1;
    uint8_t priv[32], pub[32];
    if (decode_wg_key_b64(priv_b64, priv_len, priv, NULL) != 0) {
        OPENSSL_cleanse(priv, sizeof(priv));
        return -1;
    }
    int rc = wg_x25519_pubkey(priv, pub);
    OPENSSL_cleanse(priv, sizeof(priv));
    if (rc != 0) return -1;
    size_t n = encode_wg_key_b64(pub, out_b64);
    if (out_len) *out_len = n;
    return 0;
}

int32_t ge_wg_generate_keypair_b64(
    uint8_t *priv_out, size_t priv_cap, size_t *priv_len,
    uint8_t *pub_out, size_t pub_cap, size_t *pub_len) {
    if (priv_len) *priv_len = 0;
    if (pub_len) *pub_len = 0;
    if (!priv_out || priv_cap < 44 || !pub_out || pub_cap < 44) return -1;
    uint8_t priv[32], pub[32];
    if (wg_x25519_keygen(priv, pub) != 0) {
        OPENSSL_cleanse(priv, sizeof(priv));
        return -1;
    }
    size_t pn = encode_wg_key_b64(priv, priv_out);
    size_t un = encode_wg_key_b64(pub, pub_out);
    OPENSSL_cleanse(priv, sizeof(priv));
    if (priv_len) *priv_len = pn;
    if (pub_len) *pub_len = un;
    return 0;
}

void *ge_wg_tunnel_open(
    const uint8_t *priv_b64, size_t priv_len,
    const uint8_t *peer_pub_b64, size_t peer_pub_len,
    const uint8_t *psk_b64, size_t psk_len,
    const uint8_t *endpoint, size_t ep_len,
    const uint8_t *addresses_csv, size_t addr_len,
    const uint8_t *dns_csv, size_t dns_len,
    uint16_t mtu, uint16_t keepalive_secs, uint16_t local_port,
    uint8_t *err_buf, size_t err_cap, size_t *err_len_out) {
    ensure_ossl_init();
    if (err_len_out) *err_len_out = 0;

    ge_wg_tunnel_t *t = (ge_wg_tunnel_t *)calloc(1, sizeof(*t));
    if (!t) {
        write_err(err_buf, err_cap, err_len_out, "wgtunnel: out of memory");
        return NULL;
    }
    t->udp_fd = -1;
    t->epoll_fd = -1;
    t->wake_fd = -1;
    atomic_init(&t->refs, 1);
    pthread_mutex_init(&t->cmd_mu, NULL);

    const char *key_err = NULL;
    if (decode_wg_key_b64(priv_b64, priv_len, t->wg.local_priv, &key_err) != 0) {
        write_err(err_buf, err_cap, err_len_out, key_err ? key_err : "wgtunnel: invalid private key");
        goto fail;
    }
    if (wg_x25519_pubkey(t->wg.local_priv, t->wg.local_pub) != 0) {
        write_err(err_buf, err_cap, err_len_out, "wgtunnel: derive local pubkey failed");
        goto fail;
    }
    if (decode_wg_key_b64(peer_pub_b64, peer_pub_len, t->wg.peer_pub, &key_err) != 0) {
        write_err(err_buf, err_cap, err_len_out, key_err ? key_err : "wgtunnel: invalid peer public key");
        goto fail;
    }
    if (psk_b64 && psk_len > 0) {
        if (decode_wg_key_b64(psk_b64, psk_len, t->wg.psk, &key_err) != 0) {
            write_err(err_buf, err_cap, err_len_out, key_err ? key_err : "wgtunnel: invalid preshared key");
            goto fail;
        }
    }
    if (wg_x25519_dh(t->wg.local_priv, t->wg.peer_pub, t->wg.static_static) != 0) {
        write_err(err_buf, err_cap, err_len_out, "wgtunnel: static-static DH failed");
        goto fail;
    }

    static const uint8_t label_mac1[8] = {'m','a','c','1','-','-','-','-'};
    static const uint8_t label_cookie[8] = {'c','o','o','k','i','e','-','-'};
    if (wg_hash2(label_mac1, 8, t->wg.peer_pub, 32, t->wg.peer_mac1_key) != 0 ||
        wg_hash2(label_mac1, 8, t->wg.local_pub, 32, t->wg.local_mac1_key) != 0 ||
        wg_hash2(label_cookie, 8, t->wg.peer_pub, 32, t->wg.peer_cookie_key) != 0) {
        write_err(err_buf, err_cap, err_len_out, "wgtunnel: crypto init failed");
        goto fail;
    }

    parse_addresses_csv(addresses_csv, addr_len, t);
    if (!t->has_v4 && !t->has_v6) {
        write_err(err_buf, err_cap, err_len_out, "wgtunnel: no valid tunnel address configured");
        goto fail;
    }
    parse_dns_csv(dns_csv, dns_len, t);

    t->mtu = (mtu == 0) ? GE_DEFAULT_MTU : mtu;
    if (t->mtu < GE_MIN_MTU) t->mtu = GE_MIN_MTU;
    t->wg.keepalive_secs = keepalive_secs;
    t->next_ephemeral_port = (uint16_t)(TCP_EPHEMERAL_START + (rand_u32() % 16000u));

    char ep_err[128] = {0};
    int ep_rc = parse_and_resolve_endpoint(endpoint, ep_len, &t->peer_addr,
                                           &t->peer_addr_len, ep_err, sizeof(ep_err));
    if (ep_rc < 0) {
        write_err(err_buf, err_cap, err_len_out, ep_err);
        goto fail;
    }
    t->peer_has_endpoint = (ep_rc == 0);

    int family = (t->peer_has_endpoint && t->peer_addr.ss_family == AF_INET6)
                     ? AF_INET6
                     : AF_INET;
    t->udp_family = family;
    t->udp_fd = socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (t->udp_fd < 0) {
        write_err(err_buf, err_cap, err_len_out, "wgtunnel: UDP socket creation failed");
        goto fail;
    }
    int buf_sz = WG_UDP_BUF_BYTES;
    setsockopt(t->udp_fd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
    setsockopt(t->udp_fd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));

    if (family == AF_INET) {
        struct sockaddr_in bind4;
        memset(&bind4, 0, sizeof(bind4));
        bind4.sin_family = AF_INET;
        bind4.sin_addr.s_addr = htonl(INADDR_ANY);
        bind4.sin_port = htons(local_port);
        if (bind(t->udp_fd, (struct sockaddr *)&bind4, sizeof(bind4)) != 0) {
            write_err(err_buf, err_cap, err_len_out, "wgtunnel: UDP bind IPv4 failed");
            goto fail;
        }
        socklen_t blen = sizeof(bind4);
        if (getsockname(t->udp_fd, (struct sockaddr *)&bind4, &blen) == 0) {
            t->bound_local_port = ntohs(bind4.sin_port);
        }
    } else {
        int v6only = 0;
        setsockopt(t->udp_fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
        struct sockaddr_in6 bind6;
        memset(&bind6, 0, sizeof(bind6));
        bind6.sin6_family = AF_INET6;
        bind6.sin6_addr = in6addr_any;
        bind6.sin6_port = htons(local_port);
        if (bind(t->udp_fd, (struct sockaddr *)&bind6, sizeof(bind6)) != 0) {
            write_err(err_buf, err_cap, err_len_out, "wgtunnel: UDP bind IPv6 failed");
            goto fail;
        }
        socklen_t blen = sizeof(bind6);
        if (getsockname(t->udp_fd, (struct sockaddr *)&bind6, &blen) == 0) {
            t->bound_local_port = ntohs(bind6.sin6_port);
        }
    }

    if (dns_cache_init(&t->dns_cache, DNS_CACHE_MAX_ENTRIES) != 0) {
        write_err(err_buf, err_cap, err_len_out, "wgtunnel: DNS cache alloc failed");
        goto fail;
    }

    t->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    t->wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (t->epoll_fd < 0 || t->wake_fd < 0) {
        write_err(err_buf, err_cap, err_len_out, "wgtunnel: epoll/eventfd failed");
        goto fail;
    }

    struct epoll_event ee;
    memset(&ee, 0, sizeof(ee));
    ee.events = EPOLLIN;
    ee.data.u64 = EPOLL_TAG_UDP;
    if (epoll_ctl(t->epoll_fd, EPOLL_CTL_ADD, t->udp_fd, &ee) != 0) {
        write_err(err_buf, err_cap, err_len_out, "wgtunnel: epoll add UDP failed");
        goto fail;
    }
    ee.events = EPOLLIN;
    ee.data.u64 = EPOLL_TAG_WAKE;
    if (epoll_ctl(t->epoll_fd, EPOLL_CTL_ADD, t->wake_fd, &ee) != 0) {
        write_err(err_buf, err_cap, err_len_out, "wgtunnel: epoll add wake failed");
        goto fail;
    }

    if (pthread_create(&t->thread, NULL, reactor_thread_main, t) != 0) {
        write_err(err_buf, err_cap, err_len_out, "wgtunnel: reactor thread spawn failed");
        goto fail;
    }
    t->thread_started = true;
    return (void *)t;

fail:
    if (t->wake_fd >= 0) close(t->wake_fd);
    if (t->epoll_fd >= 0) close(t->epoll_fd);
    if (t->udp_fd >= 0) close(t->udp_fd);
    if (t->dns_cache.entries) dns_cache_destroy(&t->dns_cache);
    pthread_mutex_destroy(&t->cmd_mu);
    OPENSSL_cleanse(&t->wg, sizeof(t->wg));
    free(t);
    return NULL;
}

void ge_wg_tunnel_retain(void *handle) {
    if (!handle) return;
    ge_wg_tunnel_t *t = (ge_wg_tunnel_t *)handle;
    atomic_fetch_add_explicit(&t->refs, 1, memory_order_relaxed);
}

void ge_wg_tunnel_release(void *handle) {
    if (!handle) return;
    ge_wg_tunnel_t *t = (ge_wg_tunnel_t *)handle;
    if (atomic_fetch_sub_explicit(&t->refs, 1, memory_order_acq_rel) == 1) {
        atomic_store_explicit(&t->shutting_down, 1, memory_order_release);
        tunnel_wake(t);
        if (t->thread_started) {
            pthread_join(t->thread, NULL);
            t->thread_started = false;
        }
        if (t->wake_fd >= 0) close(t->wake_fd);
        if (t->epoll_fd >= 0) close(t->epoll_fd);
        if (t->udp_fd >= 0) close(t->udp_fd);
        dns_cache_destroy(&t->dns_cache);
        pthread_mutex_destroy(&t->cmd_mu);
        OPENSSL_cleanse(&t->wg, sizeof(t->wg));
        free(t);
    }
}

void ge_wg_tunnel_close(void *handle) {
    if (!handle) return;
    ge_wg_tunnel_t *t = (ge_wg_tunnel_t *)handle;
    atomic_store_explicit(&t->shutting_down, 1, memory_order_release);
    tunnel_wake(t);
    ge_wg_tunnel_release(handle);
}

int32_t ge_wg_tunnel_local_port(void *handle) {
    if (!handle) return -1;
    ge_wg_tunnel_t *t = (ge_wg_tunnel_t *)handle;
    return (int32_t)t->bound_local_port;
}

int32_t ge_wg_tunnel_set_peer_endpoint(void *handle, const uint8_t *ep, size_t ep_len) {
    if (!handle || !ep || ep_len == 0) return -1;
    ge_wg_tunnel_t *t = (ge_wg_tunnel_t *)handle;
    struct sockaddr_storage ss;
    socklen_t slen = 0;
    char err_tmp[128] = {0};
    int rc = parse_and_resolve_endpoint(ep, ep_len, &ss, &slen, err_tmp, sizeof(err_tmp));
    if (rc != 0) return -1;

    /* Convert IPv4 endpoint to IPv4-mapped IPv6 if socket is AF_INET6 */
    if (t->udp_family == AF_INET6 && ss.ss_family == AF_INET) {
        struct sockaddr_in s4;
        memcpy(&s4, &ss, sizeof(s4));
        struct sockaddr_in6 s6;
        memset(&s6, 0, sizeof(s6));
        s6.sin6_family = AF_INET6;
        s6.sin6_port = s4.sin_port;
        s6.sin6_addr.s6_addr[10] = 0xffu;
        s6.sin6_addr.s6_addr[11] = 0xffu;
        memcpy(&s6.sin6_addr.s6_addr[12], &s4.sin_addr, 4);
        memcpy(&ss, &s6, sizeof(s6));
        slen = sizeof(s6);
    } else if (t->udp_family == AF_INET && ss.ss_family == AF_INET6) {
        return -1;
    }

    ge_cmd_t *cmd = cmd_alloc(CMD_SET_ENDPOINT);
    if (!cmd) return -1;
    memcpy(&cmd->ep_addr, &ss, slen);
    cmd->ep_len = slen;
    int64_t deadline = mono_ms() + 5000LL;
    int wrc = submit_cmd_and_wait(t, cmd, deadline);
    int32_t res = (wrc == 0) ? cmd->result_code : -1;
    cmd_unref(cmd);
    return res;
}

int32_t ge_wg_dial_tcp_measured(
    void *handle,
    const uint8_t *host, size_t host_len,
    uint16_t port,
    int64_t timeout_ms,
    int64_t dns_ttl_ms,
    uint64_t *tcp_rtt_ns_out,
    uint8_t *err_buf, size_t err_cap, size_t *err_len_out) {
    if (tcp_rtt_ns_out) *tcp_rtt_ns_out = 0;
    if (err_len_out) *err_len_out = 0;
    if (!handle || !host || host_len == 0 || port == 0) {
        write_err(err_buf, err_cap, err_len_out, "wgtunnel: invalid dial arguments");
        return GE_WG_ERR_OTHER;
    }
    if (timeout_ms == 0) {
        write_err(err_buf, err_cap, err_len_out, "wgtunnel: TCP dial timed out");
        return GE_WG_ERR_TIMEOUT;
    }
    if (timeout_ms < 0) timeout_ms = 30000LL;

    ge_wg_tunnel_t *t = (ge_wg_tunnel_t *)handle;
    int64_t deadline_ms = mono_ms() + timeout_ms;

    /* Strip optional brackets [::1] */
    const uint8_t *clean = host;
    size_t clean_len = host_len;
    while (clean_len > 0 && clean[0] == '[') { clean++; clean_len--; }
    while (clean_len > 0 && clean[clean_len - 1] == ']') { clean_len--; }

    ge_ip_t target_ip;
    bool from_cache = false;
    char norm_host[DNS_MAX_NAME_LEN + 1];
    norm_host[0] = '\0';

    if (!parse_ip_literal((const char *)clean, clean_len, &target_ip)) {
        if (clean_len == 0 || clean_len > DNS_MAX_NAME_LEN) {
            write_err(err_buf, err_cap, err_len_out, "wgtunnel: invalid hostname");
            return GE_WG_ERR_DNS;
        }
        normalize_dns_name(clean, clean_len, norm_host);
        ge_ip_t resolved[DNS_MAX_RESULTS];
        size_t resolved_n = dns_cache_get(&t->dns_cache, norm_host, resolved);
        if (resolved_n > 0) {
            from_cache = true;
        } else {
            if (mono_ms() >= deadline_ms) {
                write_err(err_buf, err_cap, err_len_out, "in-tunnel DNS timed out");
                return GE_WG_ERR_TIMEOUT;
            }
            ge_cmd_t *dcmd = cmd_alloc(CMD_RESOLVE_DNS);
            if (!dcmd) {
                write_err(err_buf, err_cap, err_len_out, "wgtunnel: out of memory");
                return GE_WG_ERR_OTHER;
            }
            snprintf(dcmd->dns_name, sizeof(dcmd->dns_name), "%s", norm_host);
            dcmd->deadline_ms = deadline_ms;
            int wrc = submit_cmd_and_wait(t, dcmd, deadline_ms);
            if (wrc == GE_WG_ERR_TIMEOUT) {
                cmd_unref(dcmd);
                write_err(err_buf, err_cap, err_len_out, "in-tunnel DNS timed out");
                return GE_WG_ERR_TIMEOUT;
            }
            if (wrc != 0 || dcmd->result_code != 0 || dcmd->dns_addr_count == 0) {
                int32_t rc = (wrc != 0) ? GE_WG_ERR_OTHER : dcmd->result_code;
                write_err(err_buf, err_cap, err_len_out,
                          dcmd->err_msg[0] ? dcmd->err_msg : "in-tunnel DNS lookup failed");
                cmd_unref(dcmd);
                return rc;
            }
            resolved_n = dcmd->dns_addr_count;
            memcpy(resolved, dcmd->dns_addrs, resolved_n * sizeof(ge_ip_t));
            cmd_unref(dcmd);

            int64_t eff_ttl = (dns_ttl_ms > 0) ? dns_ttl_ms : DNS_DEFAULT_TTL_MS;
            dns_cache_insert(&t->dns_cache, norm_host, resolved, resolved_n, eff_ttl);
        }

        if (!select_tunnel_ip(resolved, resolved_n, t->has_v4, t->has_v6, &target_ip)) {
            write_err(err_buf, err_cap, err_len_out,
                      "in-tunnel DNS returned no usable address");
            return GE_WG_ERR_DNS;
        }
    }

    if (mono_ms() >= deadline_ms) {
        write_err(err_buf, err_cap, err_len_out, "wgtunnel TCP dial timed out");
        return GE_WG_ERR_TIMEOUT;
    }

    /* Strictly measure pure TCP SYN -> ESTABLISHED RTT, excluding DNS resolution */
    uint64_t tcp_start_ns = mono_ns();
    ge_cmd_t *cmd = cmd_alloc(CMD_DIAL_TCP);
    if (!cmd) {
        write_err(err_buf, err_cap, err_len_out, "wgtunnel: out of memory");
        return GE_WG_ERR_OTHER;
    }
    cmd->remote_ip = target_ip;
    cmd->port = port;
    cmd->deadline_ms = deadline_ms;

    int wrc = submit_cmd_and_wait(t, cmd, deadline_ms);
    uint64_t tcp_end_ns = mono_ns();
    uint64_t tcp_rtt_ns = (tcp_end_ns > tcp_start_ns) ? (tcp_end_ns - tcp_start_ns) : 1ULL;

    int32_t res = (wrc == GE_WG_ERR_TIMEOUT) ? GE_WG_ERR_TIMEOUT
                  : (wrc != 0 ? GE_WG_ERR_OTHER : cmd->result_code);
    if (res >= 0) {
        if (tcp_rtt_ns_out) *tcp_rtt_ns_out = tcp_rtt_ns;
        cmd_unref(cmd);
        return res;
    }

    /* Commit 17bafda parity: immediately evict cached DNS entry if TCP connect fails */
    if (from_cache && norm_host[0] != '\0') {
        dns_cache_invalidate(&t->dns_cache, norm_host);
    }

    if (res == GE_WG_ERR_TIMEOUT) {
        write_err(err_buf, err_cap, err_len_out, "wgtunnel TCP dial timed out");
    } else {
        write_err(err_buf, err_cap, err_len_out,
                  cmd->err_msg[0] ? cmd->err_msg : "wgtunnel TCP dial failed");
    }
    cmd_unref(cmd);
    return res;
}

int32_t ge_wg_listen_tcp_once(
    void *handle,
    uint16_t port,
    int64_t timeout_ms,
    uint8_t *err_buf, size_t err_cap, size_t *err_len_out) {
    if (err_len_out) *err_len_out = 0;
    if (!handle || port == 0) {
        write_err(err_buf, err_cap, err_len_out, "wgtunnel: invalid listen arguments");
        return GE_WG_ERR_OTHER;
    }
    if (timeout_ms == 0) {
        write_err(err_buf, err_cap, err_len_out, "wgtunnel TCP accept timed out");
        return GE_WG_ERR_TIMEOUT;
    }
    if (timeout_ms < 0) timeout_ms = 30000LL;

    ge_wg_tunnel_t *t = (ge_wg_tunnel_t *)handle;
    int64_t deadline_ms = mono_ms() + timeout_ms;

    ge_cmd_t *cmd = cmd_alloc(CMD_LISTEN_TCP);
    if (!cmd) {
        write_err(err_buf, err_cap, err_len_out, "wgtunnel: out of memory");
        return GE_WG_ERR_OTHER;
    }
    cmd->port = port;
    cmd->deadline_ms = deadline_ms;

    int wrc = submit_cmd_and_wait(t, cmd, deadline_ms);
    int32_t res = (wrc == GE_WG_ERR_TIMEOUT) ? GE_WG_ERR_TIMEOUT
                  : (wrc != 0 ? GE_WG_ERR_OTHER : cmd->result_code);
    if (res < 0) {
        if (res == GE_WG_ERR_TIMEOUT) {
            write_err(err_buf, err_cap, err_len_out, "wgtunnel TCP accept timed out");
        } else {
            write_err(err_buf, err_cap, err_len_out,
                      cmd->err_msg[0] ? cmd->err_msg : "wgtunnel TCP accept failed");
        }
    }
    cmd_unref(cmd);
    return res;
}

void ge_wg_tunnel_stats(
    void *handle,
    uint64_t *bytes_sent,
    uint64_t *bytes_received,
    uint64_t *active_conns) {
    if (!handle) {
        if (bytes_sent) *bytes_sent = 0;
        if (bytes_received) *bytes_received = 0;
        if (active_conns) *active_conns = 0;
        return;
    }
    ge_wg_tunnel_t *t = (ge_wg_tunnel_t *)handle;
    if (bytes_sent) {
        *bytes_sent = atomic_load_explicit(&t->bytes_sent, memory_order_relaxed);
    }
    if (bytes_received) {
        *bytes_received = atomic_load_explicit(&t->bytes_received, memory_order_relaxed);
    }
    if (active_conns) {
        *active_conns = atomic_load_explicit(&t->active_conns, memory_order_relaxed);
    }
}

int32_t ge_wg_tunnel_handshake_ready(void *handle) {
    if (!handle) return 0;
    ge_wg_tunnel_t *t = (ge_wg_tunnel_t *)handle;
    return atomic_load_explicit(&t->handshake_ready, memory_order_acquire);
}
