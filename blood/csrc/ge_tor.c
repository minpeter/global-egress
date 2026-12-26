/*
 * ge_tor.c - Production C11 Embedded Tor Client for global-egress.
 *
 * Zero external `tor` binary or sidecar. Uses OpenSSL 3.x + zlib + POSIX
 * sockets/pthreads to speak Tor Directory HTTP, OR protocol v4/v5 over TLS
 * with strict in-band CERTS verification, 3-hop ntor onion circuits,
 * stream multiplexing with authenticated SENDME v1, sticky sessions, and
 * bundled GeoIP exit country filtering.
 */

#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include "ge_tor.h"
#include "ge_tor_geoip.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/decoder.h>
#include <openssl/encoder.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <zlib.h>

/* =========================================================================
 * Constants & Tor Protocol Definitions
 * ========================================================================= */

#define GE_TOR_CELL_PAYLOAD_LEN     509u
#define GE_TOR_FIXED_CELL_LEN       514u /* 4-byte circID + 1-byte cmd + 509 */
#define GE_TOR_RELAY_HDR_LEN        11u
#define GE_TOR_RELAY_DATA_MAX       498u /* 509 - 11 */

#define GE_TOR_CMD_PADDING          0u
#define GE_TOR_CMD_RELAY            3u
#define GE_TOR_CMD_DESTROY          4u
#define GE_TOR_CMD_VERSIONS         7u
#define GE_TOR_CMD_NETINFO          8u
#define GE_TOR_CMD_RELAY_EARLY      9u
#define GE_TOR_CMD_CREATE2          10u
#define GE_TOR_CMD_CREATED2         11u
#define GE_TOR_CMD_PADDING_NEG      12u
#define GE_TOR_CMD_VPADDING         128u
#define GE_TOR_CMD_CERTS            129u
#define GE_TOR_CMD_AUTH_CHALLENGE   130u

#define GE_TOR_RELAY_BEGIN          1u
#define GE_TOR_RELAY_DATA           2u
#define GE_TOR_RELAY_END            3u
#define GE_TOR_RELAY_CONNECTED      4u
#define GE_TOR_RELAY_SENDME         5u
#define GE_TOR_RELAY_EXTEND2        14u
#define GE_TOR_RELAY_EXTENDED2      15u

#define GE_TOR_END_REASON_CONNECTREFUSED 3u
#define GE_TOR_END_REASON_EXITPOLICY     4u
#define GE_TOR_END_REASON_DONE           6u
#define GE_TOR_END_REASON_TIMEOUT        7u

#define GE_TOR_CIRC_WINDOW_INIT     1000
#define GE_TOR_CIRC_SENDME_INC      100
#define GE_TOR_STREAM_WINDOW_INIT   500
#define GE_TOR_STREAM_SENDME_INC    50

#define GE_TOR_MAX_CONSENSUS_BYTES  (16u * 1024u * 1024u)
#define GE_TOR_MAX_MICRODESC_BYTES  (4u * 1024u * 1024u)
#define GE_TOR_MAX_AUTHCERT_BYTES   (512u * 1024u)
#define GE_TOR_MAX_VAR_CELL_LEN     (64u * 1024u)

#define GE_TOR_MAX_SESSIONS         1024u
#define GE_TOR_MAX_STREAMS_PER_CIRC 64u
#define GE_TOR_STREAM_OUTBUF_SOFT   (256u * 1024u)
#define GE_TOR_STREAM_OUTBUF_LOW    (128u * 1024u)

/* Relay flags bitmask */
#define RF_RUNNING   (1u << 0)
#define RF_VALID     (1u << 1)
#define RF_FAST      (1u << 2)
#define RF_STABLE    (1u << 3)
#define RF_GUARD     (1u << 4)
#define RF_EXIT      (1u << 5)
#define RF_BADEXIT   (1u << 6)
#define RF_V2DIR     (1u << 7)

/* Official 9 Tor Directory Authorities (from tor-dircommon 0.49.0 authority.rs) */
typedef struct {
    const char *name;
    const char *ipv4;
    uint16_t dirport;
    uint16_t orport;
    const char *v3ident_hex;
} ge_tor_dirauth_t;

static const ge_tor_dirauth_t GE_TOR_DIRAUTHS[9] = {
    { "dannenberg", "193.23.244.244", 80,   443,  "0232AF901C31A04EE9848595AF9BB7620D4C5B2E" },
    { "dizum",      "45.66.35.11",    80,   443,  "E8A9C45EDE6D711294FADF8E7951F4DE6CA56B58" },
    { "faravahar",  "216.218.219.41", 80,   443,  "70849B868D606BAECFB6128C5E3D782029AA394F" },
    { "gabelmoo",   "131.188.40.189", 80,   443,  "ED03BB616EB2F60BEC80151114BB25CEF515B226" },
    { "longclaw",   "199.58.81.140",  80,   443,  "23D15D965BC35114467363C165C4F724B64B4F66" },
    { "maatuska",   "91.223.231.13",  443,  80,   "49015F787433103580E3B66A1707A00E60F2D15B" },
    { "moria1",     "128.31.0.39",    9231, 9201, "F533C81CEF0BC0267857C99B2F471ADF249FA232" },
    { "sekhmet",    "204.13.164.118", 80,   443,  "E30CF7B3DFA63FBDC5FC9E46EC75C543AB6D7403" },
    { "tor26",      "217.196.147.77", 80,   443,  "2F3DF9CA0E5D36F2685A2DA67184EB8DCB8CBA8C" },
};

#define GE_TOR_NUM_DIRAUTHS 9u

/* =========================================================================
 * Data Structures
 * ========================================================================= */

typedef struct {
    uint16_t lo;
    uint16_t hi;
} ge_port_range_t;

typedef struct {
    bool is_accept; /* true = accept listed ports, false = reject listed ports */
    bool has_policy;
    ge_port_range_t *ranges;
    size_t count;
} ge_exit_policy_t;

typedef struct {
    char nick[32];
    uint8_t rsa_id[20];
    uint8_t md_digest[32];
    bool has_md_digest;
    uint32_t ipv4_host; /* host byte order */
    uint16_t orport;
    uint16_t dirport;
    uint32_t flags;
    uint64_t bandwidth;
    char country[3]; /* 2-char lowercase or "" if unknown */

    /* Populated from microdescriptor */
    bool has_microdesc;
    uint8_t ntor_key[32];
    bool has_ntor;
    uint8_t ed25519_id[32];
    bool has_ed25519;
    ge_exit_policy_t policy;
} ge_tor_relay_t;

typedef struct {
    int auth_idx;
    uint8_t signing_key_digest[20];
    EVP_PKEY *signing_key;
    int64_t expires_utc;
} ge_tor_auth_cert_t;

typedef struct {
    EVP_CIPHER_CTX *fwd_cipher;
    EVP_CIPHER_CTX *bwd_cipher;
    EVP_MD_CTX *fwd_digest;
    EVP_MD_CTX *bwd_digest;
} ge_tor_hop_t;

typedef enum {
    STREAM_UNUSED = 0,
    STREAM_PENDING_BEGIN,
    STREAM_CONNECTING,
    STREAM_OPEN,
    STREAM_CLOSING,
    STREAM_CLOSED
} ge_stream_state_t;

typedef struct {
    ge_stream_state_t state;
    uint16_t stream_id;
    int local_fd;
    char target_host[256];
    uint16_t target_port;

    int connect_result; /* 0 = pending, 1 = ok, <0 = GE_TOR_ERR_* */
    char connect_err[128];
    pthread_cond_t connect_cond;

    int send_window;
    int recv_since_sendme;
    int pending_stream_sendmes;

    uint8_t *out_buf;
    size_t out_off;
    size_t out_len;
    size_t out_cap;
    bool eof_from_tor;
} ge_tor_stream_t;

typedef struct ge_tor_circuit {
    uint32_t circ_id;
    int link_proto; /* 4 or 5 */
    int sock_fd;
    SSL_CTX *ssl_ctx;
    SSL *ssl;
    ge_tor_hop_t hops[3];
    int num_hops;

    int wake_pipe[2];
    pthread_mutex_t mu;
    pthread_t thread;
    bool thread_started;

    bool alive;
    bool stopping;
    bool ephemeral; /* auto-stop when active_streams drops to 0 after first stream */
    bool had_stream;
    bool joined;
    uint32_t inflight_dials; /* protected by client->mu; prevents reaping while dialing */

    uint16_t next_stream_id;
    int circ_send_window;
    int circ_recv_since_sendme;

    /* Outbound TLS cell buffer (owned exclusively by reactor thread once started) */
    uint8_t *tls_out;
    size_t tls_out_off;
    size_t tls_out_len;
    size_t tls_out_cap;

    /* Inbound TLS cell assembly (owned exclusively by reactor thread) */
    uint8_t in_hdr[7];
    size_t in_hdr_pos;
    size_t in_hdr_need;
    uint8_t *in_body;
    size_t in_body_pos;
    size_t in_body_need;
    size_t in_body_cap;
    uint8_t in_cmd;
    uint32_t in_circ_id;

    ge_tor_stream_t streams[GE_TOR_MAX_STREAMS_PER_CIRC];
    size_t active_streams;

    struct ge_tor_circuit *next_ephemeral;
} ge_tor_circuit_t;

typedef struct {
    char *session_key;
    char exit_country[3];
    uint64_t last_used_seq;
    ge_tor_circuit_t *circ;
} ge_tor_session_entry_t;

typedef struct {
    char *state_dir;
    char *cache_dir;

    pthread_mutex_t mu;
    ge_tor_relay_t *relays;
    size_t num_relays;
    int64_t valid_after;
    int64_t fresh_until;
    int64_t valid_until;

    /* Hash table mapping md_digest -> relay index (open addressing) */
    size_t *md_ht;
    size_t md_ht_cap;

    ge_tor_session_entry_t *sessions;
    size_t num_sessions;
    size_t cap_sessions;
    uint64_t lru_seq;

    ge_tor_circuit_t *ephemeral_head;
    _Atomic int32_t refs;
    _Atomic int32_t closing;
} ge_tor_client_t;

/* =========================================================================
 * Utility Helpers
 * ========================================================================= */

static void set_err(uint8_t *err_buf, size_t err_cap, size_t *err_len_out,
                    const char *fmt, ...) {
    char tmp[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0) {
        n = 0;
    }
    size_t len = (size_t)n;
    if (len >= sizeof(tmp)) {
        len = sizeof(tmp) - 1u;
    }
    if (err_buf && err_cap > 0u) {
        size_t copy = len < err_cap ? len : err_cap;
        memcpy(err_buf, tmp, copy);
        if (err_len_out) {
            *err_len_out = copy;
        }
    } else if (err_len_out) {
        *err_len_out = 0u;
    }
}

static int64_t now_mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static int64_t now_wall_sec(void) {
    return (int64_t)time(NULL);
}

static uint32_t rand_u32(void) {
    uint32_t v = 0;
    if (RAND_bytes((unsigned char *)&v, (int)sizeof(v)) != 1) {
        v = (uint32_t)rand() ^ ((uint32_t)now_mono_ms() << 13);
    }
    return v;
}

static uint64_t rand_u64(void) {
    uint64_t v = 0;
    if (RAND_bytes((unsigned char *)&v, (int)sizeof(v)) != 1) {
        v = ((uint64_t)rand_u32() << 32) | (uint64_t)rand_u32();
    }
    return v;
}

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static void write_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool hex_decode(const char *hex, size_t hex_len, uint8_t *out, size_t out_len) {
    if (hex_len != out_len * 2u) {
        return false;
    }
    for (size_t i = 0; i < out_len; ++i) {
        int hi = hex_val(hex[i * 2u]);
        int lo = hex_val(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static int b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a' + 26);
    if (c >= '0' && c <= '9') return (int)(c - '0' + 52);
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

/* Decodes standard base64 with optional padding, ignoring ASCII whitespace if skip_ws. */
static ssize_t b64_decode_flex(const char *src, size_t src_len,
                               uint8_t *out, size_t out_cap, bool skip_ws) {
    uint32_t acc = 0;
    int bits = 0;
    size_t out_pos = 0;
    bool seen_pad = false;

    for (size_t i = 0; i < src_len; ++i) {
        unsigned char c = (unsigned char)src[i];
        if (skip_ws && (c == '\r' || c == '\n' || c == ' ' || c == '\t')) {
            continue;
        }
        if (c == '=') {
            seen_pad = true;
            continue;
        }
        if (seen_pad) {
            return -1;
        }
        int v = b64_val(c);
        if (v < 0) {
            return -1;
        }
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (out_pos >= out_cap) {
                return -1;
            }
            out[out_pos++] = (uint8_t)((acc >> bits) & 0xFFu);
        }
    }
    return (ssize_t)out_pos;
}

static size_t b64_encode_unpadded(const uint8_t *src, size_t src_len, char *out) {
    static const char tbl[65] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    size_t i = 0;
    while (i + 3u <= src_len) {
        uint32_t v = ((uint32_t)src[i] << 16) | ((uint32_t)src[i + 1u] << 8) | src[i + 2u];
        out[o++] = tbl[(v >> 18) & 63u];
        out[o++] = tbl[(v >> 12) & 63u];
        out[o++] = tbl[(v >> 6) & 63u];
        out[o++] = tbl[v & 63u];
        i += 3u;
    }
    if (i < src_len) {
        uint32_t v = (uint32_t)src[i] << 16;
        if (i + 1u < src_len) {
            v |= (uint32_t)src[i + 1u] << 8;
        }
        out[o++] = tbl[(v >> 18) & 63u];
        out[o++] = tbl[(v >> 12) & 63u];
        if (i + 1u < src_len) {
            out[o++] = tbl[(v >> 6) & 63u];
        }
    }
    out[o] = '\0';
    return o;
}

/* Parses "YYYY-MM-DD HH:MM:SS" in UTC to Unix timestamp. */
static bool parse_tor_utc(const char *s, int64_t *out_sec) {
    int y = 0, mo = 0, d = 0, h = 0, mi = 0, se = 0;
    if (sscanf(s, "%4d-%2d-%2d %2d:%2d:%2d", &y, &mo, &d, &h, &mi, &se) != 6) {
        return false;
    }
    struct tm tm_val;
    memset(&tm_val, 0, sizeof(tm_val));
    tm_val.tm_year = y - 1900;
    tm_val.tm_mon = mo - 1;
    tm_val.tm_mday = d;
    tm_val.tm_hour = h;
    tm_val.tm_min = mi;
    tm_val.tm_sec = se;
    time_t t = timegm(&tm_val);
    if (t == (time_t)-1) {
        return false;
    }
    *out_sec = (int64_t)t;
    return true;
}

/* =========================================================================
 * Private Directory & File I/O Helpers
 * ========================================================================= */

static bool path_exists(const char *p) {
    struct stat st;
    return stat(p, &st) == 0;
}

/*
 * Creates directory `path` and any missing parent directories with mode 0700,
 * without modifying permissions of any preexisting ancestor directories.
 */
static bool ensure_private_dir(const char *path,
                               uint8_t *err_buf, size_t err_cap, size_t *err_len_out) {
    if (!path || path[0] == '\0') {
        set_err(err_buf, err_cap, err_len_out, "tor: empty directory path");
        return false;
    }
    size_t len = strlen(path);
    char *buf = (char *)malloc(len + 1u);
    if (!buf) {
        set_err(err_buf, err_cap, err_len_out, "tor: out of memory");
        return false;
    }
    memcpy(buf, path, len + 1u);
    while (len > 1u && buf[len - 1u] == '/') {
        buf[--len] = '\0';
    }

    /* Walk path segments; create missing dirs with 0700, never chmod preexisting parents. */
    for (size_t i = 1u; i < len; ++i) {
        if (buf[i] == '/') {
            buf[i] = '\0';
            if (!path_exists(buf)) {
                if (mkdir(buf, 0700) != 0 && errno != EEXIST) {
                    set_err(err_buf, err_cap, err_len_out,
                            "tor: mkdir %s failed: %s", buf, strerror(errno));
                    free(buf);
                    return false;
                }
                if (chmod(buf, 0700) != 0) {
                    set_err(err_buf, err_cap, err_len_out,
                            "tor: chmod %s failed: %s", buf, strerror(errno));
                    free(buf);
                    return false;
                }
            }
            buf[i] = '/';
        }
    }

    if (!path_exists(buf)) {
        if (mkdir(buf, 0700) != 0 && errno != EEXIST) {
            set_err(err_buf, err_cap, err_len_out,
                    "tor: mkdir %s failed: %s", buf, strerror(errno));
            free(buf);
            return false;
        }
    }
    if (chmod(buf, 0700) != 0) {
        set_err(err_buf, err_cap, err_len_out,
                "tor: chmod %s failed: %s", buf, strerror(errno));
        free(buf);
        return false;
    }

    free(buf);
    return true;
}

static uint8_t *read_file_bounded(const char *path, size_t max_bytes, size_t *out_len) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return NULL;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        (size_t)st.st_size > max_bytes) {
        close(fd);
        return NULL;
    }
    size_t sz = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(sz + 1u);
    if (!buf) {
        close(fd);
        return NULL;
    }
    size_t got = 0;
    while (got < sz) {
        ssize_t r = read(fd, buf + got, sz - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            free(buf);
            close(fd);
            return NULL;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    buf[got] = '\0';
    *out_len = got;
    return buf;
}

static bool write_file_0600_atomic(const char *path, const uint8_t *data, size_t len) {
    size_t plen = strlen(path);
    char *tmp = (char *)malloc(plen + 32u);
    if (!tmp) return false;
    snprintf(tmp, plen + 32u, "%s.tmp.%u", path, rand_u32());

    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        free(tmp);
        return false;
    }
    (void)fchmod(fd, 0600);

    size_t sent = 0;
    while (sent < len) {
        ssize_t w = write(fd, data + sent, len - sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            unlink(tmp);
            free(tmp);
            return false;
        }
        sent += (size_t)w;
    }
    close(fd);

    if (rename(tmp, path) != 0) {
        unlink(tmp);
        free(tmp);
        return false;
    }
    free(tmp);
    return true;
}

/* =========================================================================
 * Bounded Zlib Inflate & Non-blocking HTTP Directory Fetcher
 * ========================================================================= */

static uint8_t *zlib_inflate_bounded(const uint8_t *in, size_t in_len,
                                     size_t max_out, size_t *out_len) {
    if (!in || in_len == 0u) return NULL;

    /* Try zlib/gzip auto-detect (15 + 32), then raw deflate (-15) */
    int wbits_list[2] = { 15 + 32, -15 };
    for (int attempt = 0; attempt < 2; ++attempt) {
        z_stream zs;
        memset(&zs, 0, sizeof(zs));
        if (inflateInit2(&zs, wbits_list[attempt]) != Z_OK) {
            continue;
        }
        size_t cap = in_len * 4u;
        if (cap < 8192u) cap = 8192u;
        if (cap > max_out) cap = max_out;
        uint8_t *out = (uint8_t *)malloc(cap + 1u);
        if (!out) {
            inflateEnd(&zs);
            return NULL;
        }

        zs.next_in = (Bytef *)in;
        zs.avail_in = (uInt)(in_len > 0xFFFFFFFFu ? 0xFFFFFFFFu : in_len);
        size_t total = 0;
        int rc = Z_OK;

        while (rc == Z_OK) {
            if (total == cap) {
                if (cap >= max_out) {
                    rc = Z_BUF_ERROR;
                    break;
                }
                size_t new_cap = cap * 2u;
                if (new_cap > max_out) new_cap = max_out;
                uint8_t *nb = (uint8_t *)realloc(out, new_cap + 1u);
                if (!nb) {
                    rc = Z_MEM_ERROR;
                    break;
                }
                out = nb;
                cap = new_cap;
            }
            zs.next_out = out + total;
            zs.avail_out = (uInt)((cap - total) > 0xFFFFFFFFu ? 0xFFFFFFFFu : (cap - total));
            rc = inflate(&zs, Z_NO_FLUSH);
            total = (size_t)zs.total_out;
            if (rc == Z_STREAM_END) {
                inflateEnd(&zs);
                out[total] = '\0';
                *out_len = total;
                return out;
            }
            if (rc != Z_OK && rc != Z_BUF_ERROR) {
                break;
            }
            if (zs.avail_in == 0u && rc == Z_BUF_ERROR) {
                /* Some Tor servers omit trailing Adler32 on truncated deflate streams */
                if (total > 0u) {
                    inflateEnd(&zs);
                    out[total] = '\0';
                    *out_len = total;
                    return out;
                }
                break;
            }
        }
        inflateEnd(&zs);
        free(out);
    }
    return NULL;
}

static int tcp_connect_nb(uint32_t ipv4_host, uint16_t port, int64_t deadline_ms) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;

    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(ipv4_host);
    sa.sin_port = htons(port);

    int rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    if (rc == 0) {
        return fd;
    }
    if (errno != EINPROGRESS) {
        close(fd);
        return -1;
    }

    while (1) {
        int64_t rem = deadline_ms - now_mono_ms();
        if (rem <= 0) {
            close(fd);
            errno = ETIMEDOUT;
            return -1;
        }
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, (int)(rem > 30000 ? 30000 : rem));
        if (prc < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (prc == 0) {
            continue;
        }
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
            close(fd);
            errno = so_err ? so_err : ECONNREFUSED;
            return -1;
        }
        return fd;
    }
}

static bool fd_send_all(int fd, const uint8_t *buf, size_t len, int64_t deadline_ms) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t w = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (w > 0) {
            sent += (size_t)w;
            continue;
        }
        if (w < 0 && errno == EINTR) continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            int64_t rem = deadline_ms - now_mono_ms();
            if (rem <= 0) return false;
            struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
            int prc = poll(&pfd, 1, (int)(rem > 5000 ? 5000 : rem));
            if (prc < 0 && errno != EINTR) return false;
            continue;
        }
        return false;
    }
    return true;
}

static bool ascii_ci_starts_with(const char *s, const char *prefix) {
    while (*prefix) {
        if (tolower((unsigned char)*s) != tolower((unsigned char)*prefix)) {
            return false;
        }
        ++s;
        ++prefix;
    }
    return true;
}

static uint8_t *decode_chunked_body(const uint8_t *src, size_t src_len,
                                    size_t max_out, size_t *out_len) {
    uint8_t *out = (uint8_t *)malloc(src_len + 1u);
    if (!out) return NULL;
    size_t pos = 0, o = 0;
    while (pos < src_len) {
        size_t line_start = pos;
        while (pos + 1u < src_len && !(src[pos] == '\r' && src[pos + 1u] == '\n')) {
            ++pos;
        }
        if (pos + 1u >= src_len) {
            free(out);
            return NULL;
        }
        size_t chunk_sz = 0;
        for (size_t i = line_start; i < pos; ++i) {
            if (src[i] == ';') break;
            int hv = hex_val((char)src[i]);
            if (hv < 0) {
                if (src[i] == ' ' || src[i] == '\t') continue;
                free(out);
                return NULL;
            }
            chunk_sz = (chunk_sz << 4) | (size_t)hv;
            if (chunk_sz > max_out) {
                free(out);
                return NULL;
            }
        }
        pos += 2u; /* \r\n */
        if (chunk_sz == 0u) break;
        if (pos + chunk_sz > src_len || o + chunk_sz > max_out) {
            free(out);
            return NULL;
        }
        memcpy(out + o, src + pos, chunk_sz);
        o += chunk_sz;
        pos += chunk_sz;
        if (pos + 1u < src_len && src[pos] == '\r' && src[pos + 1u] == '\n') {
            pos += 2u;
        }
    }
    out[o] = '\0';
    *out_len = o;
    return out;
}

static uint8_t *http_dir_get(uint32_t ipv4_host, uint16_t dirport,
                             const char *path, size_t max_uncompressed,
                             int64_t deadline_ms, size_t *out_len) {
    int fd = tcp_connect_nb(ipv4_host, dirport, deadline_ms);
    if (fd < 0) return NULL;

    struct in_addr ina;
    ina.s_addr = htonl(ipv4_host);
    char ip_str[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ina, ip_str, sizeof(ip_str));

    size_t req_cap = strlen(path) + 256u;
    char *req = (char *)malloc(req_cap);
    if (!req) {
        close(fd);
        return NULL;
    }
    int req_len = snprintf(req, req_cap,
                           "GET %s HTTP/1.0\r\n"
                           "Host: %s:%u\r\n"
                           "Accept-Encoding: deflate, identity\r\n"
                           "Connection: close\r\n\r\n",
                           path, ip_str, (unsigned)dirport);
    if (req_len <= 0 || !fd_send_all(fd, (const uint8_t *)req, (size_t)req_len, deadline_ms)) {
        free(req);
        close(fd);
        return NULL;
    }
    free(req);

    size_t cap = 65536u;
    size_t max_raw = max_uncompressed + 65536u;
    uint8_t *raw = (uint8_t *)malloc(cap);
    if (!raw) {
        close(fd);
        return NULL;
    }
    size_t total = 0;

    while (1) {
        if (total == cap) {
            if (cap >= max_raw) {
                free(raw);
                close(fd);
                return NULL;
            }
            size_t ncap = cap * 2u;
            if (ncap > max_raw) ncap = max_raw;
            uint8_t *nr = (uint8_t *)realloc(raw, ncap);
            if (!nr) {
                free(raw);
                close(fd);
                return NULL;
            }
            raw = nr;
            cap = ncap;
        }
        ssize_t r = recv(fd, raw + total, cap - total, 0);
        if (r > 0) {
            total += (size_t)r;
            continue;
        }
        if (r == 0) {
            break;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            int64_t rem = deadline_ms - now_mono_ms();
            if (rem <= 0) {
                free(raw);
                close(fd);
                return NULL;
            }
            struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
            int prc = poll(&pfd, 1, (int)(rem > 5000 ? 5000 : rem));
            if (prc < 0 && errno != EINTR) {
                free(raw);
                close(fd);
                return NULL;
            }
            continue;
        }
        free(raw);
        close(fd);
        return NULL;
    }
    close(fd);

    /* Locate \r\n\r\n */
    size_t hdr_end = 0;
    for (size_t i = 0; i + 3u < total; ++i) {
        if (raw[i] == '\r' && raw[i + 1u] == '\n' &&
            raw[i + 2u] == '\r' && raw[i + 3u] == '\n') {
            hdr_end = i + 4u;
            break;
        }
    }
    if (hdr_end == 0u || hdr_end >= total) {
        free(raw);
        return NULL;
    }

    /* Check HTTP 200 status */
    int status = 0;
    if (sscanf((const char *)raw, "HTTP/%*d.%*d %d", &status) != 1 || status != 200) {
        free(raw);
        return NULL;
    }

    /* Inspect headers for chunked / deflate / gzip */
    bool is_chunked = false;
    bool is_compressed = false;
    size_t path_len = strlen(path);
    if (path_len >= 2u && path[path_len - 2u] == '.' && path[path_len - 1u] == 'z') {
        is_compressed = true;
    }
    size_t lp = 0;
    while (lp < hdr_end) {
        size_t le = lp;
        while (le < hdr_end && raw[le] != '\r' && raw[le] != '\n') ++le;
        size_t llen = le - lp;
        if (llen > 0u) {
            char hline[256];
            size_t clen = llen < sizeof(hline) - 1u ? llen : sizeof(hline) - 1u;
            memcpy(hline, raw + lp, clen);
            hline[clen] = '\0';
            if (ascii_ci_starts_with(hline, "Transfer-Encoding:") &&
                strstr(hline, "chunked") != NULL) {
                is_chunked = true;
            } else if (ascii_ci_starts_with(hline, "Content-Encoding:") &&
                       (strstr(hline, "deflate") != NULL || strstr(hline, "gzip") != NULL)) {
                is_compressed = true;
            }
        }
        lp = le + 1u;
    }

    const uint8_t *body = raw + hdr_end;
    size_t body_len = total - hdr_end;
    uint8_t *unchunked = NULL;

    if (is_chunked) {
        unchunked = decode_chunked_body(body, body_len, max_raw, &body_len);
        if (!unchunked) {
            free(raw);
            return NULL;
        }
        body = unchunked;
    }

    uint8_t *result = NULL;
    size_t res_len = 0;

    if (is_compressed) {
        result = zlib_inflate_bounded(body, body_len, max_uncompressed, &res_len);
        if (!result) {
            /* Fallback: some mirrors send uncompressed plaintext even for .z */
            if (body_len <= max_uncompressed && body_len > 16u &&
                isprint(body[0]) && isprint(body[1])) {
                result = (uint8_t *)malloc(body_len + 1u);
                if (result) {
                    memcpy(result, body, body_len);
                    result[body_len] = '\0';
                    res_len = body_len;
                }
            }
        }
    } else {
        if (body_len <= max_uncompressed) {
            result = (uint8_t *)malloc(body_len + 1u);
            if (result) {
                memcpy(result, body, body_len);
                result[body_len] = '\0';
                res_len = body_len;
            }
        }
    }

    free(unchunked);
    free(raw);
    if (!result) return NULL;
    *out_len = res_len;
    return result;
}

/* =========================================================================
 * OpenSSL 3.x Crypto Helpers (Zero Deprecated APIs)
 * ========================================================================= */

static bool sha1_digest(const uint8_t *data, size_t len, uint8_t out[20]) {
    unsigned int olen = 0;
    return EVP_Digest(data, len, out, &olen, EVP_sha1(), NULL) == 1 && olen == 20u;
}

static bool sha256_digest(const uint8_t *data, size_t len, uint8_t out[32]) {
    unsigned int olen = 0;
    return EVP_Digest(data, len, out, &olen, EVP_sha256(), NULL) == 1 && olen == 32u;
}

static bool hmac_sha256(const uint8_t *key, size_t key_len,
                        const uint8_t *msg, size_t msg_len,
                        uint8_t out[32]) {
    unsigned int olen = 0;
    return HMAC(EVP_sha256(), key, (int)key_len, msg, msg_len, out, &olen) != NULL &&
           olen == 32u;
}

/*
 * Extracts a PEM block between `begin_marker` and `end_marker`, base64-decodes
 * it into a newly allocated DER buffer.
 */
static uint8_t *extract_pem_der(const char *start, const char *limit,
                                const char *begin_marker, const char *end_marker,
                                size_t *out_len, const char **next_pos) {
    const char *b = strstr(start, begin_marker);
    if (!b || (limit && b >= limit)) return NULL;
    b += strlen(begin_marker);
    const char *e = strstr(b, end_marker);
    if (!e || (limit && e >= limit)) return NULL;
    size_t b64_len = (size_t)(e - b);
    size_t max_der = (b64_len * 3u) / 4u + 16u;
    uint8_t *der = (uint8_t *)malloc(max_der);
    if (!der) return NULL;
    ssize_t dec = b64_decode_flex(b, b64_len, der, max_der, true);
    if (dec <= 0) {
        free(der);
        return NULL;
    }
    *out_len = (size_t)dec;
    if (next_pos) {
        *next_pos = e + strlen(end_marker);
    }
    return der;
}

/* Decodes a PKCS#1 RSAPublicKey DER buffer into an EVP_PKEY using OpenSSL 3.x OSSL_DECODER. */
static EVP_PKEY *decode_pkcs1_rsa_pubkey(const uint8_t *der, size_t der_len) {
    EVP_PKEY *pkey = NULL;
    OSSL_DECODER_CTX *dctx = OSSL_DECODER_CTX_new_for_pkey(
        &pkey, "DER", "PKCS1", "RSA", OSSL_KEYMGMT_SELECT_PUBLIC_KEY, NULL, NULL);
    if (!dctx) return NULL;
    const unsigned char *p = der;
    size_t rem = der_len;
    if (OSSL_DECODER_from_data(dctx, &p, &rem) != 1) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
    OSSL_DECODER_CTX_free(dctx);
    return pkey;
}

/* Encodes an RSA EVP_PKEY as PKCS#1 DER and computes its SHA-1 fingerprint (Tor RSA ID). */
static bool rsa_pubkey_sha1_fingerprint(const EVP_PKEY *pkey, uint8_t out_sha1[20]) {
    if (!pkey) return false;
    OSSL_ENCODER_CTX *ectx = OSSL_ENCODER_CTX_new_for_pkey(
        pkey, OSSL_KEYMGMT_SELECT_PUBLIC_KEY, "DER", "PKCS1", NULL);
    if (!ectx) return false;
    unsigned char *der = NULL;
    size_t der_len = 0;
    bool ok = false;
    if (OSSL_ENCODER_to_data(ectx, &der, &der_len) == 1 && der && der_len > 0u) {
        ok = sha1_digest(der, der_len, out_sha1);
    }
    OPENSSL_free(der);
    OSSL_ENCODER_CTX_free(ectx);
    return ok;
}

/*
 * Verifies a Tor raw unprefixed PKCS#1 v1.5 RSA signature over `digest[0..digest_len]`.
 * Tor dir-spec §1.3 & tor-spec use unprefixed PKCS#1 type-1 padding (no ASN.1 DigestInfo).
 */
static bool rsa_verify_tor_raw_pkcs1(EVP_PKEY *pkey,
                                     const uint8_t *digest, size_t digest_len,
                                     const uint8_t *sig, size_t sig_len) {
    if (!pkey || !digest || !sig || sig_len == 0u) return false;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pkey, NULL);
    if (!ctx) return false;
    bool ok = false;
    uint8_t recovered[512];
    size_t rec_len = sizeof(recovered);

    if (EVP_PKEY_verify_recover_init(ctx) == 1 &&
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) == 1 &&
        EVP_PKEY_verify_recover(ctx, recovered, &rec_len, sig, sig_len) == 1) {
        if (rec_len == digest_len && CRYPTO_memcmp(recovered, digest, digest_len) == 0) {
            ok = true;
        }
    }
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

static bool ed25519_verify(const uint8_t pubkey[32],
                           const uint8_t *msg, size_t msg_len,
                           const uint8_t sig[64]) {
    EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pubkey, 32u);
    if (!pkey) return false;
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    bool ok = false;
    if (mctx &&
        EVP_DigestVerifyInit(mctx, NULL, NULL, NULL, pkey) == 1 &&
        EVP_DigestVerify(mctx, sig, 64u, msg, msg_len) == 1) {
        ok = true;
    }
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    return ok;
}

/* =========================================================================
 * Authority Key Certificates & Consensus Verification
 * ========================================================================= */

static void free_auth_certs(ge_tor_auth_cert_t *certs, size_t n) {
    if (!certs) return;
    for (size_t i = 0; i < n; ++i) {
        EVP_PKEY_free(certs[i].signing_key);
    }
    free(certs);
}

/*
 * Parses and cryptographically verifies Tor authority key certificates from
 * `text`. Only certificates whose `dir-identity-key` matches one of the 9
 * hardcoded DirAuths and whose `dir-key-certification` signature verifies are kept.
 */
static size_t parse_and_verify_auth_certs(const char *text, size_t text_len,
                                          ge_tor_auth_cert_t **out_certs) {
    uint8_t auth_ids[GE_TOR_NUM_DIRAUTHS][20];
    for (size_t i = 0; i < GE_TOR_NUM_DIRAUTHS; ++i) {
        (void)hex_decode(GE_TOR_DIRAUTHS[i].v3ident_hex, 40u, auth_ids[i], 20u);
    }

    size_t cap = 16u;
    size_t count = 0u;
    ge_tor_auth_cert_t *certs = (ge_tor_auth_cert_t *)calloc(cap, sizeof(ge_tor_auth_cert_t));
    if (!certs) return 0u;

    const char *p = text;
    const char *end = text + text_len;
    while (p < end) {
        const char *cert_start = strstr(p, "dir-key-certificate-version 3");
        if (!cert_start || cert_start >= end) break;
        const char *next_cert = strstr(cert_start + 29, "dir-key-certificate-version 3");
        const char *cert_end = next_cert ? next_cert : end;
        p = cert_end;

        const char *exp_line = strstr(cert_start, "\ndir-key-expires ");
        if (!exp_line || exp_line >= cert_end) continue;
        int64_t exp_utc = 0;
        if (!parse_tor_utc(exp_line + strlen("\ndir-key-expires "), &exp_utc)) continue;

        const char *id_kw = strstr(cert_start, "\ndir-identity-key\n");
        const char *sk_kw = strstr(cert_start, "\ndir-signing-key\n");
        const char *sig_kw = strstr(cert_start, "\ndir-key-certification\n");
        if (!id_kw || id_kw >= cert_end || !sk_kw || sk_kw >= cert_end ||
            !sig_kw || sig_kw >= cert_end) {
            continue;
        }

        size_t id_der_len = 0, sk_der_len = 0, sig_len = 0;
        uint8_t *id_der = extract_pem_der(id_kw, cert_end,
                                          "-----BEGIN RSA PUBLIC KEY-----",
                                          "-----END RSA PUBLIC KEY-----",
                                          &id_der_len, NULL);
        uint8_t *sk_der = extract_pem_der(sk_kw, cert_end,
                                          "-----BEGIN RSA PUBLIC KEY-----",
                                          "-----END RSA PUBLIC KEY-----",
                                          &sk_der_len, NULL);
        uint8_t *sig_bytes = extract_pem_der(sig_kw, cert_end,
                                             "-----BEGIN SIGNATURE-----",
                                             "-----END SIGNATURE-----",
                                             &sig_len, NULL);
        if (!id_der || !sk_der || !sig_bytes) {
            free(id_der);
            free(sk_der);
            free(sig_bytes);
            continue;
        }

        uint8_t id_fp[20], sk_fp[20];
        bool ok = sha1_digest(id_der, id_der_len, id_fp) &&
                  sha1_digest(sk_der, sk_der_len, sk_fp);
        int matched_auth = -1;
        if (ok) {
            for (size_t a = 0; a < GE_TOR_NUM_DIRAUTHS; ++a) {
                if (CRYPTO_memcmp(id_fp, auth_ids[a], 20u) == 0) {
                    matched_auth = (int)a;
                    break;
                }
            }
        }

        if (matched_auth >= 0) {
            EVP_PKEY *id_key = decode_pkcs1_rsa_pubkey(id_der, id_der_len);
            EVP_PKEY *sk_key = decode_pkcs1_rsa_pubkey(sk_der, sk_der_len);
            if (id_key && sk_key) {
                /* Signed span: "dir-key-certificate-version" through "dir-key-certification\n" */
                size_t signed_len = (size_t)((sig_kw + strlen("\ndir-key-certification\n")) - cert_start);
                uint8_t cert_sha1[20];
                if (sha1_digest((const uint8_t *)cert_start, signed_len, cert_sha1) &&
                    rsa_verify_tor_raw_pkcs1(id_key, cert_sha1, 20u, sig_bytes, sig_len)) {
                    if (count == cap) {
                        cap *= 2u;
                        ge_tor_auth_cert_t *nc = (ge_tor_auth_cert_t *)realloc(
                            certs, cap * sizeof(ge_tor_auth_cert_t));
                        if (!nc) {
                            EVP_PKEY_free(id_key);
                            EVP_PKEY_free(sk_key);
                            free(id_der);
                            free(sk_der);
                            free(sig_bytes);
                            break;
                        }
                        certs = nc;
                    }
                    certs[count].auth_idx = matched_auth;
                    memcpy(certs[count].signing_key_digest, sk_fp, 20u);
                    certs[count].signing_key = sk_key;
                    certs[count].expires_utc = exp_utc;
                    sk_key = NULL; /* transferred */
                    count++;
                }
            }
            EVP_PKEY_free(id_key);
            EVP_PKEY_free(sk_key);
        }

        free(id_der);
        free(sk_der);
        free(sig_bytes);
    }

    *out_certs = certs;
    return count;
}

static void shuffle_indices(size_t *arr, size_t n) {
    for (size_t i = n; i > 1u; --i) {
        size_t j = (size_t)(rand_u32() % (uint32_t)i);
        size_t tmp = arr[i - 1u];
        arr[i - 1u] = arr[j];
        arr[j] = tmp;
    }
}

static bool ipv4_str_to_host(const char *s, uint32_t *out) {
    struct in_addr addr;
    if (inet_pton(AF_INET, s, &addr) != 1) return false;
    *out = ntohl(addr.s_addr);
    return true;
}

static uint8_t *fetch_from_dirauths(const char *path, size_t max_bytes,
                                    int64_t deadline_ms, size_t *out_len) {
    size_t order[GE_TOR_NUM_DIRAUTHS];
    for (size_t i = 0; i < GE_TOR_NUM_DIRAUTHS; ++i) order[i] = i;
    shuffle_indices(order, GE_TOR_NUM_DIRAUTHS);

    for (size_t k = 0; k < GE_TOR_NUM_DIRAUTHS; ++k) {
        int64_t now = now_mono_ms();
        if (now >= deadline_ms) break;
        int64_t attempt_dl = now + 8000;
        if (attempt_dl > deadline_ms) attempt_dl = deadline_ms;

        const ge_tor_dirauth_t *da = &GE_TOR_DIRAUTHS[order[k]];
        uint32_t ip = 0;
        if (!ipv4_str_to_host(da->ipv4, &ip)) continue;

        uint8_t *data = http_dir_get(ip, da->dirport, path, max_bytes, attempt_dl, out_len);
        if (data) return data;
    }
    return NULL;
}

/*
 * Verifies at least 3 distinct Tor Directory Authority signatures on the
 * consensus document.
 */
static bool verify_consensus_signatures(const char *doc, size_t doc_len,
                                        const ge_tor_auth_cert_t *certs, size_t num_certs,
                                        size_t *valid_count_out) {
    const char *first_sig = strstr(doc, "\ndirectory-signature ");
    if (!first_sig) return false;
    first_sig += 1; /* point to 'd' of "directory-signature " */

    /* Tor dir-spec §3.4.1: digest covers "network-status-version" through "directory-signature " */
    size_t signed_len = (size_t)((first_sig + strlen("directory-signature ")) - doc);
    uint8_t doc_sha256[32];
    uint8_t doc_sha1[20];
    if (!sha256_digest((const uint8_t *)doc, signed_len, doc_sha256) ||
        !sha1_digest((const uint8_t *)doc, signed_len, doc_sha1)) {
        return false;
    }

    uint8_t auth_ids[GE_TOR_NUM_DIRAUTHS][20];
    for (size_t i = 0; i < GE_TOR_NUM_DIRAUTHS; ++i) {
        (void)hex_decode(GE_TOR_DIRAUTHS[i].v3ident_hex, 40u, auth_ids[i], 20u);
    }

    bool seen_auth[GE_TOR_NUM_DIRAUTHS];
    memset(seen_auth, 0, sizeof(seen_auth));
    size_t valid_sigs = 0;

    const char *p = first_sig;
    const char *end = doc + doc_len;
    while (p < end) {
        if (strncmp(p, "directory-signature ", 20) != 0) {
            const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
            if (!nl) break;
            p = nl + 1;
            continue;
        }
        const char *line_end = (const char *)memchr(p, '\n', (size_t)(end - p));
        if (!line_end) break;

        char line[256];
        size_t llen = (size_t)(line_end - p);
        if (llen >= sizeof(line)) llen = sizeof(line) - 1u;
        memcpy(line, p, llen);
        line[llen] = '\0';

        char tok1[64], tok2[64], tok3[64];
        int nt = sscanf(line + 20, "%63s %63s %63s", tok1, tok2, tok3);
        const char *alg = "sha1";
        const char *ident_hex = NULL;
        const char *sk_hex = NULL;
        if (nt == 3) {
            alg = tok1;
            ident_hex = tok2;
            sk_hex = tok3;
        } else if (nt == 2) {
            ident_hex = tok1;
            sk_hex = tok2;
        }

        const char *after_sig = line_end + 1;
        size_t sig_len = 0;
        uint8_t *sig_bytes = extract_pem_der(line_end, end,
                                             "-----BEGIN SIGNATURE-----",
                                             "-----END SIGNATURE-----",
                                             &sig_len, &after_sig);
        if (ident_hex && sk_hex && sig_bytes) {
            uint8_t id_bin[20], sk_bin[20];
            if (hex_decode(ident_hex, strlen(ident_hex), id_bin, 20u) &&
                hex_decode(sk_hex, strlen(sk_hex), sk_bin, 20u)) {
                int aidx = -1;
                for (size_t a = 0; a < GE_TOR_NUM_DIRAUTHS; ++a) {
                    if (CRYPTO_memcmp(id_bin, auth_ids[a], 20u) == 0) {
                        aidx = (int)a;
                        break;
                    }
                }
                if (aidx >= 0 && !seen_auth[aidx]) {
                    const uint8_t *dig = NULL;
                    size_t dig_len = 0;
                    if (strcmp(alg, "sha256") == 0) {
                        dig = doc_sha256;
                        dig_len = 32u;
                    } else if (strcmp(alg, "sha1") == 0) {
                        dig = doc_sha1;
                        dig_len = 20u;
                    }
                    if (dig) {
                        for (size_t c = 0; c < num_certs; ++c) {
                            if (certs[c].auth_idx == aidx &&
                                CRYPTO_memcmp(certs[c].signing_key_digest, sk_bin, 20u) == 0) {
                                if (rsa_verify_tor_raw_pkcs1(certs[c].signing_key,
                                                             dig, dig_len,
                                                             sig_bytes, sig_len)) {
                                    seen_auth[aidx] = true;
                                    valid_sigs++;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
        free(sig_bytes);
        p = after_sig;
    }

    if (valid_count_out) *valid_count_out = valid_sigs;
    return valid_sigs >= 3u;
}

/* =========================================================================
 * Exit Policy Parsing & Matching
 * ========================================================================= */

static void exit_policy_free(ge_exit_policy_t *pol) {
    free(pol->ranges);
    pol->ranges = NULL;
    pol->count = 0u;
    pol->has_policy = false;
}

static void exit_policy_parse(ge_exit_policy_t *pol, const char *spec) {
    exit_policy_free(pol);
    if (!spec) return;
    while (*spec == ' ' || *spec == '\t') ++spec;

    bool is_accept = false;
    if (strncmp(spec, "accept ", 7) == 0) {
        is_accept = true;
        spec += 7;
    } else if (strncmp(spec, "reject ", 7) == 0) {
        is_accept = false;
        spec += 7;
    } else {
        return;
    }

    size_t cap = 8u;
    size_t cnt = 0u;
    ge_port_range_t *arr = (ge_port_range_t *)malloc(cap * sizeof(ge_port_range_t));
    if (!arr) return;

    const char *p = spec;
    while (*p && *p != '\r' && *p != '\n') {
        while (*p == ' ' || *p == ',') ++p;
        if (!*p || *p == '\r' || *p == '\n') break;
        char *endp = NULL;
        unsigned long lo = strtoul(p, &endp, 10);
        if (endp == p || lo > 65535ul) break;
        unsigned long hi = lo;
        p = endp;
        if (*p == '-') {
            ++p;
            hi = strtoul(p, &endp, 10);
            if (endp == p || hi > 65535ul || hi < lo) break;
            p = endp;
        }
        if (cnt == cap) {
            cap *= 2u;
            ge_port_range_t *na = (ge_port_range_t *)realloc(arr, cap * sizeof(ge_port_range_t));
            if (!na) break;
            arr = na;
        }
        arr[cnt].lo = (uint16_t)lo;
        arr[cnt].hi = (uint16_t)hi;
        cnt++;
    }

    pol->is_accept = is_accept;
    pol->has_policy = true;
    pol->ranges = arr;
    pol->count = cnt;
}

static bool exit_policy_allows(const ge_exit_policy_t *pol, uint16_t port) {
    if (!pol->has_policy) {
        /* Default Tor microdesc policy if omitted is reject 1-65535 */
        return false;
    }
    bool listed = false;
    for (size_t i = 0; i < pol->count; ++i) {
        if (port >= pol->ranges[i].lo && port <= pol->ranges[i].hi) {
            listed = true;
            break;
        }
    }
    return pol->is_accept ? listed : !listed;
}

/* =========================================================================
 * Consensus Parser & Microdescriptor Cache
 * ========================================================================= */

static void free_relays(ge_tor_client_t *c) {
    if (c->relays) {
        for (size_t i = 0; i < c->num_relays; ++i) {
            exit_policy_free(&c->relays[i].policy);
        }
        free(c->relays);
        c->relays = NULL;
    }
    c->num_relays = 0u;
    free(c->md_ht);
    c->md_ht = NULL;
    c->md_ht_cap = 0u;
}

static size_t md_hash(const uint8_t md[32], size_t cap) {
    uint64_t h = 0;
    memcpy(&h, md, sizeof(h));
    return (size_t)(h & (cap - 1u));
}

static void build_md_hashtable(ge_tor_client_t *c) {
    free(c->md_ht);
    size_t cap = 1024u;
    while (cap < c->num_relays * 2u) cap *= 2u;
    c->md_ht = (size_t *)malloc(cap * sizeof(size_t));
    if (!c->md_ht) {
        c->md_ht_cap = 0u;
        return;
    }
    for (size_t i = 0; i < cap; ++i) c->md_ht[i] = SIZE_MAX;
    c->md_ht_cap = cap;

    for (size_t i = 0; i < c->num_relays; ++i) {
        if (!c->relays[i].has_md_digest) continue;
        size_t slot = md_hash(c->relays[i].md_digest, cap);
        while (c->md_ht[slot] != SIZE_MAX) {
            slot = (slot + 1u) & (cap - 1u);
        }
        c->md_ht[slot] = i;
    }
}

static bool parse_consensus_doc(ge_tor_client_t *c, const char *doc, size_t doc_len) {
    free_relays(c);
    c->valid_after = 0;
    c->fresh_until = 0;
    c->valid_until = 0;

    size_t cap = 4096u;
    ge_tor_relay_t *relays = (ge_tor_relay_t *)calloc(cap, sizeof(ge_tor_relay_t));
    if (!relays) return false;
    size_t count = 0u;
    ge_tor_relay_t *cur = NULL;

    const char *p = doc;
    const char *end = doc + doc_len;
    while (p < end) {
        const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        size_t llen = nl ? (size_t)(nl - p) : (size_t)(end - p);
        const char *next_p = nl ? (nl + 1) : end;
        if (llen > 0u && p[llen - 1u] == '\r') --llen;

        if (llen >= 12u && strncmp(p, "valid-after ", 12) == 0) {
            (void)parse_tor_utc(p + 12, &c->valid_after);
        } else if (llen >= 12u && strncmp(p, "fresh-until ", 12) == 0) {
            (void)parse_tor_utc(p + 12, &c->fresh_until);
        } else if (llen >= 12u && strncmp(p, "valid-until ", 12) == 0) {
            (void)parse_tor_utc(p + 12, &c->valid_until);
        } else if (llen >= 20u && strncmp(p, "directory-signature ", 20) == 0) {
            break;
        } else if (llen >= 2u && p[0] == 'r' && p[1] == ' ') {
            /* r <nick> <id_b64> <date> <time> <ip> <orport> <dirport> */
            char line[256];
            size_t cl = llen < sizeof(line) - 1u ? llen : sizeof(line) - 1u;
            memcpy(line, p, cl);
            line[cl] = '\0';

            char nick[64], id_b64[64], d1[32], d2[32], ip_str[64];
            unsigned orp = 0, dirp = 0;
            if (sscanf(line + 2, "%63s %63s %31s %31s %63s %u %u",
                       nick, id_b64, d1, d2, ip_str, &orp, &dirp) == 7) {
                uint8_t rsa_id[20];
                uint32_t ip_h = 0;
                if (b64_decode_flex(id_b64, strlen(id_b64), rsa_id, 20u, false) == 20 &&
                    ipv4_str_to_host(ip_str, &ip_h) && orp > 0u && orp <= 65535u) {
                    if (count == cap) {
                        cap *= 2u;
                        ge_tor_relay_t *nr = (ge_tor_relay_t *)realloc(
                            relays, cap * sizeof(ge_tor_relay_t));
                        if (!nr) {
                            free(relays);
                            return false;
                        }
                        relays = nr;
                    }
                    cur = &relays[count++];
                    memset(cur, 0, sizeof(*cur));
                    snprintf(cur->nick, sizeof(cur->nick), "%.31s", nick);
                    memcpy(cur->rsa_id, rsa_id, 20u);
                    cur->ipv4_host = ip_h;
                    cur->orport = (uint16_t)orp;
                    cur->dirport = (uint16_t)(dirp <= 65535u ? dirp : 0u);
                    cur->bandwidth = 1u;
                    (void)ge_tor_geoip_lookup_v4(ip_h, cur->country);
                } else {
                    cur = NULL;
                }
            } else {
                cur = NULL;
            }
        } else if (cur && llen >= 2u && p[0] == 's' && p[1] == ' ') {
            const char *q = p + 2;
            const char *qe = p + llen;
            while (q < qe) {
                while (q < qe && *q == ' ') ++q;
                const char *ts = q;
                while (q < qe && *q != ' ') ++q;
                size_t tl = (size_t)(q - ts);
                if (tl == 7u && memcmp(ts, "Running", 7) == 0) cur->flags |= RF_RUNNING;
                else if (tl == 5u && memcmp(ts, "Valid", 5) == 0) cur->flags |= RF_VALID;
                else if (tl == 4u && memcmp(ts, "Fast", 4) == 0) cur->flags |= RF_FAST;
                else if (tl == 6u && memcmp(ts, "Stable", 6) == 0) cur->flags |= RF_STABLE;
                else if (tl == 5u && memcmp(ts, "Guard", 5) == 0) cur->flags |= RF_GUARD;
                else if (tl == 4u && memcmp(ts, "Exit", 4) == 0) cur->flags |= RF_EXIT;
                else if (tl == 7u && memcmp(ts, "BadExit", 7) == 0) cur->flags |= RF_BADEXIT;
                else if (tl == 5u && memcmp(ts, "V2Dir", 5) == 0) cur->flags |= RF_V2DIR;
            }
        } else if (cur && llen >= 2u && p[0] == 'm' && p[1] == ' ') {
            const char *b64 = p + 2;
            size_t bl = llen - 2u;
            while (bl > 0u && b64[bl - 1u] == ' ') --bl;
            if (b64_decode_flex(b64, bl, cur->md_digest, 32u, false) == 32) {
                cur->has_md_digest = true;
            }
        } else if (cur && llen >= 2u && p[0] == 'w' && p[1] == ' ') {
            const char *bw = strstr(p, "Bandwidth=");
            if (bw && bw < p + llen) {
                unsigned long long v = strtoull(bw + 10, NULL, 10);
                cur->bandwidth = v > 0ull ? (uint64_t)v : 1u;
            }
        } else if (cur && llen >= 2u && p[0] == 'p' && p[1] == ' ') {
            char pbuf[512];
            size_t cl = llen - 2u;
            if (cl >= sizeof(pbuf)) cl = sizeof(pbuf) - 1u;
            memcpy(pbuf, p + 2, cl);
            pbuf[cl] = '\0';
            exit_policy_parse(&cur->policy, pbuf);
        }

        p = next_p;
    }

    if (count == 0u || c->valid_until == 0) {
        for (size_t i = 0; i < count; ++i) exit_policy_free(&relays[i].policy);
        free(relays);
        return false;
    }

    c->relays = relays;
    c->num_relays = count;
    build_md_hashtable(c);
    return true;
}

/* Parses a concatenated stream of microdescriptors and updates matching relays. */
static size_t apply_microdescs_blob(ge_tor_client_t *c, const uint8_t *blob, size_t blob_len) {
    if (!blob || blob_len == 0u || !c->md_ht || c->md_ht_cap == 0u) return 0u;
    size_t applied = 0u;

    const char *text = (const char *)blob;
    const char *end = text + blob_len;
    const char *cur = text;

    while (cur < end) {
        const char *md_start = NULL;
        if ((size_t)(end - cur) >= 10u && memcmp(cur, "onion-key\n", 10) == 0) {
            md_start = cur;
        } else {
            const char *found = strstr(cur, "\nonion-key\n");
            if (!found || found >= end) break;
            md_start = found + 1;
        }

        const char *next = strstr(md_start + 10, "\nonion-key\n");
        const char *md_end = (next && next < end) ? (next + 1) : end;
        cur = md_end;

        size_t md_len = (size_t)(md_end - md_start);
        uint8_t dig[32];
        if (!sha256_digest((const uint8_t *)md_start, md_len, dig)) continue;

        /* Lookup in md_ht (note multiple relays could theoretically share a digest) */
        size_t slot = md_hash(dig, c->md_ht_cap);
        bool matched_any = false;
        while (c->md_ht[slot] != SIZE_MAX) {
            size_t ridx = c->md_ht[slot];
            if (memcmp(c->relays[ridx].md_digest, dig, 32u) == 0) {
                ge_tor_relay_t *r = &c->relays[ridx];
                const char *lp = md_start;
                while (lp < md_end) {
                    const char *nl = (const char *)memchr(lp, '\n', (size_t)(md_end - lp));
                    size_t ll = nl ? (size_t)(nl - lp) : (size_t)(md_end - lp);
                    const char *nlp = nl ? (nl + 1) : md_end;
                    if (ll > 0u && lp[ll - 1u] == '\r') --ll;

                    if (ll > 15u && memcmp(lp, "ntor-onion-key ", 15) == 0) {
                        if (b64_decode_flex(lp + 15, ll - 15u, r->ntor_key, 32u, false) == 32) {
                            r->has_ntor = true;
                        }
                    } else if (ll > 11u && memcmp(lp, "id ed25519 ", 11) == 0) {
                        if (b64_decode_flex(lp + 11, ll - 11u, r->ed25519_id, 32u, false) == 32) {
                            r->has_ed25519 = true;
                        }
                    } else if (ll > 2u && lp[0] == 'p' && lp[1] == ' ') {
                        char pbuf[512];
                        size_t cl = ll - 2u;
                        if (cl >= sizeof(pbuf)) cl = sizeof(pbuf) - 1u;
                        memcpy(pbuf, lp + 2, cl);
                        pbuf[cl] = '\0';
                        exit_policy_parse(&r->policy, pbuf);
                    }
                    lp = nlp;
                }
                r->has_microdesc = true;
                matched_any = true;
            }
            slot = (slot + 1u) & (c->md_ht_cap - 1u);
        }
        if (matched_any) applied++;
    }
    return applied;
}

static void append_microdesc_cache(ge_tor_client_t *c, const uint8_t *blob, size_t blob_len) {
    if (!c->cache_dir || !blob || blob_len == 0u) return;
    size_t plen = strlen(c->cache_dir) + 32u;
    char *path = (char *)malloc(plen);
    if (!path) return;
    snprintf(path, plen, "%s/microdescs.cache", c->cache_dir);

    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd >= 0) {
        (void)fchmod(fd, 0600);
        size_t sent = 0;
        while (sent < blob_len) {
            ssize_t w = write(fd, blob + sent, blob_len - sent);
            if (w <= 0) {
                if (w < 0 && errno == EINTR) continue;
                break;
            }
            sent += (size_t)w;
        }
        if (blob[blob_len - 1u] != '\n') {
            char nl = '\n';
            ssize_t nw = write(fd, &nl, 1);
            (void)nw;
        }
        close(fd);
    }
    free(path);
}

/*
 * Batch-fetches microdescriptors for the given relay indices (only those missing
 * `has_microdesc`), up to 50 per HTTP request, using V2Dir relays with DirAuth fallback.
 * Caller holds c->mu? NO: this function takes snapshots of needed digests under c->mu
 * and performs network I/O WITHOUT holding c->mu!
 */
static size_t fetch_microdescs_for_relays(ge_tor_client_t *c,
                                          const size_t *indices, size_t count,
                                          int64_t deadline_ms) {
    /* Collect unique missing digests (up to 50) */
    uint8_t digests[50][32];
    size_t ndig = 0;

    /* Also pick up to 6 V2Dir mirrors (dirport > 0) for fast downloads */
    uint32_t v2_ips[6];
    uint16_t v2_ports[6];
    size_t nv2 = 0;

    pthread_mutex_lock(&c->mu);
    for (size_t i = 0; i < count && ndig < 50u; ++i) {
        size_t idx = indices[i];
        if (idx >= c->num_relays) continue;
        const ge_tor_relay_t *r = &c->relays[idx];
        if (r->has_microdesc || !r->has_md_digest) continue;
        bool dup = false;
        for (size_t j = 0; j < ndig; ++j) {
            if (memcmp(digests[j], r->md_digest, 32u) == 0) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            memcpy(digests[ndig++], r->md_digest, 32u);
        }
    }
    if (ndig > 0u && c->num_relays > 0u) {
        for (size_t tries = 0; tries < 200u && nv2 < 6u; ++tries) {
            size_t ridx = (size_t)(rand_u32() % (uint32_t)c->num_relays);
            const ge_tor_relay_t *r = &c->relays[ridx];
            if ((r->flags & (RF_RUNNING | RF_VALID | RF_V2DIR)) == (RF_RUNNING | RF_VALID | RF_V2DIR) &&
                r->dirport > 0u && r->bandwidth >= 1000u) {
                bool dup = false;
                for (size_t j = 0; j < nv2; ++j) {
                    if (v2_ips[j] == r->ipv4_host) { dup = true; break; }
                }
                if (!dup) {
                    v2_ips[nv2] = r->ipv4_host;
                    v2_ports[nv2] = r->dirport;
                    nv2++;
                }
            }
        }
    }
    pthread_mutex_unlock(&c->mu);

    if (ndig == 0u) return 0u;

    /* Build /tor/micro/d/<b64>-<b64>-....z */
    char path[4096];
    size_t pos = (size_t)snprintf(path, sizeof(path), "/tor/micro/d/");
    for (size_t i = 0; i < ndig; ++i) {
        if (i > 0u && pos + 1u < sizeof(path)) path[pos++] = '-';
        if (pos + 48u >= sizeof(path)) break;
        pos += b64_encode_unpadded(digests[i], 32u, path + pos);
    }
    if (pos + 3u < sizeof(path)) {
        path[pos++] = '.';
        path[pos++] = 'z';
        path[pos] = '\0';
    }

    uint8_t *blob = NULL;
    size_t blob_len = 0u;

    /* Try V2Dir mirrors first (faster and offloads DirAuths) */
    for (size_t i = 0; i < nv2 && !blob; ++i) {
        int64_t now = now_mono_ms();
        if (now >= deadline_ms) break;
        int64_t adl = now + 4000;
        if (adl > deadline_ms) adl = deadline_ms;
        blob = http_dir_get(v2_ips[i], v2_ports[i], path, GE_TOR_MAX_MICRODESC_BYTES, adl, &blob_len);
    }
    /* Fallback to DirAuths */
    if (!blob) {
        blob = fetch_from_dirauths(path, GE_TOR_MAX_MICRODESC_BYTES, deadline_ms, &blob_len);
    }
    if (!blob) return 0u;

    pthread_mutex_lock(&c->mu);
    size_t applied = apply_microdescs_blob(c, blob, blob_len);
    append_microdesc_cache(c, blob, blob_len);
    pthread_mutex_unlock(&c->mu);

    free(blob);
    return applied;
}

/* =========================================================================
 * Tor OR Protocol v4/v5 over OpenSSL 3.x TLS + Strict CERTS Verification
 * ========================================================================= */

static bool ssl_wait_io(SSL *ssl, int fd, int ssl_err, int64_t deadline_ms) {
    short ev = 0;
    if (ssl_err == SSL_ERROR_WANT_READ) ev = POLLIN;
    else if (ssl_err == SSL_ERROR_WANT_WRITE) ev = POLLOUT;
    else return false;

    int64_t rem = deadline_ms - now_mono_ms();
    if (rem <= 0) return false;
    struct pollfd pfd = { .fd = fd, .events = ev, .revents = 0 };
    int prc = poll(&pfd, 1, (int)(rem > 5000 ? 5000 : rem));
    if (prc < 0 && errno != EINTR) return false;
    /* Block SIGPIPE on calling thread if possible? No, use SSL_MODE_AUTO_RETRY & MSG_NOSIGNAL via BIO_set_fd?
       Actually on Linux, SSL_write on a socket can raise SIGPIPE unless SIGPIPE is ignored or
       SO_NOSIGPIPE is set; on Linux we cannot set SO_NOSIGPIPE, so use a custom or ignore SIGPIPE?
       Wait: in OpenSSL 3.x we can use MSG_NOSIGNAL only if BIO uses send, OR mask SIGPIPE around SSL_write.
       Even simpler: helper ssl_write_nosigpipe masks SIGPIPE on the current thread during SSL_write! */
    (void)ssl;
    return true;
}

static int ssl_write_nosigpipe(SSL *ssl, const void *buf, int num) {
    sigset_t block, old;
    sigemptyset(&block);
    sigaddset(&block, SIGPIPE);
    bool masked = (pthread_sigmask(SIG_BLOCK, &block, &old) == 0);
    int w = SSL_write(ssl, buf, num);
    if (masked) {
        int saved_errno = errno;
        if (!sigismember(&old, SIGPIPE)) {
            struct timespec zero = { 0, 0 };
            while (sigtimedwait(&block, NULL, &zero) > 0) {}
        }
        (void)pthread_sigmask(SIG_SETMASK, &old, NULL);
        errno = saved_errno;
    }
    return w;
}

static int ssl_read_nosigpipe(SSL *ssl, void *buf, int num) {
    sigset_t block, old;
    sigemptyset(&block);
    sigaddset(&block, SIGPIPE);
    bool masked = (pthread_sigmask(SIG_BLOCK, &block, &old) == 0);
    int r = SSL_read(ssl, buf, num);
    if (masked) {
        int saved_errno = errno;
        if (!sigismember(&old, SIGPIPE)) {
            struct timespec zero = { 0, 0 };
            while (sigtimedwait(&block, NULL, &zero) > 0) {}
        }
        (void)pthread_sigmask(SIG_SETMASK, &old, NULL);
        errno = saved_errno;
    }
    return r;
}

static bool ssl_write_exact(SSL *ssl, int fd, const uint8_t *buf, size_t len, int64_t deadline_ms) {
    size_t sent = 0;
    while (sent < len) {
        int w = ssl_write_nosigpipe(ssl, buf + sent, (int)(len - sent));
        if (w > 0) {
            sent += (size_t)w;
            continue;
        }
        int err = SSL_get_error(ssl, w);
        if (!ssl_wait_io(ssl, fd, err, deadline_ms)) return false;
    }
    return true;
}

static bool ssl_read_exact(SSL *ssl, int fd, uint8_t *buf, size_t len, int64_t deadline_ms) {
    size_t got = 0;
    while (got < len) {
        int r = ssl_read_nosigpipe(ssl, buf + got, (int)(len - got));
        if (r > 0) {
            got += (size_t)r;
            continue;
        }
        int err = SSL_get_error(ssl, r);
        if (!ssl_wait_io(ssl, fd, err, deadline_ms)) return false;
    }
    return true;
}

/*
 * Parses a Tor Ed25519 certificate (cert-spec §2.1), verifies signature with
 * `signer_pk` (if non-NULL), checks expiration, and outputs certified_key[32].
 */
static bool verify_tor_ed25519_cert(const uint8_t *cert, size_t cert_len,
                                    uint8_t expected_type, uint8_t expected_key_type,
                                    const uint8_t signer_pk[32],
                                    uint8_t out_certified_key[32],
                                    uint8_t out_ext_signer[32],
                                    bool *out_has_ext_signer) {
    if (out_has_ext_signer) *out_has_ext_signer = false;
    /* Minimum: 1(ver)+1(type)+4(exp)+1(ktype)+32(key)+1(next)+64(sig) = 104 bytes */
    if (cert_len < 104u) return false;
    if (cert[0] != 0x01u || cert[1] != expected_type || cert[6] != expected_key_type) {
        return false;
    }
    uint32_t exp_hours = read_be32(cert + 2);
    uint64_t exp_sec = (uint64_t)exp_hours * 3600ULL;
    if ((uint64_t)now_wall_sec() > exp_sec + 3600ULL) {
        return false;
    }

    memcpy(out_certified_key, cert + 7, 32u);
    uint8_t n_ext = cert[39];
    size_t pos = 40u;
    size_t body_end = cert_len - 64u;

    for (uint8_t i = 0; i < n_ext; ++i) {
        if (pos + 4u > body_end) return false;
        uint16_t ext_len = read_be16(cert + pos);
        uint8_t ext_type = cert[pos + 2u];
        pos += 4u;
        if (pos + ext_len > body_end) return false;
        if (ext_type == 0x04u && ext_len == 32u) {
            if (out_ext_signer) memcpy(out_ext_signer, cert + pos, 32u);
            if (out_has_ext_signer) *out_has_ext_signer = true;
        }
        pos += ext_len;
    }
    if (pos != body_end) return false;

    const uint8_t *sig = cert + body_end;
    if (!ed25519_verify(signer_pk, cert, body_end, sig)) {
        return false;
    }
    return true;
}

/*
 * Verifies a Tor CERTS cell (cmd=129) per tor-spec §4.2 against the Guard's
 * consensus 20-byte RSA identity, optional 32-byte Ed25519 identity, and peer
 * TLS certificate SHA-256.
 */
static bool verify_certs_cell(const uint8_t *payload, size_t payload_len,
                              const uint8_t expected_rsa_id[20],
                              const uint8_t *expected_ed25519_id, /* NULL if unknown */
                              const uint8_t peer_tls_sha256[32]) {
    if (payload_len < 1u) return false;
    uint8_t n_certs = payload[0];
    size_t pos = 1u;

    const uint8_t *c1 = NULL; size_t c1_len = 0; /* RSA link X509 */
    const uint8_t *c2 = NULL; size_t c2_len = 0; /* RSA identity X509 */
    const uint8_t *c4 = NULL; size_t c4_len = 0; /* Ed25519 signing cert */
    const uint8_t *c5 = NULL; size_t c5_len = 0; /* Ed25519 TLS link cert */
    const uint8_t *c7 = NULL; size_t c7_len = 0; /* RSA->Ed25519 cross-cert */

    for (uint8_t i = 0; i < n_certs; ++i) {
        if (pos + 3u > payload_len) return false;
        uint8_t ctype = payload[pos];
        uint16_t clen = read_be16(payload + pos + 1u);
        pos += 3u;
        if (pos + clen > payload_len) return false;
        if (ctype == 1u) { c1 = payload + pos; c1_len = clen; }
        else if (ctype == 2u) { c2 = payload + pos; c2_len = clen; }
        else if (ctype == 4u) { c4 = payload + pos; c4_len = clen; }
        else if (ctype == 5u) { c5 = payload + pos; c5_len = clen; }
        else if (ctype == 7u) { c7 = payload + pos; c7_len = clen; }
        pos += clen;
    }

    /* Step 1: Verify RSA Identity cert (type 2) matches Guard's 20-byte consensus ID */
    if (!c2 || c2_len == 0u) return false;
    const unsigned char *p2 = c2;
    X509 *id_x509 = d2i_X509(NULL, &p2, (long)c2_len);
    if (!id_x509) return false;
    EVP_PKEY *id_pkey = X509_get0_pubkey(id_x509);
    uint8_t id_fp[20];
    bool id_ok = rsa_pubkey_sha1_fingerprint(id_pkey, id_fp) &&
                 CRYPTO_memcmp(id_fp, expected_rsa_id, 20u) == 0;
    if (!id_ok) {
        X509_free(id_x509);
        return false;
    }

    /* Step 2A: Preferred modern Ed25519 chain (type 7 -> type 4 -> type 5) */
    bool link_verified = false;
    if (c7 && c4 && c5 && c7_len >= 37u) {
        /* Type 7: [ed25519_id:32][exp_hours:4][siglen:1][sig:siglen] */
        const uint8_t *ed_id = c7;
        uint32_t exp_hours = read_be32(c7 + 32u);
        uint8_t sig_len = c7[36u];
        if (37u + (size_t)sig_len == c7_len &&
            (uint64_t)now_wall_sec() <= (uint64_t)exp_hours * 3600ULL + 3600ULL) {
            static const char cross_prefix[] = "Tor TLS RSA/Ed25519 cross-certificate";
            uint8_t to_hash[sizeof(cross_prefix) - 1u + 36u];
            memcpy(to_hash, cross_prefix, sizeof(cross_prefix) - 1u);
            memcpy(to_hash + sizeof(cross_prefix) - 1u, c7, 36u);
            uint8_t cross_dig[32];
            if (sha256_digest(to_hash, sizeof(to_hash), cross_dig) &&
                rsa_verify_tor_raw_pkcs1(id_pkey, cross_dig, 32u, c7 + 37u, sig_len)) {
                /* If microdesc gave us Ed25519 ID, cross-check it matches */
                bool ed_matches = !expected_ed25519_id ||
                                  CRYPTO_memcmp(ed_id, expected_ed25519_id, 32u) == 0;
                if (ed_matches) {
                    uint8_t signing_pk[32];
                    uint8_t ext_signer[32];
                    bool has_ext = false;
                    if (verify_tor_ed25519_cert(c4, c4_len, 0x04u, 0x01u, ed_id,
                                                signing_pk, ext_signer, &has_ext)) {
                        if (!has_ext || CRYPTO_memcmp(ext_signer, ed_id, 32u) == 0) {
                            uint8_t certified_tls_hash[32];
                            if (verify_tor_ed25519_cert(c5, c5_len, 0x05u, 0x03u, signing_pk,
                                                        certified_tls_hash, NULL, NULL) &&
                                CRYPTO_memcmp(certified_tls_hash, peer_tls_sha256, 32u) == 0) {
                                link_verified = true;
                            }
                        }
                    }
                }
            }
        }
    }

    /* Step 2B: Fallback legacy RSA link cert (type 1 signed by type 2) */
    if (!link_verified && c1 && c1_len > 0u) {
        uint8_t c1_hash[32];
        if (sha256_digest(c1, c1_len, c1_hash) &&
            CRYPTO_memcmp(c1_hash, peer_tls_sha256, 32u) == 0) {
            const unsigned char *p1 = c1;
            X509 *link_x509 = d2i_X509(NULL, &p1, (long)c1_len);
            if (link_x509) {
                if (X509_verify(link_x509, id_pkey) == 1) {
                    link_verified = true;
                }
                X509_free(link_x509);
            }
        }
    }

    X509_free(id_x509);
    return link_verified;
}

static bool or_connect_and_handshake(ge_tor_circuit_t *circ,
                                     const ge_tor_relay_t *guard,
                                     int64_t deadline_ms) {
    int fd = tcp_connect_nb(guard->ipv4_host, guard->orport, deadline_ms);
    if (fd < 0) return false;

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        close(fd);
        return false;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    /* Tor link TLS uses ephemeral self-signed certs authenticated in-band via CERTS cell */
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);

    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        SSL_CTX_free(ctx);
        close(fd);
        return false;
    }
    SSL_set_fd(ssl, fd);

    /* Non-blocking TLS handshake */
    while (1) {
        sigset_t block, old;
        sigemptyset(&block);
        sigaddset(&block, SIGPIPE);
        bool masked = (pthread_sigmask(SIG_BLOCK, &block, &old) == 0);
        int rc = SSL_connect(ssl);
        if (masked) {
            if (!sigismember(&old, SIGPIPE)) {
                struct timespec zero = { 0, 0 };
                while (sigtimedwait(&block, NULL, &zero) > 0) {}
            }
            (void)pthread_sigmask(SIG_SETMASK, &old, NULL);
        }
        if (rc == 1) break;
        int err = SSL_get_error(ssl, rc);
        if (!ssl_wait_io(ssl, fd, err, deadline_ms)) {
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            close(fd);
            return false;
        }
    }

    /* Extract peer TLS certificate SHA-256 for in-band CERTS verification */
    X509 *peer_cert = SSL_get1_peer_certificate(ssl);
    if (!peer_cert) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        close(fd);
        return false;
    }
    uint8_t peer_tls_sha256[32];
    unsigned int psha_len = 0;
    bool got_psha = X509_digest(peer_cert, EVP_sha256(), peer_tls_sha256, &psha_len) == 1 &&
                    psha_len == 32u;
    X509_free(peer_cert);
    if (!got_psha) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        close(fd);
        return false;
    }

    /* 1. Send VERSIONS cell (2-byte circID=0, cmd=7, len=4, versions=[4, 5]) */
    uint8_t ver_cell[9] = { 0, 0, GE_TOR_CMD_VERSIONS, 0, 4, 0, 4, 0, 5 };
    if (!ssl_write_exact(ssl, fd, ver_cell, sizeof(ver_cell), deadline_ms)) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        close(fd);
        return false;
    }

    /* 2. Receive peer VERSIONS cell (always 2-byte circID=0) */
    uint8_t vhdr[5];
    if (!ssl_read_exact(ssl, fd, vhdr, 5u, deadline_ms) ||
        vhdr[2] != GE_TOR_CMD_VERSIONS) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        close(fd);
        return false;
    }
    uint16_t vlen = read_be16(vhdr + 3);
    if (vlen == 0u || (vlen & 1u) != 0u || vlen > 256u) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        close(fd);
        return false;
    }
    uint8_t vbody[256];
    if (!ssl_read_exact(ssl, fd, vbody, vlen, deadline_ms)) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        close(fd);
        return false;
    }
    int negotiated = 0;
    for (uint16_t i = 0; i < vlen; i += 2u) {
        uint16_t v = read_be16(vbody + i);
        if ((v == 4u || v == 5u) && (int)v > negotiated) {
            negotiated = (int)v;
        }
    }
    if (negotiated < 4) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        close(fd);
        return false;
    }

    /* 3. Read CERTS, AUTH_CHALLENGE, NETINFO (4-byte circIDs now) */
    bool certs_ok = false;
    bool got_netinfo = false;

    while (!got_netinfo) {
        uint8_t chdr[5];
        if (!ssl_read_exact(ssl, fd, chdr, 5u, deadline_ms)) {
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            close(fd);
            return false;
        }
        uint8_t cmd = chdr[4];
        if (cmd == GE_TOR_CMD_VERSIONS || cmd >= 128u) {
            uint8_t lbuf[2];
            if (!ssl_read_exact(ssl, fd, lbuf, 2u, deadline_ms)) {
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                close(fd);
                return false;
            }
            uint16_t plen = read_be16(lbuf);
            uint8_t *pbuf = plen > 0u ? (uint8_t *)malloc(plen) : NULL;
            if (plen > 0u && (!pbuf || !ssl_read_exact(ssl, fd, pbuf, plen, deadline_ms))) {
                free(pbuf);
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                close(fd);
                return false;
            }
            if (cmd == GE_TOR_CMD_CERTS) {
                certs_ok = verify_certs_cell(
                    pbuf, plen, guard->rsa_id,
                    guard->has_ed25519 ? guard->ed25519_id : NULL,
                    peer_tls_sha256);
                free(pbuf);
                if (!certs_ok) {
                    SSL_free(ssl);
                    SSL_CTX_free(ctx);
                    close(fd);
                    return false;
                }
            } else {
                free(pbuf);
            }
        } else {
            uint8_t fpayload[GE_TOR_CELL_PAYLOAD_LEN];
            if (!ssl_read_exact(ssl, fd, fpayload, sizeof(fpayload), deadline_ms)) {
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                close(fd);
                return false;
            }
            if (cmd == GE_TOR_CMD_NETINFO) {
                got_netinfo = true;
            }
        }
    }

    if (!certs_ok) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        close(fd);
        return false;
    }

    /* 4. Reply with NETINFO cell */
    uint8_t netinfo[GE_TOR_FIXED_CELL_LEN];
    memset(netinfo, 0, sizeof(netinfo));
    write_be32(netinfo, 0u);
    netinfo[4] = GE_TOR_CMD_NETINFO;
    write_be32(netinfo + 5, (uint32_t)now_wall_sec());
    netinfo[9] = 0x04u; /* IPv4 */
    netinfo[10] = 0x04u; /* len 4 */
    write_be32(netinfo + 11, guard->ipv4_host);
    netinfo[15] = 0x00u; /* NMYADDR = 0 */

    if (!ssl_write_exact(ssl, fd, netinfo, sizeof(netinfo), deadline_ms)) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        close(fd);
        return false;
    }

    circ->sock_fd = fd;
    circ->ssl_ctx = ctx;
    circ->ssl = ssl;
    circ->link_proto = negotiated;
    return true;
}

/* =========================================================================
 * ntor Handshake & Multi-Hop Onion Crypto (tor-spec §5.1.4)
 * ========================================================================= */

static void hop_free(ge_tor_hop_t *h) {
    EVP_CIPHER_CTX_free(h->fwd_cipher);
    EVP_CIPHER_CTX_free(h->bwd_cipher);
    EVP_MD_CTX_free(h->fwd_digest);
    EVP_MD_CTX_free(h->bwd_digest);
    memset(h, 0, sizeof(*h));
}

typedef struct {
    EVP_PKEY *ephem_key;
    uint8_t client_pk[32];
    uint8_t node_id[20];
    uint8_t key_id[32];
} ge_ntor_state_t;

static bool ntor_client_init(ge_ntor_state_t *st, const ge_tor_relay_t *relay,
                             uint8_t out_hdata[84]) {
    memset(st, 0, sizeof(*st));
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    if (!kctx) return false;
    EVP_PKEY *kp = NULL;
    bool ok = EVP_PKEY_keygen_init(kctx) == 1 && EVP_PKEY_keygen(kctx, &kp) == 1;
    EVP_PKEY_CTX_free(kctx);
    if (!ok || !kp) {
        EVP_PKEY_free(kp);
        return false;
    }
    size_t pk_len = 32u;
    if (EVP_PKEY_get_raw_public_key(kp, st->client_pk, &pk_len) != 1 || pk_len != 32u) {
        EVP_PKEY_free(kp);
        return false;
    }
    st->ephem_key = kp;
    memcpy(st->node_id, relay->rsa_id, 20u);
    memcpy(st->key_id, relay->ntor_key, 32u);

    memcpy(out_hdata, st->node_id, 20u);
    memcpy(out_hdata + 20u, st->key_id, 32u);
    memcpy(out_hdata + 52u, st->client_pk, 32u);
    return true;
}

static bool x25519_dh(EVP_PKEY *priv, const uint8_t peer_pk[32], uint8_t out[32]) {
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer_pk, 32u);
    if (!peer) return false;
    EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new(priv, NULL);
    bool ok = false;
    size_t out_len = 32u;
    if (dctx &&
        EVP_PKEY_derive_init(dctx) == 1 &&
        EVP_PKEY_derive_set_peer(dctx, peer) == 1 &&
        EVP_PKEY_derive(dctx, out, &out_len) == 1 &&
        out_len == 32u) {
        uint8_t zero[32];
        memset(zero, 0, sizeof(zero));
        ok = (CRYPTO_memcmp(out, zero, 32u) != 0);
    }
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(peer);
    return ok;
}

static bool ntor_client_finish(ge_ntor_state_t *st, const uint8_t reply_hdata[64],
                               ge_tor_hop_t *out_hop) {
    static const char PROTOID[]  = "ntor-curve25519-sha256-1";
    static const char T_MAC[]    = "ntor-curve25519-sha256-1:mac";
    static const char T_KEY[]    = "ntor-curve25519-sha256-1:key_extract";
    static const char T_VERIFY[] = "ntor-curve25519-sha256-1:verify";
    static const char M_EXPAND[] = "ntor-curve25519-sha256-1:key_expand";

    const uint8_t *server_pk = reply_hdata;
    const uint8_t *server_auth = reply_hdata + 32u;

    uint8_t xy[32], xb[32];
    if (!x25519_dh(st->ephem_key, server_pk, xy) ||
        !x25519_dh(st->ephem_key, st->key_id, xb)) {
        return false;
    }

    /* secret_input = EXP(Y,x) | EXP(B,x) | ID | B | X | Y | PROTOID (204 bytes) */
    uint8_t secret_input[204];
    size_t p = 0;
    memcpy(secret_input + p, xy, 32u); p += 32u;
    memcpy(secret_input + p, xb, 32u); p += 32u;
    memcpy(secret_input + p, st->node_id, 20u); p += 20u;
    memcpy(secret_input + p, st->key_id, 32u); p += 32u;
    memcpy(secret_input + p, st->client_pk, 32u); p += 32u;
    memcpy(secret_input + p, server_pk, 32u); p += 32u;
    memcpy(secret_input + p, PROTOID, 24u); p += 24u;

    uint8_t key_seed[32], verify[32], expected_auth[32];
    bool ok = hmac_sha256((const uint8_t *)T_KEY, sizeof(T_KEY) - 1u,
                          secret_input, p, key_seed) &&
              hmac_sha256((const uint8_t *)T_VERIFY, sizeof(T_VERIFY) - 1u,
                          secret_input, p, verify);
    OPENSSL_cleanse(xy, sizeof(xy));
    OPENSSL_cleanse(xb, sizeof(xb));
    OPENSSL_cleanse(secret_input, sizeof(secret_input));
    if (!ok) return false;

    /* auth_input = verify | ID | B | Y | X | PROTOID | "Server" (178 bytes) */
    uint8_t auth_input[178];
    p = 0;
    memcpy(auth_input + p, verify, 32u); p += 32u;
    memcpy(auth_input + p, st->node_id, 20u); p += 20u;
    memcpy(auth_input + p, st->key_id, 32u); p += 32u;
    memcpy(auth_input + p, server_pk, 32u); p += 32u;
    memcpy(auth_input + p, st->client_pk, 32u); p += 32u;
    memcpy(auth_input + p, PROTOID, 24u); p += 24u;
    memcpy(auth_input + p, "Server", 6u); p += 6u;

    if (!hmac_sha256((const uint8_t *)T_MAC, sizeof(T_MAC) - 1u,
                     auth_input, p, expected_auth)) {
        OPENSSL_cleanse(key_seed, sizeof(key_seed));
        return false;
    }
    if (CRYPTO_memcmp(expected_auth, server_auth, 32u) != 0) {
        OPENSSL_cleanse(key_seed, sizeof(key_seed));
        return false;
    }

    /* HKDF-SHA256 expand with PRK = key_seed, info = M_EXPAND -> 72 bytes */
    uint8_t kmat[96];
    uint8_t tbuf[32 + sizeof(M_EXPAND)];
    const size_t info_len = sizeof(M_EXPAND) - 1u;

    /* K1 = HMAC(key_seed, M_EXPAND || 0x01) */
    memcpy(tbuf, M_EXPAND, info_len);
    tbuf[info_len] = 0x01u;
    if (!hmac_sha256(key_seed, 32u, tbuf, info_len + 1u, kmat)) {
        OPENSSL_cleanse(key_seed, sizeof(key_seed));
        return false;
    }
    /* K2 = HMAC(key_seed, K1 || M_EXPAND || 0x02) */
    memcpy(tbuf, kmat, 32u);
    memcpy(tbuf + 32u, M_EXPAND, info_len);
    tbuf[32u + info_len] = 0x02u;
    if (!hmac_sha256(key_seed, 32u, tbuf, 32u + info_len + 1u, kmat + 32u)) {
        OPENSSL_cleanse(key_seed, sizeof(key_seed));
        OPENSSL_cleanse(kmat, sizeof(kmat));
        return false;
    }
    /* K3 = HMAC(key_seed, K2 || M_EXPAND || 0x03) */
    memcpy(tbuf, kmat + 32u, 32u);
    memcpy(tbuf + 32u, M_EXPAND, info_len);
    tbuf[32u + info_len] = 0x03u;
    if (!hmac_sha256(key_seed, 32u, tbuf, 32u + info_len + 1u, kmat + 64u)) {
        OPENSSL_cleanse(key_seed, sizeof(key_seed));
        OPENSSL_cleanse(kmat, sizeof(kmat));
        return false;
    }
    OPENSSL_cleanse(key_seed, sizeof(key_seed));

    const uint8_t *df = kmat;        /* 20 bytes */
    const uint8_t *db = kmat + 20u;  /* 20 bytes */
    const uint8_t *kf = kmat + 40u;  /* 16 bytes */
    const uint8_t *kb = kmat + 56u;  /* 16 bytes */
    uint8_t zero_iv[16];
    memset(zero_iv, 0, sizeof(zero_iv));

    memset(out_hop, 0, sizeof(*out_hop));
    out_hop->fwd_cipher = EVP_CIPHER_CTX_new();
    out_hop->bwd_cipher = EVP_CIPHER_CTX_new();
    out_hop->fwd_digest = EVP_MD_CTX_new();
    out_hop->bwd_digest = EVP_MD_CTX_new();

    bool init_ok = out_hop->fwd_cipher && out_hop->bwd_cipher &&
                   out_hop->fwd_digest && out_hop->bwd_digest &&
                   EVP_EncryptInit_ex(out_hop->fwd_cipher, EVP_aes_128_ctr(), NULL, kf, zero_iv) == 1 &&
                   EVP_DecryptInit_ex(out_hop->bwd_cipher, EVP_aes_128_ctr(), NULL, kb, zero_iv) == 1 &&
                   EVP_DigestInit_ex(out_hop->fwd_digest, EVP_sha1(), NULL) == 1 &&
                   EVP_DigestUpdate(out_hop->fwd_digest, df, 20u) == 1 &&
                   EVP_DigestInit_ex(out_hop->bwd_digest, EVP_sha1(), NULL) == 1 &&
                   EVP_DigestUpdate(out_hop->bwd_digest, db, 20u) == 1;

    OPENSSL_cleanse(kmat, sizeof(kmat));
    if (!init_ok) {
        hop_free(out_hop);
        return false;
    }
    return true;
}

static void ntor_state_free(ge_ntor_state_t *st) {
    EVP_PKEY_free(st->ephem_key);
    st->ephem_key = NULL;
}

/*
 * Builds and onion-encrypts a 514-byte RELAY (or RELAY_EARLY) cell addressed
 * to `target_hop` (0-indexed, <= circ->num_hops - 1).
 */
static bool build_relay_cell(ge_tor_circuit_t *circ, int target_hop,
                             uint8_t cell_cmd, uint8_t relay_cmd,
                             uint16_t stream_id,
                             const uint8_t *data, uint16_t data_len,
                             uint8_t out_cell[GE_TOR_FIXED_CELL_LEN]) {
    if (target_hop < 0 || target_hop >= circ->num_hops || data_len > GE_TOR_RELAY_DATA_MAX) {
        return false;
    }
    uint8_t payload[GE_TOR_CELL_PAYLOAD_LEN];
    memset(payload, 0, sizeof(payload));
    payload[0] = relay_cmd;
    /* Recognized = 0 (bytes 1..2) */
    write_be16(payload + 3, stream_id);
    /* Digest = 0 (bytes 5..8) */
    write_be16(payload + 9, data_len);
    if (data_len > 0u && data) {
        memcpy(payload + GE_TOR_RELAY_HDR_LEN, data, data_len);
    }

    /* Update running forward SHA-1 digest at target_hop and stamp first 4 bytes */
    if (EVP_DigestUpdate(circ->hops[target_hop].fwd_digest, payload, sizeof(payload)) != 1) {
        return false;
    }
    EVP_MD_CTX *tmp = EVP_MD_CTX_new();
    if (!tmp) return false;
    uint8_t dig[20];
    unsigned int dlen = 0;
    bool dok = EVP_MD_CTX_copy_ex(tmp, circ->hops[target_hop].fwd_digest) == 1 &&
               EVP_DigestFinal_ex(tmp, dig, &dlen) == 1 && dlen == 20u;
    EVP_MD_CTX_free(tmp);
    if (!dok) return false;
    memcpy(payload + 5, dig, 4u);

    /* Onion-encrypt from innermost hop (target_hop) down to hop 0 */
    for (int h = target_hop; h >= 0; --h) {
        int outl = 0;
        if (EVP_EncryptUpdate(circ->hops[h].fwd_cipher, payload, &outl,
                              payload, (int)sizeof(payload)) != 1 ||
            outl != (int)sizeof(payload)) {
            return false;
        }
    }

    write_be32(out_cell, circ->circ_id);
    out_cell[4] = cell_cmd;
    memcpy(out_cell + 5, payload, sizeof(payload));
    return true;
}

/*
 * Onion-decrypts a received 509-byte RELAY payload, recognizing the originating
 * hop and committing its backward SHA-1 digest. Writes the full 20-byte running
 * backward digest into `out_full_digest[20]` (for authenticated SENDME v1).
 */
static int decrypt_relay_payload(ge_tor_circuit_t *circ,
                                 uint8_t payload[GE_TOR_CELL_PAYLOAD_LEN],
                                 uint8_t out_full_digest[20]) {
    EVP_MD_CTX *tmp = EVP_MD_CTX_new();
    if (!tmp) return -1;

    for (int h = 0; h < circ->num_hops; ++h) {
        int outl = 0;
        if (EVP_DecryptUpdate(circ->hops[h].bwd_cipher, payload, &outl,
                              payload, GE_TOR_CELL_PAYLOAD_LEN) != 1 ||
            outl != (int)GE_TOR_CELL_PAYLOAD_LEN) {
            EVP_MD_CTX_free(tmp);
            return -1;
        }
        if (payload[1] == 0u && payload[2] == 0u) {
            uint8_t cell_dig[4];
            memcpy(cell_dig, payload + 5, 4u);
            memset(payload + 5, 0, 4u);

            uint8_t full_dig[20];
            unsigned int dlen = 0;
            bool ok = EVP_MD_CTX_copy_ex(tmp, circ->hops[h].bwd_digest) == 1 &&
                      EVP_DigestUpdate(tmp, payload, GE_TOR_CELL_PAYLOAD_LEN) == 1;
            if (ok) {
                EVP_MD_CTX *fin = EVP_MD_CTX_new();
                if (fin &&
                    EVP_MD_CTX_copy_ex(fin, tmp) == 1 &&
                    EVP_DigestFinal_ex(fin, full_dig, &dlen) == 1 &&
                    dlen == 20u &&
                    memcmp(full_dig, cell_dig, 4u) == 0) {
                    (void)EVP_MD_CTX_copy_ex(circ->hops[h].bwd_digest, tmp);
                    memcpy(payload + 5, cell_dig, 4u);
                    if (out_full_digest) memcpy(out_full_digest, full_dig, 20u);
                    EVP_MD_CTX_free(fin);
                    EVP_MD_CTX_free(tmp);
                    return h;
                }
                EVP_MD_CTX_free(fin);
            }
            memcpy(payload + 5, cell_dig, 4u);
        }
    }

    EVP_MD_CTX_free(tmp);
    return -1;
}

/* Synchronous cell reader used only during circuit construction (before reactor starts). */
static bool read_fixed_cell_sync(ge_tor_circuit_t *circ, uint8_t *out_cmd,
                                 uint32_t *out_cid, uint8_t out_payload[GE_TOR_CELL_PAYLOAD_LEN],
                                 int64_t deadline_ms) {
    while (1) {
        uint8_t hdr[5];
        if (!ssl_read_exact(circ->ssl, circ->sock_fd, hdr, 5u, deadline_ms)) return false;
        uint32_t cid = read_be32(hdr);
        uint8_t cmd = hdr[4];
        if (cmd == GE_TOR_CMD_VERSIONS || cmd >= 128u) {
            uint8_t lb[2];
            if (!ssl_read_exact(circ->ssl, circ->sock_fd, lb, 2u, deadline_ms)) return false;
            uint16_t plen = read_be16(lb);
            if (plen > 0u) {
                uint8_t *skip = (uint8_t *)malloc(plen);
                if (!skip || !ssl_read_exact(circ->ssl, circ->sock_fd, skip, plen, deadline_ms)) {
                    free(skip);
                    return false;
                }
                free(skip);
            }
            continue;
        }
        if (!ssl_read_exact(circ->ssl, circ->sock_fd, out_payload,
                            GE_TOR_CELL_PAYLOAD_LEN, deadline_ms)) {
            return false;
        }
        if (cmd == GE_TOR_CMD_PADDING || cmd == GE_TOR_CMD_PADDING_NEG) {
            continue;
        }
        *out_cid = cid;
        *out_cmd = cmd;
        return true;
    }
}

static bool circuit_extend_hop(ge_tor_circuit_t *circ, const ge_tor_relay_t *next_relay,
                               int64_t deadline_ms) {
    ge_ntor_state_t ntor;
    uint8_t hdata[84];
    if (!ntor_client_init(&ntor, next_relay, hdata)) return false;

    /* Build EXTEND2 body: NSPEC + link specifiers + HTYPE(0x0002) + HLEN(84) + HDATA(84) */
    uint8_t ext_body[256];
    size_t p = 0;
    uint8_t nspec = next_relay->has_ed25519 ? 3u : 2u;
    ext_body[p++] = nspec;

    /* Spec 0: IPv4 + ORPort */
    ext_body[p++] = 0x00u;
    ext_body[p++] = 6u;
    write_be32(ext_body + p, next_relay->ipv4_host); p += 4u;
    write_be16(ext_body + p, next_relay->orport); p += 2u;

    /* Spec 2: Legacy RSA ID */
    ext_body[p++] = 0x02u;
    ext_body[p++] = 20u;
    memcpy(ext_body + p, next_relay->rsa_id, 20u); p += 20u;

    /* Spec 3: Ed25519 ID (required by modern Tor relays) */
    if (next_relay->has_ed25519) {
        ext_body[p++] = 0x03u;
        ext_body[p++] = 32u;
        memcpy(ext_body + p, next_relay->ed25519_id, 32u); p += 32u;
    }

    write_be16(ext_body + p, 0x0002u); p += 2u; /* ntor */
    write_be16(ext_body + p, 84u); p += 2u;
    memcpy(ext_body + p, hdata, 84u); p += 84u;

    uint8_t cell[GE_TOR_FIXED_CELL_LEN];
    if (!build_relay_cell(circ, circ->num_hops - 1, GE_TOR_CMD_RELAY_EARLY,
                          GE_TOR_RELAY_EXTEND2, 0u, ext_body, (uint16_t)p, cell) ||
        !ssl_write_exact(circ->ssl, circ->sock_fd, cell, sizeof(cell), deadline_ms)) {
        ntor_state_free(&ntor);
        return false;
    }

    /* Wait for RELAY_EXTENDED2 */
    while (1) {
        uint8_t rcmd = 0;
        uint32_t rcid = 0;
        uint8_t rpay[GE_TOR_CELL_PAYLOAD_LEN];
        if (!read_fixed_cell_sync(circ, &rcmd, &rcid, rpay, deadline_ms)) {
            ntor_state_free(&ntor);
            return false;
        }
        if (rcid != circ->circ_id) continue;
        if (rcmd == GE_TOR_CMD_DESTROY) {
            ntor_state_free(&ntor);
            return false;
        }
        if (rcmd != GE_TOR_CMD_RELAY) continue;

        int hop = decrypt_relay_payload(circ, rpay, NULL);
        if (hop != circ->num_hops - 1) {
            ntor_state_free(&ntor);
            return false;
        }
        uint8_t relay_cmd = rpay[0];
        uint16_t rlen = read_be16(rpay + 9);
        if (relay_cmd != GE_TOR_RELAY_EXTENDED2 || rlen < 66u) {
            ntor_state_free(&ntor);
            return false;
        }
        uint16_t hlen = read_be16(rpay + GE_TOR_RELAY_HDR_LEN);
        if (hlen != 64u || (size_t)rlen < 2u + 64u) {
            ntor_state_free(&ntor);
            return false;
        }
        bool ok = ntor_client_finish(&ntor, rpay + GE_TOR_RELAY_HDR_LEN + 2u,
                                     &circ->hops[circ->num_hops]);
        ntor_state_free(&ntor);
        if (!ok) return false;
        circ->num_hops++;
        return true;
    }
}

/* =========================================================================
 * Per-Circuit Reactor Thread (Stream Mux + Authenticated SENDME v1)
 * ========================================================================= */

static void wake_circuit(ge_tor_circuit_t *circ) {
    uint8_t b = 1u;
    ssize_t r = write(circ->wake_pipe[1], &b, 1u);
    (void)r;
}

static bool tls_out_queue(ge_tor_circuit_t *circ, const uint8_t *data, size_t len) {
    if (circ->tls_out_off > 0u && circ->tls_out_off == circ->tls_out_len) {
        circ->tls_out_off = 0u;
        circ->tls_out_len = 0u;
    }
    if (circ->tls_out_len + len > circ->tls_out_cap) {
        /* Compact first if useful */
        if (circ->tls_out_off > 0u) {
            size_t rem = circ->tls_out_len - circ->tls_out_off;
            memmove(circ->tls_out, circ->tls_out + circ->tls_out_off, rem);
            circ->tls_out_off = 0u;
            circ->tls_out_len = rem;
        }
        if (circ->tls_out_len + len > circ->tls_out_cap) {
            size_t ncap = circ->tls_out_cap ? circ->tls_out_cap * 2u : 16384u;
            while (ncap < circ->tls_out_len + len) ncap *= 2u;
            if (ncap > 8u * 1024u * 1024u) return false;
            uint8_t *nb = (uint8_t *)realloc(circ->tls_out, ncap);
            if (!nb) return false;
            circ->tls_out = nb;
            circ->tls_out_cap = ncap;
        }
    }
    memcpy(circ->tls_out + circ->tls_out_len, data, len);
    circ->tls_out_len += len;
    return true;
}

static bool stream_out_queue(ge_tor_stream_t *st, const uint8_t *data, size_t len) {
    if (len == 0u) return true;
    if (st->out_off > 0u && st->out_off == st->out_len) {
        st->out_off = 0u;
        st->out_len = 0u;
    }
    if (st->out_len + len > st->out_cap) {
        if (st->out_off > 0u) {
            size_t rem = st->out_len - st->out_off;
            memmove(st->out_buf, st->out_buf + st->out_off, rem);
            st->out_off = 0u;
            st->out_len = rem;
        }
        if (st->out_len + len > st->out_cap) {
            size_t ncap = st->out_cap ? st->out_cap * 2u : 16384u;
            while (ncap < st->out_len + len) ncap *= 2u;
            if (ncap > 4u * 1024u * 1024u) return false;
            uint8_t *nb = (uint8_t *)realloc(st->out_buf, ncap);
            if (!nb) return false;
            st->out_buf = nb;
            st->out_cap = ncap;
        }
    }
    memcpy(st->out_buf + st->out_len, data, len);
    st->out_len += len;
    return true;
}

static void reactor_close_stream_locked(ge_tor_circuit_t *circ, ge_tor_stream_t *st,
                                        bool send_end_to_tor, int err_code, const char *err_msg) {
    if (st->state == STREAM_UNUSED || st->state == STREAM_CLOSED) return;

    if (send_end_to_tor && circ->alive && circ->num_hops > 0) {
        uint8_t reason = GE_TOR_END_REASON_DONE;
        uint8_t cell[GE_TOR_FIXED_CELL_LEN];
        if (build_relay_cell(circ, circ->num_hops - 1, GE_TOR_CMD_RELAY,
                             GE_TOR_RELAY_END, st->stream_id, &reason, 1u, cell)) {
            (void)tls_out_queue(circ, cell, sizeof(cell));
        }
    }

    if (st->connect_result == 0) {
        st->connect_result = err_code < 0 ? err_code : GE_TOR_ERR_OTHER;
        snprintf(st->connect_err, sizeof(st->connect_err), "%s",
                 err_msg ? err_msg : "tor stream closed");
        pthread_cond_broadcast(&st->connect_cond);
    }

    if (st->local_fd >= 0) {
        close(st->local_fd);
        st->local_fd = -1;
    }
    free(st->out_buf);
    st->out_buf = NULL;
    st->out_off = 0u;
    st->out_len = 0u;
    st->out_cap = 0u;
    st->state = STREAM_UNUSED;
    if (circ->active_streams > 0u) circ->active_streams--;
}

static void reactor_handle_cell_locked(ge_tor_circuit_t *circ, uint32_t cid,
                                       uint8_t cmd, uint8_t *payload, size_t plen) {
    if (cmd == GE_TOR_CMD_PADDING || cmd == GE_TOR_CMD_VPADDING ||
        cmd == GE_TOR_CMD_PADDING_NEG) {
        return;
    }
    if (cid != circ->circ_id) return;
    if (cmd == GE_TOR_CMD_DESTROY) {
        circ->alive = false;
        return;
    }
    if (cmd != GE_TOR_CMD_RELAY || plen != GE_TOR_CELL_PAYLOAD_LEN) return;

    uint8_t full_dig[20];
    int hop = decrypt_relay_payload(circ, payload, full_dig);
    if (hop < 0) {
        circ->alive = false;
        return;
    }

    uint8_t rcmd = payload[0];
    uint16_t sid = read_be16(payload + 3);
    uint16_t rlen = read_be16(payload + 9);
    if (rlen > GE_TOR_RELAY_DATA_MAX) {
        circ->alive = false;
        return;
    }
    const uint8_t *rdata = payload + GE_TOR_RELAY_HDR_LEN;

    /* Circuit-level SENDME (sid == 0) */
    if (rcmd == GE_TOR_RELAY_SENDME && sid == 0u) {
        circ->circ_send_window += GE_TOR_CIRC_SENDME_INC;
        return;
    }

    /* Locate stream by stream_id */
    ge_tor_stream_t *st = NULL;
    for (size_t i = 0; i < GE_TOR_MAX_STREAMS_PER_CIRC; ++i) {
        if (circ->streams[i].state != STREAM_UNUSED &&
            circ->streams[i].stream_id == sid) {
            st = &circ->streams[i];
            break;
        }
    }

    /* Circuit-level authenticated SENDME v1 accounting applies to ALL received RELAY_DATA */
    if (rcmd == GE_TOR_RELAY_DATA) {
        circ->circ_recv_since_sendme++;
        if (circ->circ_recv_since_sendme >= GE_TOR_CIRC_SENDME_INC) {
            circ->circ_recv_since_sendme = 0;
            uint8_t sendme_body[23];
            sendme_body[0] = 0x01u; /* version 1 */
            write_be16(sendme_body + 1u, 20u);
            memcpy(sendme_body + 3u, full_dig, 20u);
            uint8_t scell[GE_TOR_FIXED_CELL_LEN];
            if (build_relay_cell(circ, circ->num_hops - 1, GE_TOR_CMD_RELAY,
                                 GE_TOR_RELAY_SENDME, 0u, sendme_body, 23u, scell)) {
                (void)tls_out_queue(circ, scell, sizeof(scell));
            }
        }
    }

    if (!st) return;

    if (rcmd == GE_TOR_RELAY_CONNECTED) {
        if (st->state == STREAM_CONNECTING) {
            st->state = STREAM_OPEN;
            st->connect_result = 1;
            pthread_cond_broadcast(&st->connect_cond);
        }
    } else if (rcmd == GE_TOR_RELAY_END) {
        uint8_t reason = rlen >= 1u ? rdata[0] : 1u;
        if (st->state == STREAM_CONNECTING) {
            int ec = GE_TOR_ERR_OTHER;
            const char *msg = "tor relay end";
            if (reason == GE_TOR_END_REASON_CONNECTREFUSED) {
                ec = GE_TOR_ERR_CONN_REFUSED;
                msg = "tor destination connection refused";
            } else if (reason == GE_TOR_END_REASON_EXITPOLICY) {
                ec = GE_TOR_ERR_EXIT_POLICY;
                msg = "tor exit policy rejected destination";
            } else if (reason == GE_TOR_END_REASON_TIMEOUT) {
                ec = GE_TOR_ERR_TIMEOUT;
                msg = "tor destination connect timed out";
            } else if (reason == 2u) {
                msg = "tor exit DNS resolve failed";
            }
            reactor_close_stream_locked(circ, st, false, ec, msg);
        } else {
            /* Drain any buffered data to local_fd before closing */
            st->eof_from_tor = true;
            if (st->out_len == st->out_off) {
                reactor_close_stream_locked(circ, st, false, GE_TOR_ERR_OTHER, "tor stream eof");
            }
        }
    } else if (rcmd == GE_TOR_RELAY_DATA) {
        if (st->state == STREAM_OPEN) {
            if (!stream_out_queue(st, rdata, rlen)) {
                reactor_close_stream_locked(circ, st, true, GE_TOR_ERR_OTHER, "stream buffer overflow");
                return;
            }
            st->recv_since_sendme++;
            if (st->recv_since_sendme >= GE_TOR_STREAM_SENDME_INC) {
                st->recv_since_sendme = 0;
                st->pending_stream_sendmes++;
            }
            /* Only flush stream SENDME if local write queue is below soft cap */
            if (st->pending_stream_sendmes > 0 &&
                (st->out_len - st->out_off) < GE_TOR_STREAM_OUTBUF_SOFT) {
                while (st->pending_stream_sendmes > 0) {
                    uint8_t scell[GE_TOR_FIXED_CELL_LEN];
                    if (build_relay_cell(circ, circ->num_hops - 1, GE_TOR_CMD_RELAY,
                                         GE_TOR_RELAY_SENDME, st->stream_id, NULL, 0u, scell)) {
                        (void)tls_out_queue(circ, scell, sizeof(scell));
                    }
                    st->pending_stream_sendmes--;
                }
            }
        }
    } else if (rcmd == GE_TOR_RELAY_SENDME) {
        st->send_window += GE_TOR_STREAM_SENDME_INC;
    }
}

/* Non-blocking TLS cell reader; returns false if TLS connection died. */
static bool reactor_pump_tls_read_locked(ge_tor_circuit_t *circ, bool *want_write) {
    while (circ->alive && !circ->stopping) {
        if (circ->in_body_need == 0u) {
            /* Reading cell header: 5 bytes first, then +2 bytes if variable-length */
            if (circ->in_hdr_need == 0u) {
                circ->in_hdr_pos = 0u;
                circ->in_hdr_need = 5u;
            }
            while (circ->in_hdr_pos < circ->in_hdr_need) {
                int r = ssl_read_nosigpipe(circ->ssl, circ->in_hdr + circ->in_hdr_pos,
                                           (int)(circ->in_hdr_need - circ->in_hdr_pos));
                if (r > 0) {
                    circ->in_hdr_pos += (size_t)r;
                    continue;
                }
                int err = SSL_get_error(circ->ssl, r);
                if (err == SSL_ERROR_WANT_READ) return true;
                if (err == SSL_ERROR_WANT_WRITE) { *want_write = true; return true; }
                return false;
            }
            if (circ->in_hdr_need == 5u) {
                circ->in_circ_id = read_be32(circ->in_hdr);
                circ->in_cmd = circ->in_hdr[4];
                if (circ->in_cmd == GE_TOR_CMD_VERSIONS || circ->in_cmd >= 128u) {
                    circ->in_hdr_need = 7u;
                    continue;
                } else {
                    circ->in_body_need = GE_TOR_CELL_PAYLOAD_LEN;
                    circ->in_body_pos = 0u;
                }
            } else {
                uint16_t vlen = read_be16(circ->in_hdr + 5);
                if (vlen == 0u) {
                    reactor_handle_cell_locked(circ, circ->in_circ_id, circ->in_cmd, NULL, 0u);
                    circ->in_hdr_need = 0u;
                    continue;
                }
                circ->in_body_need = vlen;
                circ->in_body_pos = 0u;
            }
            if (circ->in_body_need > circ->in_body_cap) {
                uint8_t *nb = (uint8_t *)realloc(circ->in_body, circ->in_body_need);
                if (!nb) return false;
                circ->in_body = nb;
                circ->in_body_cap = circ->in_body_need;
            }
        }

        while (circ->in_body_pos < circ->in_body_need) {
            int r = ssl_read_nosigpipe(circ->ssl, circ->in_body + circ->in_body_pos,
                                       (int)(circ->in_body_need - circ->in_body_pos));
            if (r > 0) {
                circ->in_body_pos += (size_t)r;
                continue;
            }
            int err = SSL_get_error(circ->ssl, r);
            if (err == SSL_ERROR_WANT_READ) return true;
            if (err == SSL_ERROR_WANT_WRITE) { *want_write = true; return true; }
            return false;
        }

        size_t blen = circ->in_body_need;
        circ->in_body_need = 0u;
        circ->in_body_pos = 0u;
        circ->in_hdr_need = 0u;
        circ->in_hdr_pos = 0u;

        reactor_handle_cell_locked(circ, circ->in_circ_id, circ->in_cmd, circ->in_body, blen);
    }
    return circ->alive;
}

static bool reactor_pump_tls_write_locked(ge_tor_circuit_t *circ, bool *want_read, bool *want_write) {
    while (circ->tls_out_off < circ->tls_out_len) {
        size_t rem = circ->tls_out_len - circ->tls_out_off;
        int chunk = rem > 16384u ? 16384 : (int)rem;
        int w = ssl_write_nosigpipe(circ->ssl, circ->tls_out + circ->tls_out_off, chunk);
        if (w > 0) {
            circ->tls_out_off += (size_t)w;
            if (circ->tls_out_off == circ->tls_out_len) {
                circ->tls_out_off = 0u;
                circ->tls_out_len = 0u;
            }
            continue;
        }
        int err = SSL_get_error(circ->ssl, w);
        if (err == SSL_ERROR_WANT_WRITE) { *want_write = true; return true; }
        if (err == SSL_ERROR_WANT_READ) { *want_read = true; return true; }
        return false;
    }
    return true;
}

static void *circuit_reactor_main(void *arg) {
    ge_tor_circuit_t *circ = (ge_tor_circuit_t *)arg;

    /* Block SIGPIPE on reactor thread */
    sigset_t sigset;
    sigemptyset(&sigset);
    sigaddset(&sigset, SIGPIPE);
    (void)pthread_sigmask(SIG_BLOCK, &sigset, NULL);

    struct pollfd pfds[2 + GE_TOR_MAX_STREAMS_PER_CIRC];
    int pfd_stream_idx[2 + GE_TOR_MAX_STREAMS_PER_CIRC];

    while (1) {
        pthread_mutex_lock(&circ->mu);

        if (circ->stopping || !circ->alive) {
            pthread_mutex_unlock(&circ->mu);
            break;
        }
        if (circ->ephemeral && circ->had_stream && circ->active_streams == 0u) {
            pthread_mutex_unlock(&circ->mu);
            break;
        }

        /* 1. Enqueue RELAY_BEGIN for any newly registered streams */
        for (size_t i = 0; i < GE_TOR_MAX_STREAMS_PER_CIRC; ++i) {
            ge_tor_stream_t *st = &circ->streams[i];
            if (st->state == STREAM_PENDING_BEGIN) {
                uint8_t bpay[300];
                int n = snprintf((char *)bpay, sizeof(bpay) - 5u, "%s:%u",
                                 st->target_host, (unsigned)st->target_port);
                if (n <= 0 || (size_t)n + 5u > GE_TOR_RELAY_DATA_MAX) {
                    reactor_close_stream_locked(circ, st, false, GE_TOR_ERR_OTHER,
                                                "invalid begin target");
                    continue;
                }
                bpay[n] = '\0';
                write_be32(bpay + n + 1, 0u); /* flags = 0 */
                uint8_t cell[GE_TOR_FIXED_CELL_LEN];
                if (!build_relay_cell(circ, circ->num_hops - 1, GE_TOR_CMD_RELAY,
                                      GE_TOR_RELAY_BEGIN, st->stream_id,
                                      bpay, (uint16_t)(n + 5), cell) ||
                    !tls_out_queue(circ, cell, sizeof(cell))) {
                    reactor_close_stream_locked(circ, st, false, GE_TOR_ERR_OTHER,
                                                "failed to enqueue RELAY_BEGIN");
                    continue;
                }
                st->state = STREAM_CONNECTING;
            }
        }

        /* 2. Pump any TLS pending reads & queued writes before blocking in poll() */
        bool tls_want_read = false;
        bool tls_want_write = false;
        if (!reactor_pump_tls_write_locked(circ, &tls_want_read, &tls_want_write)) {
            circ->alive = false;
            pthread_mutex_unlock(&circ->mu);
            break;
        }
        if (SSL_pending(circ->ssl) > 0) {
            if (!reactor_pump_tls_read_locked(circ, &tls_want_write)) {
                circ->alive = false;
                pthread_mutex_unlock(&circ->mu);
                break;
            }
            if (!reactor_pump_tls_write_locked(circ, &tls_want_read, &tls_want_write)) {
                circ->alive = false;
                pthread_mutex_unlock(&circ->mu);
                break;
            }
        }

        /* Re-check after draining */
        if (circ->stopping || !circ->alive ||
            (circ->ephemeral && circ->had_stream && circ->active_streams == 0u)) {
            pthread_mutex_unlock(&circ->mu);
            break;
        }

        /* 3. Build pollfd set */
        nfds_t nfds = 0;
        pfds[nfds].fd = circ->wake_pipe[0];
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        pfd_stream_idx[nfds] = -1;
        nfds++;

        pfds[nfds].fd = circ->sock_fd;
        pfds[nfds].events = POLLIN;
        if (circ->tls_out_off < circ->tls_out_len || tls_want_write) {
            pfds[nfds].events |= POLLOUT;
        }
        pfds[nfds].revents = 0;
        pfd_stream_idx[nfds] = -2;
        nfds++;

        for (size_t i = 0; i < GE_TOR_MAX_STREAMS_PER_CIRC; ++i) {
            ge_tor_stream_t *st = &circ->streams[i];
            if (st->state != STREAM_OPEN || st->local_fd < 0) continue;
            short ev = 0;
            if (!st->eof_from_tor && circ->circ_send_window > 0 && st->send_window > 0) {
                ev |= POLLIN;
            }
            if (st->out_off < st->out_len) {
                ev |= POLLOUT;
            }
            if (ev != 0) {
                pfds[nfds].fd = st->local_fd;
                pfds[nfds].events = ev;
                pfds[nfds].revents = 0;
                pfd_stream_idx[nfds] = (int)i;
                nfds++;
            }
        }
        pthread_mutex_unlock(&circ->mu);

        int prc = poll(pfds, nfds, 1000);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (prc == 0) continue;

        pthread_mutex_lock(&circ->mu);
        if (circ->stopping || !circ->alive) {
            pthread_mutex_unlock(&circ->mu);
            break;
        }

        /* Drain wake pipe */
        if (pfds[0].revents & POLLIN) {
            uint8_t drain[64];
            while (read(circ->wake_pipe[0], drain, sizeof(drain)) > 0) {}
        }

        /* Handle Guard TLS socket */
        if (pfds[1].revents & (POLLERR | POLLHUP | POLLNVAL)) {
            /* Try reading any last buffered cells first */
            bool ww = false;
            if (!reactor_pump_tls_read_locked(circ, &ww)) {
                circ->alive = false;
            }
            if (pfds[1].revents & (POLLERR | POLLNVAL)) {
                circ->alive = false;
            }
        } else {
            bool wr = false, ww = false;
            if (pfds[1].revents & POLLIN) {
                if (!reactor_pump_tls_read_locked(circ, &ww)) {
                    circ->alive = false;
                }
            }
            if (circ->alive && (pfds[1].revents & POLLOUT)) {
                if (!reactor_pump_tls_write_locked(circ, &wr, &ww)) {
                    circ->alive = false;
                }
            }
        }

        /* Handle stream socketpairs */
        for (nfds_t k = 2; k < nfds && circ->alive; ++k) {
            int sidx = pfd_stream_idx[k];
            if (sidx < 0) continue;
            ge_tor_stream_t *st = &circ->streams[sidx];
            if (st->state != STREAM_OPEN || st->local_fd < 0) continue;

            /* Write buffered Tor data to caller's socketpair */
            if (pfds[k].revents & POLLOUT) {
                while (st->out_off < st->out_len) {
                    ssize_t w = send(st->local_fd, st->out_buf + st->out_off,
                                     st->out_len - st->out_off, MSG_NOSIGNAL);
                    if (w > 0) {
                        st->out_off += (size_t)w;
                        continue;
                    }
                    if (w < 0 && errno == EINTR) continue;
                    if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                    /* Caller closed or errored */
                    reactor_close_stream_locked(circ, st, true, GE_TOR_ERR_OTHER, "local peer closed");
                    break;
                }
                if (st->state == STREAM_OPEN) {
                    if (st->out_off == st->out_len) {
                        st->out_off = 0u;
                        st->out_len = 0u;
                    }
                    if (st->pending_stream_sendmes > 0 &&
                        (st->out_len - st->out_off) < GE_TOR_STREAM_OUTBUF_LOW) {
                        while (st->pending_stream_sendmes > 0) {
                            uint8_t scell[GE_TOR_FIXED_CELL_LEN];
                            if (build_relay_cell(circ, circ->num_hops - 1, GE_TOR_CMD_RELAY,
                                                 GE_TOR_RELAY_SENDME, st->stream_id,
                                                 NULL, 0u, scell)) {
                                (void)tls_out_queue(circ, scell, sizeof(scell));
                            }
                            st->pending_stream_sendmes--;
                        }
                    }
                    if (st->eof_from_tor && st->out_off == st->out_len) {
                        reactor_close_stream_locked(circ, st, false, GE_TOR_ERR_OTHER, "eof");
                        continue;
                    }
                }
            }

            if (st->state != STREAM_OPEN) continue;

            /* Read caller data from socketpair and wrap into RELAY_DATA cells */
            if (pfds[k].revents & (POLLIN | POLLHUP | POLLERR)) {
                int cells_this_turn = 0;
                while (cells_this_turn < 16 &&
                       circ->circ_send_window > 0 &&
                       st->send_window > 0) {
                    uint8_t rbuf[GE_TOR_RELAY_DATA_MAX];
                    ssize_t r = recv(st->local_fd, rbuf, sizeof(rbuf), 0);
                    if (r > 0) {
                        uint8_t cell[GE_TOR_FIXED_CELL_LEN];
                        if (!build_relay_cell(circ, circ->num_hops - 1, GE_TOR_CMD_RELAY,
                                              GE_TOR_RELAY_DATA, st->stream_id,
                                              rbuf, (uint16_t)r, cell) ||
                            !tls_out_queue(circ, cell, sizeof(cell))) {
                            reactor_close_stream_locked(circ, st, true, GE_TOR_ERR_OTHER,
                                                        "relay cell encode failed");
                            break;
                        }
                        circ->circ_send_window--;
                        st->send_window--;
                        cells_this_turn++;
                    } else if (r == 0) {
                        reactor_close_stream_locked(circ, st, true, GE_TOR_ERR_OTHER,
                                                    "local eof");
                        break;
                    } else {
                        if (errno == EINTR) continue;
                        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                        reactor_close_stream_locked(circ, st, true, GE_TOR_ERR_OTHER,
                                                    "local read error");
                        break;
                    }
                }
            }
        }

        /* Flush newly generated outbound cells immediately */
        if (circ->alive && circ->tls_out_off < circ->tls_out_len) {
            bool wr = false, ww = false;
            if (!reactor_pump_tls_write_locked(circ, &wr, &ww)) {
                circ->alive = false;
            }
        }

        pthread_mutex_unlock(&circ->mu);
    }

    /* Clean teardown */
    pthread_mutex_lock(&circ->mu);
    if (circ->alive && circ->ssl) {
        uint8_t destroy_cell[GE_TOR_FIXED_CELL_LEN];
        memset(destroy_cell, 0, sizeof(destroy_cell));
        write_be32(destroy_cell, circ->circ_id);
        destroy_cell[4] = GE_TOR_CMD_DESTROY;
        (void)ssl_write_nosigpipe(circ->ssl, destroy_cell, (int)sizeof(destroy_cell));
    }
    circ->alive = false;
    for (size_t i = 0; i < GE_TOR_MAX_STREAMS_PER_CIRC; ++i) {
        if (circ->streams[i].state != STREAM_UNUSED) {
            reactor_close_stream_locked(circ, &circ->streams[i], false,
                                        GE_TOR_ERR_OTHER, "tor circuit closed");
        }
    }
    if (circ->ssl) {
        SSL_free(circ->ssl);
        circ->ssl = NULL;
    }
    if (circ->ssl_ctx) {
        SSL_CTX_free(circ->ssl_ctx);
        circ->ssl_ctx = NULL;
    }
    if (circ->sock_fd >= 0) {
        close(circ->sock_fd);
        circ->sock_fd = -1;
    }
    pthread_mutex_unlock(&circ->mu);
    return NULL;
}

static void circuit_destroy(ge_tor_circuit_t *circ) {
    if (!circ) return;
    if (circ->thread_started && !circ->joined) {
        pthread_mutex_lock(&circ->mu);
        circ->stopping = true;
        pthread_mutex_unlock(&circ->mu);
        wake_circuit(circ);
        pthread_join(circ->thread, NULL);
        circ->joined = true;
    }
    for (int i = 0; i < 3; ++i) {
        hop_free(&circ->hops[i]);
    }
    for (size_t i = 0; i < GE_TOR_MAX_STREAMS_PER_CIRC; ++i) {
        if (circ->streams[i].local_fd >= 0) close(circ->streams[i].local_fd);
        free(circ->streams[i].out_buf);
        pthread_cond_destroy(&circ->streams[i].connect_cond);
    }
    if (circ->ssl) SSL_free(circ->ssl);
    if (circ->ssl_ctx) SSL_CTX_free(circ->ssl_ctx);
    if (circ->sock_fd >= 0) close(circ->sock_fd);
    if (circ->wake_pipe[0] >= 0) close(circ->wake_pipe[0]);
    if (circ->wake_pipe[1] >= 0) close(circ->wake_pipe[1]);
    free(circ->tls_out);
    free(circ->in_body);
    pthread_mutex_destroy(&circ->mu);
    free(circ);
}

static ge_tor_circuit_t *circuit_alloc(bool ephemeral) {
    ge_tor_circuit_t *circ = (ge_tor_circuit_t *)calloc(1u, sizeof(ge_tor_circuit_t));
    if (!circ) return NULL;
    circ->sock_fd = -1;
    circ->wake_pipe[0] = -1;
    circ->wake_pipe[1] = -1;
    circ->ephemeral = ephemeral;
    circ->next_stream_id = 1u;
    circ->circ_send_window = GE_TOR_CIRC_WINDOW_INIT;

    if (pipe2(circ->wake_pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
        free(circ);
        return NULL;
    }
    pthread_mutex_init(&circ->mu, NULL);
    for (size_t i = 0; i < GE_TOR_MAX_STREAMS_PER_CIRC; ++i) {
        circ->streams[i].local_fd = -1;
        pthread_cond_init(&circ->streams[i].connect_cond, NULL);
    }
    return circ;
}

/* =========================================================================
 * Relay Selection & 3-Hop Circuit Construction
 * ========================================================================= */

static bool same_slash16(uint32_t ip_a, uint32_t ip_b) {
    return (ip_a & 0xFFFF0000u) == (ip_b & 0xFFFF0000u);
}

static bool same_relay_or_subnet(const ge_tor_relay_t *a, const ge_tor_relay_t *b) {
    return memcmp(a->rsa_id, b->rsa_id, 20u) == 0 ||
           same_slash16(a->ipv4_host, b->ipv4_host);
}

/* Bandwidth-weighted random pick from an array of relay indices. */
static size_t pick_weighted(const ge_tor_relay_t *relays,
                            const size_t *cands, size_t ncands) {
    uint64_t total_bw = 0;
    for (size_t i = 0; i < ncands; ++i) {
        total_bw += relays[cands[i]].bandwidth;
    }
    if (total_bw == 0u) return cands[rand_u32() % (uint32_t)ncands];
    uint64_t target = rand_u64() % total_bw;
    uint64_t acc = 0;
    for (size_t i = 0; i < ncands; ++i) {
        acc += relays[cands[i]].bandwidth;
        if (target < acc) return cands[i];
    }
    return cands[ncands - 1u];
}

/*
 * Selects 3 distinct relays (Guard, Middle, Exit) with fetched microdescriptors,
 * ensuring distinct RSA IDs and distinct /16 subnets, and an Exit matching
 * `exit_country` (if non-empty) and permitting `port`.
 */
static int select_3_hops(ge_tor_client_t *c, uint16_t port,
                         const char *exit_country, int64_t deadline_ms,
                         ge_tor_relay_t *out_guard,
                         ge_tor_relay_t *out_mid,
                         ge_tor_relay_t *out_exit,
                         uint8_t *err_buf, size_t err_cap, size_t *err_len_out) {
    bool want_cc = (exit_country && exit_country[0] != '\0');

    for (int batch_round = 0; batch_round < 4; ++batch_round) {
        if (now_mono_ms() >= deadline_ms) {
            set_err(err_buf, err_cap, err_len_out, "tor: timed out selecting circuit hops");
            return GE_TOR_ERR_TIMEOUT;
        }

        size_t need_fetch[50];
        size_t nfetch = 0;
        bool found_all = false;
        bool any_cc_exit = false;

        pthread_mutex_lock(&c->mu);
        size_t nrel = c->num_relays;
        size_t *g_ready = (size_t *)malloc(nrel * sizeof(size_t));
        size_t *m_ready = (size_t *)malloc(nrel * sizeof(size_t));
        size_t *e_ready = (size_t *)malloc(nrel * sizeof(size_t));
        size_t *g_raw   = (size_t *)malloc(nrel * sizeof(size_t));
        size_t *m_raw   = (size_t *)malloc(nrel * sizeof(size_t));
        size_t *e_raw   = (size_t *)malloc(nrel * sizeof(size_t));

        size_t ng_r = 0, nm_r = 0, ne_r = 0;
        size_t ng_raw = 0, nm_raw = 0, ne_raw = 0;

        if (g_ready && m_ready && e_ready && g_raw && m_raw && e_raw) {
            const uint32_t base_req = RF_RUNNING | RF_VALID | RF_FAST;
            for (size_t i = 0; i < nrel; ++i) {
                const ge_tor_relay_t *r = &c->relays[i];
                if ((r->flags & base_req) != base_req || !r->has_md_digest) continue;

                if (r->flags & RF_GUARD) {
                    if (r->has_microdesc && r->has_ntor) g_ready[ng_r++] = i;
                    else if (!r->has_microdesc) g_raw[ng_raw++] = i;
                }
                if (r->has_microdesc && r->has_ntor) m_ready[nm_r++] = i;
                else if (!r->has_microdesc) m_raw[nm_raw++] = i;

                if ((r->flags & RF_EXIT) && !(r->flags & RF_BADEXIT)) {
                    if (!want_cc || (r->country[0] == exit_country[0] &&
                                     r->country[1] == exit_country[1])) {
                        any_cc_exit = true;
                        if (r->has_microdesc) {
                            if (r->has_ntor && exit_policy_allows(&r->policy, port)) {
                                e_ready[ne_r++] = i;
                            }
                        } else {
                            e_raw[ne_raw++] = i;
                        }
                    }
                }
            }

            /* Try to assemble 3 distinct hops if we have enough ready candidates */
            if (ng_r > 0u && nm_r > 0u && ne_r > 0u) {
                for (int tries = 0; tries < 64; ++tries) {
                    size_t ei = pick_weighted(c->relays, e_ready, ne_r);
                    size_t gi = pick_weighted(c->relays, g_ready, ng_r);
                    size_t mi = pick_weighted(c->relays, m_ready, nm_r);
                    if (!same_relay_or_subnet(&c->relays[gi], &c->relays[mi]) &&
                        !same_relay_or_subnet(&c->relays[gi], &c->relays[ei]) &&
                        !same_relay_or_subnet(&c->relays[mi], &c->relays[ei])) {
                        *out_guard = c->relays[gi];
                        *out_mid   = c->relays[mi];
                        *out_exit  = c->relays[ei];
                        /* Clear borrowed policy pointers on stack copies */
                        out_guard->policy.ranges = NULL;
                        out_mid->policy.ranges = NULL;
                        out_exit->policy.ranges = NULL;
                        found_all = true;
                        break;
                    }
                }
            }

            /* If missing ready candidates, pick a weighted batch to fetch microdescs for */
            if (!found_all) {
                if (ne_r < 4u && ne_raw > 0u) {
                    size_t want = ne_raw < 24u ? ne_raw : 24u;
                    for (size_t k = 0; k < want && nfetch < 50u; ++k) {
                        need_fetch[nfetch++] = pick_weighted(c->relays, e_raw, ne_raw);
                    }
                }
                if (ng_r < 6u && ng_raw > 0u) {
                    size_t want = ng_raw < 14u ? ng_raw : 14u;
                    for (size_t k = 0; k < want && nfetch < 50u; ++k) {
                        need_fetch[nfetch++] = pick_weighted(c->relays, g_raw, ng_raw);
                    }
                }
                if (nm_r < 8u && nm_raw > 0u) {
                    size_t want = nm_raw < 12u ? nm_raw : 12u;
                    for (size_t k = 0; k < want && nfetch < 50u; ++k) {
                        need_fetch[nfetch++] = pick_weighted(c->relays, m_raw, nm_raw);
                    }
                }
            }
        }

        free(g_ready);
        free(m_ready);
        free(e_ready);
        free(g_raw);
        free(m_raw);
        free(e_raw);
        pthread_mutex_unlock(&c->mu);

        if (found_all) return 0;

        if (!any_cc_exit) {
            if (want_cc) {
                set_err(err_buf, err_cap, err_len_out,
                        "tor: no exit relays available in country '%s'", exit_country);
            } else {
                set_err(err_buf, err_cap, err_len_out, "tor: no exit relays available");
            }
            return GE_TOR_ERR_EXIT_POLICY;
        }

        if (nfetch == 0u) {
            set_err(err_buf, err_cap, err_len_out,
                    "tor: no exit relays permit port %u%s%s",
                    (unsigned)port, want_cc ? " in country " : "",
                    want_cc ? exit_country : "");
            return GE_TOR_ERR_EXIT_POLICY;
        }

        (void)fetch_microdescs_for_relays(c, need_fetch, nfetch, deadline_ms);
    }

    set_err(err_buf, err_cap, err_len_out,
            "tor: no exit relays permit port %u%s%s",
            (unsigned)port, want_cc ? " in country " : "",
            want_cc ? exit_country : "");
    return GE_TOR_ERR_EXIT_POLICY;
}

static ge_tor_circuit_t *build_3hop_circuit(ge_tor_client_t *c, uint16_t port,
                                            const char *exit_country, bool ephemeral,
                                            int64_t deadline_ms, int *err_code_out,
                                            uint8_t *err_buf, size_t err_cap,
                                            size_t *err_len_out) {
    int last_rc = GE_TOR_ERR_OTHER;

    for (int attempt = 0; attempt < 3; ++attempt) {
        if (now_mono_ms() >= deadline_ms) {
            set_err(err_buf, err_cap, err_len_out, "tor: circuit build timed out");
            *err_code_out = GE_TOR_ERR_TIMEOUT;
            return NULL;
        }

        ge_tor_relay_t guard, mid, exit_r;
        int sel_rc = select_3_hops(c, port, exit_country, deadline_ms,
                                   &guard, &mid, &exit_r,
                                   err_buf, err_cap, err_len_out);
        if (sel_rc != 0) {
            *err_code_out = sel_rc;
            return NULL;
        }

        int64_t hop_dl = now_mono_ms() + 12000;
        if (hop_dl > deadline_ms) hop_dl = deadline_ms;

        ge_tor_circuit_t *circ = circuit_alloc(ephemeral);
        if (!circ) {
            set_err(err_buf, err_cap, err_len_out, "tor: out of memory allocating circuit");
            *err_code_out = GE_TOR_ERR_OTHER;
            return NULL;
        }

        if (!or_connect_and_handshake(circ, &guard, hop_dl)) {
            circuit_destroy(circ);
            last_rc = (now_mono_ms() >= deadline_ms) ? GE_TOR_ERR_TIMEOUT : GE_TOR_ERR_OTHER;
            set_err(err_buf, err_cap, err_len_out, "tor: guard OR TLS/CERTS handshake failed");
            continue;
        }

        /* Pick MSB-set circID per tor-spec §5.1 for link proto >= 4 */
        circ->circ_id = 0x80000000u | (rand_u32() & 0x7FFFFFFFu);
        if (circ->circ_id == 0x80000000u) circ->circ_id |= 1u;

        /* Hop 1: CREATE2 (ntor) */
        ge_ntor_state_t ntor1;
        uint8_t hdata1[84];
        if (!ntor_client_init(&ntor1, &guard, hdata1)) {
            circuit_destroy(circ);
            continue;
        }
        uint8_t c2[GE_TOR_FIXED_CELL_LEN];
        memset(c2, 0, sizeof(c2));
        write_be32(c2, circ->circ_id);
        c2[4] = GE_TOR_CMD_CREATE2;
        write_be16(c2 + 5, 0x0002u); /* ntor */
        write_be16(c2 + 7, 84u);
        memcpy(c2 + 9, hdata1, 84u);

        bool hop1_ok = false;
        if (ssl_write_exact(circ->ssl, circ->sock_fd, c2, sizeof(c2), hop_dl)) {
            while (1) {
                uint8_t rcmd = 0;
                uint32_t rcid = 0;
                uint8_t rpay[GE_TOR_CELL_PAYLOAD_LEN];
                if (!read_fixed_cell_sync(circ, &rcmd, &rcid, rpay, hop_dl)) break;
                if (rcid != circ->circ_id) continue;
                if (rcmd == GE_TOR_CMD_CREATED2) {
                    uint16_t hlen = read_be16(rpay);
                    if (hlen == 64u && ntor_client_finish(&ntor1, rpay + 2u, &circ->hops[0])) {
                        circ->num_hops = 1;
                        hop1_ok = true;
                    }
                }
                break;
            }
        }
        ntor_state_free(&ntor1);
        if (!hop1_ok) {
            circuit_destroy(circ);
            last_rc = (now_mono_ms() >= deadline_ms) ? GE_TOR_ERR_TIMEOUT : GE_TOR_ERR_OTHER;
            set_err(err_buf, err_cap, err_len_out, "tor: CREATE2 ntor handshake failed");
            continue;
        }

        /* Hop 2: EXTEND2 -> Middle */
        if (!circuit_extend_hop(circ, &mid, hop_dl)) {
            circuit_destroy(circ);
            last_rc = (now_mono_ms() >= deadline_ms) ? GE_TOR_ERR_TIMEOUT : GE_TOR_ERR_OTHER;
            set_err(err_buf, err_cap, err_len_out, "tor: EXTEND2 hop 2 (middle) failed");
            continue;
        }

        /* Hop 3: EXTEND2 -> Exit */
        if (!circuit_extend_hop(circ, &exit_r, hop_dl)) {
            circuit_destroy(circ);
            last_rc = (now_mono_ms() >= deadline_ms) ? GE_TOR_ERR_TIMEOUT : GE_TOR_ERR_OTHER;
            set_err(err_buf, err_cap, err_len_out, "tor: EXTEND2 hop 3 (exit) failed");
            continue;
        }

        circ->alive = true;
        if (pthread_create(&circ->thread, NULL, circuit_reactor_main, circ) != 0) {
            circuit_destroy(circ);
            set_err(err_buf, err_cap, err_len_out, "tor: failed to spawn reactor thread");
            *err_code_out = GE_TOR_ERR_OTHER;
            return NULL;
        }
        circ->thread_started = true;
        return circ;
    }

    *err_code_out = last_rc;
    return NULL;
}

/* Opens a RELAY_BEGIN stream on an active circuit and returns caller's non-blocking fd. */
static int32_t circuit_open_stream(ge_tor_circuit_t *circ,
                                   const char *host, uint16_t port,
                                   int64_t deadline_ms,
                                   uint8_t *err_buf, size_t err_cap, size_t *err_len_out) {
    int sv[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) != 0) {
        set_err(err_buf, err_cap, err_len_out, "tor: socketpair failed: %s", strerror(errno));
        return GE_TOR_ERR_OTHER;
    }

    pthread_mutex_lock(&circ->mu);
    if (!circ->alive || circ->stopping) {
        pthread_mutex_unlock(&circ->mu);
        close(sv[0]);
        close(sv[1]);
        set_err(err_buf, err_cap, err_len_out, "tor: circuit not alive");
        return GE_TOR_ERR_OTHER;
    }

    int slot = -1;
    for (size_t i = 0; i < GE_TOR_MAX_STREAMS_PER_CIRC; ++i) {
        if (circ->streams[i].state == STREAM_UNUSED) {
            slot = (int)i;
            break;
        }
    }
    if (slot < 0) {
        pthread_mutex_unlock(&circ->mu);
        close(sv[0]);
        close(sv[1]);
        set_err(err_buf, err_cap, err_len_out, "tor: circuit stream table full");
        return GE_TOR_ERR_OTHER;
    }

    /* Allocate unused non-zero stream_id */
    uint16_t sid = circ->next_stream_id;
    for (int tries = 0; tries < 65535; ++tries) {
        if (sid == 0u) sid = 1u;
        bool in_use = false;
        for (size_t i = 0; i < GE_TOR_MAX_STREAMS_PER_CIRC; ++i) {
            if (circ->streams[i].state != STREAM_UNUSED && circ->streams[i].stream_id == sid) {
                in_use = true;
                break;
            }
        }
        if (!in_use) break;
        sid++;
    }
    circ->next_stream_id = (uint16_t)(sid + 1u);

    ge_tor_stream_t *st = &circ->streams[slot];
    st->state = STREAM_PENDING_BEGIN;
    st->stream_id = sid;
    st->local_fd = sv[1];
    snprintf(st->target_host, sizeof(st->target_host), "%s", host);
    st->target_port = port;
    st->connect_result = 0;
    st->connect_err[0] = '\0';
    st->send_window = GE_TOR_STREAM_WINDOW_INIT;
    st->recv_since_sendme = 0;
    st->pending_stream_sendmes = 0;
    st->out_buf = NULL;
    st->out_off = 0u;
    st->out_len = 0u;
    st->out_cap = 0u;
    st->eof_from_tor = false;
    circ->active_streams++;
    circ->had_stream = true;

    wake_circuit(circ);

    /* Wait for RELAY_CONNECTED, RELAY_END, or timeout */
    while (st->connect_result == 0 && circ->alive && !circ->stopping) {
        int64_t rem = deadline_ms - now_mono_ms();
        if (rem <= 0) {
            reactor_close_stream_locked(circ, st, true, GE_TOR_ERR_TIMEOUT,
                                        "tor: RELAY_BEGIN timed out");
            wake_circuit(circ);
            pthread_mutex_unlock(&circ->mu);
            close(sv[0]);
            set_err(err_buf, err_cap, err_len_out, "tor: RELAY_BEGIN timed out");
            return GE_TOR_ERR_TIMEOUT;
        }
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        int64_t wait_ms = rem > 500 ? 500 : rem;
        ts.tv_sec += wait_ms / 1000;
        ts.tv_nsec += (wait_ms % 1000) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }
        (void)pthread_cond_timedwait(&st->connect_cond, &circ->mu, &ts);
    }

    int res = st->connect_result;
    char emsg[128];
    snprintf(emsg, sizeof(emsg), "%s", st->connect_err[0] ? st->connect_err : "tor stream connect failed");
    pthread_mutex_unlock(&circ->mu);

    if (res == 1) {
        return (int32_t)sv[0];
    }
    close(sv[0]);
    set_err(err_buf, err_cap, err_len_out, "%s", emsg);
    return res < 0 ? (int32_t)res : GE_TOR_ERR_OTHER;
}

/* Reaps dead ephemeral circuits (caller holds c->mu). */
static void reap_dead_ephemerals_locked(ge_tor_client_t *c) {
    ge_tor_circuit_t **pp = &c->ephemeral_head;
    while (*pp) {
        ge_tor_circuit_t *cur = *pp;
        bool dead = false;
        if (cur->inflight_dials == 0u) {
            pthread_mutex_lock(&cur->mu);
            dead = !cur->alive;
            pthread_mutex_unlock(&cur->mu);
        }
        if (dead) {
            *pp = cur->next_ephemeral;
            circuit_destroy(cur);
        } else {
            pp = &cur->next_ephemeral;
        }
    }
}

/* =========================================================================
 * Public C API Implementation
 * ========================================================================= */

void *ge_tor_open(const uint8_t *state_dir, size_t state_len,
                  const uint8_t *cache_dir, size_t cache_len,
                  int64_t bootstrap_timeout_ms,
                  uint8_t *err_buf, size_t err_cap, size_t *err_len_out) {
    if (err_len_out) *err_len_out = 0u;
    if (!state_dir || state_len == 0u || !cache_dir || cache_len == 0u) {
        set_err(err_buf, err_cap, err_len_out, "tor: state_dir and cache_dir are required");
        return NULL;
    }

    int64_t timeout_ms = bootstrap_timeout_ms > 0 ? bootstrap_timeout_ms : 60000;
    int64_t deadline_ms = now_mono_ms() + timeout_ms;

    ge_tor_client_t *c = (ge_tor_client_t *)calloc(1u, sizeof(ge_tor_client_t));
    if (!c) {
        set_err(err_buf, err_cap, err_len_out, "tor: out of memory");
        return NULL;
    }
    atomic_init(&c->refs, 1);
    atomic_init(&c->closing, 0);
    pthread_mutex_init(&c->mu, NULL);

    c->state_dir = (char *)malloc(state_len + 1u);
    c->cache_dir = (char *)malloc(cache_len + 1u);
    if (!c->state_dir || !c->cache_dir) {
        set_err(err_buf, err_cap, err_len_out, "tor: out of memory");
        ge_tor_close(c);
        return NULL;
    }
    memcpy(c->state_dir, state_dir, state_len);
    c->state_dir[state_len] = '\0';
    memcpy(c->cache_dir, cache_dir, cache_len);
    c->cache_dir[cache_len] = '\0';

    if (!ensure_private_dir(c->state_dir, err_buf, err_cap, err_len_out) ||
        !ensure_private_dir(c->cache_dir, err_buf, err_cap, err_len_out)) {
        ge_tor_close(c);
        return NULL;
    }

    char consensus_path[4096], authcerts_path[4096], mdcache_path[4096];
    snprintf(consensus_path, sizeof(consensus_path), "%s/consensus-microdesc", c->cache_dir);
    snprintf(authcerts_path, sizeof(authcerts_path), "%s/auth-certs.cache", c->cache_dir);
    snprintf(mdcache_path, sizeof(mdcache_path), "%s/microdescs.cache", c->cache_dir);

    /* 1. Load or fetch Tor Directory Authority key certificates */
    size_t ac_len = 0;
    uint8_t *ac_raw = read_file_bounded(authcerts_path, GE_TOR_MAX_AUTHCERT_BYTES, &ac_len);
    ge_tor_auth_cert_t *certs = NULL;
    size_t num_certs = 0;
    if (ac_raw) {
        num_certs = parse_and_verify_auth_certs((const char *)ac_raw, ac_len, &certs);
        free(ac_raw);
    }

    /* 2. Try cached consensus first if present and valid_until > now */
    bool loaded = false;
    size_t cons_len = 0;
    uint8_t *cons_raw = read_file_bounded(consensus_path, GE_TOR_MAX_CONSENSUS_BYTES, &cons_len);
    if (cons_raw && num_certs >= 3u) {
        size_t vsigs = 0;
        if (verify_consensus_signatures((const char *)cons_raw, cons_len, certs, num_certs, &vsigs) &&
            parse_consensus_doc(c, (const char *)cons_raw, cons_len) &&
            now_wall_sec() < c->valid_until) {
            loaded = true;
        }
    }
    free(cons_raw);

    /* 3. Otherwise fetch fresh consensus (and refresh authority certs if needed) */
    if (!loaded) {
        if (num_certs < 5u) {
            free_auth_certs(certs, num_certs);
            certs = NULL;
            num_certs = 0u;

            uint8_t *fetched_ac = fetch_from_dirauths("/tor/keys/all.z",
                                                      GE_TOR_MAX_AUTHCERT_BYTES,
                                                      deadline_ms, &ac_len);
            if (!fetched_ac) {
                /* Fallback: explicit /tor/keys/fp/<v3ident1>+...+.z */
                char fp_path[512];
                size_t fp_pos = (size_t)snprintf(fp_path, sizeof(fp_path), "/tor/keys/fp/");
                for (size_t i = 0; i < GE_TOR_NUM_DIRAUTHS; ++i) {
                    if (i > 0u) fp_path[fp_pos++] = '+';
                    memcpy(fp_path + fp_pos, GE_TOR_DIRAUTHS[i].v3ident_hex, 40u);
                    fp_pos += 40u;
                }
                fp_path[fp_pos++] = '.';
                fp_path[fp_pos++] = 'z';
                fp_path[fp_pos] = '\0';
                fetched_ac = fetch_from_dirauths(fp_path, GE_TOR_MAX_AUTHCERT_BYTES,
                                                 deadline_ms, &ac_len);
            }
            if (!fetched_ac) {
                set_err(err_buf, err_cap, err_len_out,
                        "tor: failed to fetch directory authority certificates");
                ge_tor_close(c);
                return NULL;
            }
            num_certs = parse_and_verify_auth_certs((const char *)fetched_ac, ac_len, &certs);
            if (num_certs >= 3u) {
                (void)write_file_0600_atomic(authcerts_path, fetched_ac, ac_len);
            }
            free(fetched_ac);
            if (num_certs < 3u) {
                free_auth_certs(certs, num_certs);
                set_err(err_buf, err_cap, err_len_out,
                        "tor: insufficient verified authority certificates (%zu < 3)", num_certs);
                ge_tor_close(c);
                return NULL;
            }
        }

        uint8_t *fetched_cons = fetch_from_dirauths(
            "/tor/status-vote/current/consensus-microdesc.z",
            GE_TOR_MAX_CONSENSUS_BYTES, deadline_ms, &cons_len);
        if (!fetched_cons) {
            free_auth_certs(certs, num_certs);
            set_err(err_buf, err_cap, err_len_out,
                    "tor: failed to download microdesc consensus from DirAuths");
            ge_tor_close(c);
            return NULL;
        }

        size_t vsigs = 0;
        bool sig_ok = verify_consensus_signatures((const char *)fetched_cons, cons_len,
                                                  certs, num_certs, &vsigs);
        if (!sig_ok) {
            /* Authority keys may have rotated; refresh certs once and retry verification */
            uint8_t *ref_ac = fetch_from_dirauths("/tor/keys/all.z",
                                                  GE_TOR_MAX_AUTHCERT_BYTES,
                                                  deadline_ms, &ac_len);
            if (ref_ac) {
                free_auth_certs(certs, num_certs);
                certs = NULL;
                num_certs = parse_and_verify_auth_certs((const char *)ref_ac, ac_len, &certs);
                if (num_certs >= 3u) {
                    (void)write_file_0600_atomic(authcerts_path, ref_ac, ac_len);
                    sig_ok = verify_consensus_signatures((const char *)fetched_cons, cons_len,
                                                         certs, num_certs, &vsigs);
                }
                free(ref_ac);
            }
        }

        if (!sig_ok) {
            free(fetched_cons);
            free_auth_certs(certs, num_certs);
            set_err(err_buf, err_cap, err_len_out,
                    "tor: consensus signature verification failed (%zu valid < 3)", vsigs);
            ge_tor_close(c);
            return NULL;
        }

        if (!parse_consensus_doc(c, (const char *)fetched_cons, cons_len)) {
            free(fetched_cons);
            free_auth_certs(certs, num_certs);
            set_err(err_buf, err_cap, err_len_out, "tor: failed to parse verified consensus");
            ge_tor_close(c);
            return NULL;
        }

        (void)write_file_0600_atomic(consensus_path, fetched_cons, cons_len);
        free(fetched_cons);
    }

    free_auth_certs(certs, num_certs);

    /* 4. Preload any cached microdescriptors from disk */
    size_t md_len = 0;
    uint8_t *md_raw = read_file_bounded(mdcache_path, 32u * 1024u * 1024u, &md_len);
    if (md_raw) {
        (void)apply_microdescs_blob(c, md_raw, md_len);
        free(md_raw);
    }

    return c;
}

void ge_tor_retain(void *handle) {
    if (!handle) return;
    ge_tor_client_t *c = (ge_tor_client_t *)handle;
    atomic_fetch_add_explicit(&c->refs, 1, memory_order_relaxed);
}

void ge_tor_release(void *handle) {
    if (!handle) return;
    ge_tor_client_t *c = (ge_tor_client_t *)handle;
    if (atomic_fetch_sub_explicit(&c->refs, 1, memory_order_acq_rel) == 1) {
        pthread_mutex_lock(&c->mu);
        ge_tor_session_entry_t *sess = c->sessions;
        size_t nsess = c->num_sessions;
        c->sessions = NULL;
        c->num_sessions = 0u;
        c->cap_sessions = 0u;

        ge_tor_circuit_t *eph = c->ephemeral_head;
        c->ephemeral_head = NULL;
        pthread_mutex_unlock(&c->mu);

        for (size_t i = 0; i < nsess; ++i) {
            circuit_destroy(sess[i].circ);
            free(sess[i].session_key);
        }
        free(sess);

        while (eph) {
            ge_tor_circuit_t *next = eph->next_ephemeral;
            circuit_destroy(eph);
            eph = next;
        }

        free_relays(c);
        free(c->state_dir);
        free(c->cache_dir);
        pthread_mutex_destroy(&c->mu);
        free(c);
    }
}

void ge_tor_close(void *handle) {
    if (!handle) return;
    ge_tor_client_t *c = (ge_tor_client_t *)handle;
    atomic_store_explicit(&c->closing, 1, memory_order_release);
    ge_tor_release(handle);
}

int32_t ge_tor_dial(void *handle,
                    const uint8_t *host, size_t host_len, uint16_t port,
                    const uint8_t *session_key, size_t session_len,
                    const uint8_t *exit_country, size_t cc_len,
                    int64_t timeout_ms,
                    uint8_t *err_buf, size_t err_cap, size_t *err_len_out) {
    if (err_len_out) *err_len_out = 0u;
    if (!handle || !host || host_len == 0u || host_len >= 255u || port == 0u) {
        set_err(err_buf, err_cap, err_len_out, "tor: invalid dial arguments");
        return GE_TOR_ERR_OTHER;
    }

    ge_tor_client_t *c = (ge_tor_client_t *)handle;
    if (atomic_load_explicit(&c->closing, memory_order_acquire) != 0) {
        set_err(err_buf, err_cap, err_len_out, "tor: client is closing");
        return GE_TOR_ERR_OTHER;
    }
    char host_cstr[256];
    for (size_t i = 0; i < host_len; ++i) {
        if (host[i] == 0u || host[i] == '\r' || host[i] == '\n') {
            set_err(err_buf, err_cap, err_len_out, "tor: invalid host character");
            return GE_TOR_ERR_OTHER;
        }
        host_cstr[i] = (char)host[i];
    }
    host_cstr[host_len] = '\0';

    char cc_norm[3] = { '\0', '\0', '\0' };
    if (exit_country && cc_len > 0u) {
        if (cc_len != 2u || !isalpha(exit_country[0]) || !isalpha(exit_country[1])) {
            set_err(err_buf, err_cap, err_len_out, "tor: invalid exit_country");
            return GE_TOR_ERR_EXIT_POLICY;
        }
        cc_norm[0] = (char)tolower(exit_country[0]);
        cc_norm[1] = (char)tolower(exit_country[1]);
    }

    int64_t eff_timeout = timeout_ms > 0 ? timeout_ms : 30000;
    int64_t deadline_ms = now_mono_ms() + eff_timeout;

    /* Sticky session path */
    if (session_key && session_len > 0u) {
        char *skey = (char *)malloc(session_len + 1u);
        if (!skey) {
            set_err(err_buf, err_cap, err_len_out, "tor: out of memory");
            return GE_TOR_ERR_OTHER;
        }
        memcpy(skey, session_key, session_len);
        skey[session_len] = '\0';

        /* 1. Try reusing an existing alive sticky circuit */
        ge_tor_circuit_t *reused = NULL;
        pthread_mutex_lock(&c->mu);
        reap_dead_ephemerals_locked(c);
        for (size_t i = 0; i < c->num_sessions; ++i) {
            if (strcmp(c->sessions[i].session_key, skey) == 0 &&
                strcmp(c->sessions[i].exit_country, cc_norm) == 0) {
                ge_tor_circuit_t *cand = c->sessions[i].circ;
                bool alive = false;
                pthread_mutex_lock(&cand->mu);
                alive = cand->alive && !cand->stopping;
                pthread_mutex_unlock(&cand->mu);
                if (alive) {
                    c->sessions[i].last_used_seq = ++c->lru_seq;
                    cand->inflight_dials++;
                    reused = cand;
                } else {
                    /* Evict dead sticky circuit to ephemeral reap list */
                    cand->ephemeral = true;
                    cand->next_ephemeral = c->ephemeral_head;
                    c->ephemeral_head = cand;
                    free(c->sessions[i].session_key);
                    c->sessions[i] = c->sessions[c->num_sessions - 1u];
                    c->num_sessions--;
                }
                break;
            }
        }
        pthread_mutex_unlock(&c->mu);

        if (reused) {
            int32_t fd = circuit_open_stream(reused, host_cstr, port, deadline_ms,
                                             err_buf, err_cap, err_len_out);
            pthread_mutex_lock(&c->mu);
            if (reused->inflight_dials > 0u) reused->inflight_dials--;
            if (reused->inflight_dials == 0u) {
                pthread_mutex_lock(&reused->mu);
                if (reused->ephemeral && reused->active_streams == 0u) {
                    reused->stopping = true;
                }
                pthread_mutex_unlock(&reused->mu);
                wake_circuit(reused);
            }
            pthread_mutex_unlock(&c->mu);
            if (fd >= 0 || fd == GE_TOR_ERR_CONN_REFUSED || fd == GE_TOR_ERR_EXIT_POLICY) {
                free(skey);
                return fd;
            }
            /* Reused circuit failed mid-dial; fall through to build a fresh circuit */
        }

        /* 2. Build a new sticky circuit and install it */
        int build_rc = GE_TOR_ERR_OTHER;
        ge_tor_circuit_t *ncirc = build_3hop_circuit(c, port, cc_norm, false, deadline_ms,
                                                     &build_rc, err_buf, err_cap, err_len_out);
        if (!ncirc) {
            free(skey);
            return (int32_t)build_rc;
        }

        int32_t fd = circuit_open_stream(ncirc, host_cstr, port, deadline_ms,
                                         err_buf, err_cap, err_len_out);
        if (fd < 0) {
            circuit_destroy(ncirc);
            free(skey);
            return fd;
        }

        pthread_mutex_lock(&c->mu);
        /* Replace existing entry if a concurrent dial raced, or append (LRU evict at 1024) */
        size_t found_idx = SIZE_MAX;
        for (size_t i = 0; i < c->num_sessions; ++i) {
            if (strcmp(c->sessions[i].session_key, skey) == 0 &&
                strcmp(c->sessions[i].exit_country, cc_norm) == 0) {
                found_idx = i;
                break;
            }
        }
        if (found_idx != SIZE_MAX) {
            ge_tor_circuit_t *old = c->sessions[found_idx].circ;
            pthread_mutex_lock(&old->mu);
            old->ephemeral = true;
            if (old->active_streams == 0u && old->inflight_dials == 0u) old->stopping = true;
            pthread_mutex_unlock(&old->mu);
            wake_circuit(old);
            old->next_ephemeral = c->ephemeral_head;
            c->ephemeral_head = old;

            c->sessions[found_idx].circ = ncirc;
            c->sessions[found_idx].last_used_seq = ++c->lru_seq;
            free(skey);
        } else {
            if (c->num_sessions >= GE_TOR_MAX_SESSIONS) {
                /* Evict least-recently-used sticky session */
                size_t lru_i = 0;
                for (size_t i = 1u; i < c->num_sessions; ++i) {
                    if (c->sessions[i].last_used_seq < c->sessions[lru_i].last_used_seq) {
                        lru_i = i;
                    }
                }
                ge_tor_circuit_t *old = c->sessions[lru_i].circ;
                pthread_mutex_lock(&old->mu);
                old->ephemeral = true;
                if (old->active_streams == 0u && old->inflight_dials == 0u) old->stopping = true;
                pthread_mutex_unlock(&old->mu);
                wake_circuit(old);
                old->next_ephemeral = c->ephemeral_head;
                c->ephemeral_head = old;

                free(c->sessions[lru_i].session_key);
                c->sessions[lru_i].session_key = skey;
                memcpy(c->sessions[lru_i].exit_country, cc_norm, 3u);
                c->sessions[lru_i].last_used_seq = ++c->lru_seq;
                c->sessions[lru_i].circ = ncirc;
            } else {
                if (c->num_sessions == c->cap_sessions) {
                    size_t ncap = c->cap_sessions ? c->cap_sessions * 2u : 16u;
                    ge_tor_session_entry_t *ns = (ge_tor_session_entry_t *)realloc(
                        c->sessions, ncap * sizeof(ge_tor_session_entry_t));
                    if (!ns) {
                        /* Fall back to ephemeral tracking so circuit is still cleaned up */
                        ncirc->ephemeral = true;
                        ncirc->next_ephemeral = c->ephemeral_head;
                        c->ephemeral_head = ncirc;
                        pthread_mutex_unlock(&c->mu);
                        free(skey);
                        return fd;
                    }
                    c->sessions = ns;
                    c->cap_sessions = ncap;
                }
                ge_tor_session_entry_t *e = &c->sessions[c->num_sessions++];
                e->session_key = skey;
                memcpy(e->exit_country, cc_norm, 3u);
                e->last_used_seq = ++c->lru_seq;
                e->circ = ncirc;
            }
        }
        pthread_mutex_unlock(&c->mu);
        return fd;
    }

    /* Rotating / isolated stream path (empty session_key) */
    pthread_mutex_lock(&c->mu);
    reap_dead_ephemerals_locked(c);
    pthread_mutex_unlock(&c->mu);

    int build_rc = GE_TOR_ERR_OTHER;
    ge_tor_circuit_t *ecirc = build_3hop_circuit(c, port, cc_norm, true, deadline_ms,
                                                 &build_rc, err_buf, err_cap, err_len_out);
    if (!ecirc) {
        return (int32_t)build_rc;
    }

    int32_t fd = circuit_open_stream(ecirc, host_cstr, port, deadline_ms,
                                     err_buf, err_cap, err_len_out);
    if (fd < 0) {
        circuit_destroy(ecirc);
        return fd;
    }

    pthread_mutex_lock(&c->mu);
    ecirc->next_ephemeral = c->ephemeral_head;
    c->ephemeral_head = ecirc;
    pthread_mutex_unlock(&c->mu);
    return fd;
}

int32_t ge_tor_rotate_session(void *handle,
                              const uint8_t *session_key, size_t session_len) {
    if (!handle || !session_key || session_len == 0u) return -1;
    ge_tor_client_t *c = (ge_tor_client_t *)handle;

    char *skey = (char *)malloc(session_len + 1u);
    if (!skey) return -1;
    memcpy(skey, session_key, session_len);
    skey[session_len] = '\0';

    int32_t rotated = 0;
    pthread_mutex_lock(&c->mu);
    size_t i = 0;
    while (i < c->num_sessions) {
        if (strcmp(c->sessions[i].session_key, skey) == 0) {
            ge_tor_circuit_t *old = c->sessions[i].circ;
            pthread_mutex_lock(&old->mu);
            old->ephemeral = true;
            if (old->active_streams == 0u && old->inflight_dials == 0u) {
                old->stopping = true;
            }
            pthread_mutex_unlock(&old->mu);
            wake_circuit(old);

            old->next_ephemeral = c->ephemeral_head;
            c->ephemeral_head = old;

            free(c->sessions[i].session_key);
            c->sessions[i] = c->sessions[c->num_sessions - 1u];
            c->num_sessions--;
            rotated++;
        } else {
            ++i;
        }
    }
    reap_dead_ephemerals_locked(c);
    pthread_mutex_unlock(&c->mu);

    free(skey);
    return rotated;
}

typedef struct {
    char country[8];
    uint64_t exits;
} ge_cc_count_t;

static int cmp_cc_count(const void *a, const void *b) {
    const ge_cc_count_t *ca = (const ge_cc_count_t *)a;
    const ge_cc_count_t *cb = (const ge_cc_count_t *)b;
    if (ca->exits != cb->exits) {
        return ca->exits > cb->exits ? -1 : 1;
    }
    return strcmp(ca->country, cb->country);
}

int32_t ge_tor_inspect_consensus(void *handle,
                                 uint8_t *json_buf, size_t json_cap,
                                 size_t *json_len_out,
                                 uint8_t *err_buf, size_t err_cap,
                                 size_t *err_len_out) {
    if (json_len_out) *json_len_out = 0u;
    if (err_len_out) *err_len_out = 0u;
    if (!handle || !json_buf || json_cap == 0u) {
        set_err(err_buf, err_cap, err_len_out, "tor: invalid inspect arguments");
        return -1;
    }

    ge_tor_client_t *c = (ge_tor_client_t *)handle;
    uint64_t total_relays = 0;
    uint64_t total_exits = 0;
    ge_cc_count_t counts[300];
    size_t n_cc = 0;

    pthread_mutex_lock(&c->mu);
    for (size_t i = 0; i < c->num_relays; ++i) {
        const ge_tor_relay_t *r = &c->relays[i];
        if (!(r->flags & RF_RUNNING)) continue;
        total_relays++;
        if ((r->flags & RF_EXIT) && !(r->flags & RF_BADEXIT)) {
            total_exits++;
            const char *cc = (r->country[0] != '\0') ? r->country : "unknown";
            size_t found = SIZE_MAX;
            for (size_t j = 0; j < n_cc; ++j) {
                if (strcmp(counts[j].country, cc) == 0) {
                    found = j;
                    break;
                }
            }
            if (found != SIZE_MAX) {
                counts[found].exits++;
            } else if (n_cc < 300u) {
                snprintf(counts[n_cc].country, sizeof(counts[n_cc].country), "%s", cc);
                counts[n_cc].exits = 1u;
                n_cc++;
            }
        }
    }
    pthread_mutex_unlock(&c->mu);

    qsort(counts, n_cc, sizeof(ge_cc_count_t), cmp_cc_count);

    size_t pos = 0;
    int n = snprintf((char *)json_buf, json_cap,
                     "{\"relays\":%llu,\"exits\":%llu,\"exit_countries\":%zu,\"countries\":[",
                     (unsigned long long)total_relays,
                     (unsigned long long)total_exits,
                     n_cc);
    if (n < 0 || (size_t)n >= json_cap) {
        set_err(err_buf, err_cap, err_len_out, "tor: inspect json buffer too small");
        return -1;
    }
    pos = (size_t)n;

    for (size_t i = 0; i < n_cc; ++i) {
        n = snprintf((char *)json_buf + pos, json_cap - pos,
                     "%s{\"country\":\"%s\",\"exits\":%llu}",
                     i > 0u ? "," : "",
                     counts[i].country,
                     (unsigned long long)counts[i].exits);
        if (n < 0 || pos + (size_t)n >= json_cap) {
            set_err(err_buf, err_cap, err_len_out, "tor: inspect json buffer too small");
            return -1;
        }
        pos += (size_t)n;
    }

    if (pos + 2u >= json_cap) {
        set_err(err_buf, err_cap, err_len_out, "tor: inspect json buffer too small");
        return -1;
    }
    json_buf[pos++] = ']';
    json_buf[pos++] = '}';
    json_buf[pos] = '\0';

    if (json_len_out) *json_len_out = pos;
    return 0;
}
