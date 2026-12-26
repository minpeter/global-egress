#define _POSIX_C_SOURCE 200809L

#include "ge_core.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <zlib.h>

/* Ignore SIGPIPE process-wide (matching Rust/Go runtimes) so OpenSSL SSL_write
 * and SSL_shutdown on peer-closed sockets return EPIPE instead of killing the
 * process. */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((constructor))
#endif
static void ge_core_ignore_sigpipe(void) {
    (void)signal(SIGPIPE, SIG_IGN);
}

/* =========================================================================
 * Common Internal Utilities
 * ========================================================================= */

#define GE_PATH_MAX_LEN       4096
#define GE_HTTP_MAX_HDR_BYTES 65536
#define GE_HTTP_MAX_URL_BYTES 8192
#define GE_RM_MAX_DEPTH       128

typedef struct {
    uint8_t *data;
    size_t len;
} ge_buf_t;

typedef struct {
    int32_t ok;
    int32_t status;
    uint8_t *body;
    size_t body_len;
    char *err;
    size_t err_len;
} ge_http_resp_t;

static uint64_t ge_monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void ge_write_err_buf(
    uint8_t *err_buf,
    size_t err_cap,
    size_t *err_len_out,
    const char *msg
) {
    if (err_len_out) *err_len_out = 0;
    if (!err_buf || err_cap == 0 || !err_len_out || !msg) return;
    size_t n = strlen(msg);
    if (n > err_cap) n = err_cap;
    memcpy(err_buf, msg, n);
    *err_len_out = n;
}

static void ge_format_err_str(char *dst, size_t cap, const char *fmt, ...) {
    if (!dst || cap == 0) return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(dst, cap, fmt, ap);
    va_end(ap);
    if (n < 0) dst[0] = '\0';
}

static void ge_format_ossl_err(char *dst, size_t cap, const char *prefix) {
    unsigned long code = ERR_get_error();
    if (code != 0) {
        char ossl[256];
        ERR_error_string_n(code, ossl, sizeof(ossl));
        ge_format_err_str(dst, cap, "%s: %s", prefix, ossl);
    } else {
        ge_format_err_str(dst, cap, "%s", prefix);
    }
}

static int ge_copy_path_z(const uint8_t *path, size_t path_len, char out[GE_PATH_MAX_LEN]) {
    if (!path || path_len == 0 || path_len >= GE_PATH_MAX_LEN) return -1;
    if (memchr(path, '\0', path_len) != NULL) return -1;
    memcpy(out, path, path_len);
    out[path_len] = '\0';
    return 0;
}

static int ge_has_ctl_bytes(const uint8_t *s, size_t len, int allow_tab) {
    for (size_t i = 0; i < len; i++) {
        uint8_t b = s[i];
        if (b == '\r' || b == '\n' || b == '\0' || b == 0x7f) return 1;
        if (b < 0x20 && !(allow_tab && b == '\t')) return 1;
    }
    return 0;
}

static int ge_is_http_token(const uint8_t *s, size_t len) {
    if (!s || len == 0 || len > 32) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = s[i];
        if (c <= 0x20 || c >= 0x7f) return 0;
        if (strchr("()<>@,;:\\\"/[]?={}", (int)c) != NULL) return 0;
    }
    return 1;
}

static int ge_poll_once(int fd, short events, int has_deadline, uint64_t deadline_ms) {
    for (;;) {
        int tmo = -1;
        if (has_deadline) {
            uint64_t now = ge_monotonic_ms();
            if (now >= deadline_ms) return 0;
            uint64_t rem = deadline_ms - now;
            tmo = (rem > (uint64_t)INT_MAX) ? INT_MAX : (int)rem;
        }
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, tmo);
        if (rc < 0 && errno == EINTR) continue;
        return rc;
    }
}

/* =========================================================================
 * 1. OpenSSL 3.x Cryptographic Primitives
 * ========================================================================= */

int32_t ge_crypto_ct_eq(
    const uint8_t *a,
    size_t a_len,
    const uint8_t *b,
    size_t b_len
) {
    if (a_len != b_len) return 0;
    if (a_len == 0) return 1;
    if (!a || !b) return 0;
    return (CRYPTO_memcmp(a, b, a_len) == 0) ? 1 : 0;
}

int32_t ge_crypto_rand_bytes(uint8_t *buf, size_t len) {
    if (len == 0) return 0;
    if (!buf) return -1;
    size_t off = 0;
    while (off < len) {
        size_t rem = len - off;
        int chunk = (rem > (size_t)INT_MAX) ? INT_MAX : (int)rem;
        if (RAND_bytes(buf + off, chunk) != 1) return -1;
        off += (size_t)chunk;
    }
    return 0;
}

/* =========================================================================
 * 3. zlib Decompression & CRC32 Helpers (defined before HTTP for gzip/deflate)
 * ========================================================================= */

static int ge_zlib_inflate_raw_impl(
    const uint8_t *src,
    size_t src_len,
    int window_bits,
    uint64_t max_out_bytes,
    uint8_t **out_ptr,
    size_t *out_len_ptr,
    char *err_str,
    size_t err_cap
) {
    *out_ptr = NULL;
    *out_len_ptr = 0;

    if (!src && src_len > 0) {
        ge_format_err_str(err_str, err_cap, "zlib: null input buffer");
        return -1;
    }

    z_stream strm;
    memset(&strm, 0, sizeof(strm));
    if (inflateInit2(&strm, window_bits) != Z_OK) {
        ge_format_err_str(err_str, err_cap, "zlib: inflateInit2 failed");
        return -1;
    }

    uint8_t *out = NULL;
    size_t out_len = 0;
    size_t out_cap = 0;
    size_t in_off = 0;
    uint8_t chunk[16384];

    for (;;) {
        if (strm.avail_in == 0 && in_off < src_len) {
            size_t rem = src_len - in_off;
            uInt feed = (rem > (size_t)UINT_MAX) ? UINT_MAX : (uInt)rem;
            strm.next_in = (Bytef *)(src + in_off);
            strm.avail_in = feed;
            in_off += (size_t)feed;
        }

        strm.next_out = chunk;
        strm.avail_out = (uInt)sizeof(chunk);
        int zrc = inflate(&strm, Z_NO_FLUSH);

        size_t produced = sizeof(chunk) - (size_t)strm.avail_out;
        if (produced > 0) {
            if ((uint64_t)out_len > max_out_bytes ||
                (uint64_t)produced > max_out_bytes - (uint64_t)out_len) {
                inflateEnd(&strm);
                free(out);
                ge_format_err_str(err_str, err_cap, "zlib: decompressed output exceeds max_out_bytes");
                return -2;
            }
            size_t needed = out_len + produced;
            if (needed > out_cap) {
                size_t new_cap = (out_cap == 0) ? 4096 : out_cap;
                while (new_cap < needed) {
                    if (new_cap > SIZE_MAX / 2) {
                        new_cap = needed;
                        break;
                    }
                    new_cap *= 2;
                }
                if ((uint64_t)new_cap > max_out_bytes && max_out_bytes <= (uint64_t)SIZE_MAX) {
                    new_cap = (size_t)max_out_bytes;
                }
                if (new_cap < needed) new_cap = needed;
                uint8_t *grown = (uint8_t *)realloc(out, new_cap);
                if (!grown) {
                    inflateEnd(&strm);
                    free(out);
                    ge_format_err_str(err_str, err_cap, "zlib: out of memory");
                    return -1;
                }
                out = grown;
                out_cap = new_cap;
            }
            memcpy(out + out_len, chunk, produced);
            out_len += produced;
        }

        if (zrc == Z_STREAM_END) {
            inflateEnd(&strm);
            *out_ptr = out;
            *out_len_ptr = out_len;
            return 0;
        }
        if (zrc == Z_BUF_ERROR && strm.avail_in == 0 && in_off >= src_len) {
            inflateEnd(&strm);
            free(out);
            ge_format_err_str(err_str, err_cap, "zlib: truncated compressed stream");
            return -1;
        }
        if (zrc != Z_OK) {
            inflateEnd(&strm);
            free(out);
            ge_format_err_str(err_str, err_cap, "zlib: inflate failed (code %d)", zrc);
            return -1;
        }
    }
}

void *ge_zlib_inflate(
    const uint8_t *src,
    size_t src_len,
    int32_t mode,
    uint64_t max_out_bytes,
    uint8_t *err_buf,
    size_t err_cap,
    size_t *err_len_out
) {
    if (err_len_out) *err_len_out = 0;

    int window_bits = 0;
    if (mode == 0) {
        window_bits = -MAX_WBITS;
    } else if (mode == 1) {
        window_bits = MAX_WBITS;
    } else if (mode == 2) {
        window_bits = MAX_WBITS + 32;
    } else {
        ge_write_err_buf(err_buf, err_cap, err_len_out, "zlib: invalid inflate mode");
        return NULL;
    }

    uint8_t *data = NULL;
    size_t len = 0;
    char err_str[256];
    err_str[0] = '\0';
    if (ge_zlib_inflate_raw_impl(src, src_len, window_bits, max_out_bytes, &data, &len,
                                 err_str, sizeof(err_str)) != 0) {
        ge_write_err_buf(err_buf, err_cap, err_len_out, err_str);
        return NULL;
    }

    ge_buf_t *b = (ge_buf_t *)calloc(1, sizeof(ge_buf_t));
    if (!b) {
        free(data);
        ge_write_err_buf(err_buf, err_cap, err_len_out, "zlib: out of memory");
        return NULL;
    }
    b->data = data;
    b->len = len;
    return (void *)b;
}

uint64_t ge_buf_len(void *h) {
    ge_buf_t *b = (ge_buf_t *)h;
    if (!b) return 0;
    return (uint64_t)b->len;
}

uint64_t ge_buf_copy(void *h, uint64_t offset, uint8_t *dst, size_t dst_len) {
    ge_buf_t *b = (ge_buf_t *)h;
    if (!b || !dst || dst_len == 0 || offset >= (uint64_t)b->len) return 0;
    size_t off = (size_t)offset;
    size_t avail = b->len - off;
    size_t n = (dst_len < avail) ? dst_len : avail;
    memcpy(dst, b->data + off, n);
    return (uint64_t)n;
}

void ge_buf_free(void *h) {
    ge_buf_t *b = (ge_buf_t *)h;
    if (!b) return;
    free(b->data);
    free(b);
}

uint32_t ge_zlib_crc32(const uint8_t *src, size_t src_len) {
    uLong crc = crc32(0L, Z_NULL, 0);
    if (!src || src_len == 0) return (uint32_t)crc;
    size_t off = 0;
    while (off < src_len) {
        size_t rem = src_len - off;
        uInt chunk = (rem > (size_t)UINT_MAX) ? UINT_MAX : (uInt)rem;
        crc = crc32(crc, (const Bytef *)(src + off), chunk);
        off += (size_t)chunk;
    }
    return (uint32_t)crc;
}

/* =========================================================================
 * 4. POSIX Filesystem & Socket/FD Helpers (tcp_connect used by HTTP too)
 * ========================================================================= */

int32_t ge_posix_chmod(const uint8_t *path, size_t path_len, uint32_t mode) {
    char p[GE_PATH_MAX_LEN];
    if (ge_copy_path_z(path, path_len, p) != 0) return -1;
    return (chmod(p, (mode_t)mode) == 0) ? 0 : -1;
}

int32_t ge_posix_stat_mode(const uint8_t *path, size_t path_len, uint32_t *mode_out) {
    if (!mode_out) return -1;
    char p[GE_PATH_MAX_LEN];
    if (ge_copy_path_z(path, path_len, p) != 0) return -1;
    struct stat st;
    if (stat(p, &st) != 0) return -1;
    *mode_out = (uint32_t)(st.st_mode & 07777);
    return 0;
}

int32_t ge_posix_is_symlink(const uint8_t *path, size_t path_len) {
    char p[GE_PATH_MAX_LEN];
    if (ge_copy_path_z(path, path_len, p) != 0) return -2;
    struct stat st;
    if (lstat(p, &st) == 0) {
        return S_ISLNK(st.st_mode) ? 1 : 0;
    }
    return (errno == ENOENT) ? -1 : -2;
}

int32_t ge_posix_mkdir_single(const uint8_t *path, size_t path_len, uint32_t mode) {
    char p[GE_PATH_MAX_LEN];
    if (ge_copy_path_z(path, path_len, p) != 0) return -1;
    if (mkdir(p, (mode_t)mode) == 0) {
        return (chmod(p, (mode_t)mode) == 0) ? 0 : -1;
    }
    if (errno == EEXIST) {
        struct stat st;
        if (stat(p, &st) == 0 && S_ISDIR(st.st_mode)) {
            return 0;
        }
    }
    return -1;
}

int32_t ge_posix_mkdir_mode(const uint8_t *path, size_t path_len, uint32_t mode) {
    return ge_posix_mkdir_single(path, path_len, mode);
}

int32_t ge_posix_mkdir_private_all(const uint8_t *path, size_t path_len, uint32_t mode) {
    char p[GE_PATH_MAX_LEN];
    if (ge_copy_path_z(path, path_len, p) != 0) return -1;

    size_t len = strlen(p);
    while (len > 1 && p[len - 1] == '/') {
        p[--len] = '\0';
    }
    if (len == 0 || (len == 1 && p[0] == '/')) {
        return 0;
    }

    size_t i = (p[0] == '/') ? 1 : 0;
    for (; i <= len; i++) {
        if (p[i] == '/' || p[i] == '\0') {
            if (i == 0 || (i > 0 && p[i - 1] == '/')) continue;
            char saved = p[i];
            p[i] = '\0';

            if (strcmp(p, ".") != 0 && strcmp(p, "..") != 0) {
                if (mkdir(p, (mode_t)mode) == 0) {
                    if (chmod(p, (mode_t)mode) != 0) {
                        return -1;
                    }
                } else if (errno == EEXIST) {
                    struct stat st;
                    if (stat(p, &st) != 0 || !S_ISDIR(st.st_mode)) {
                        return -1;
                    }
                    /* Preexisting directory: preserve its permissions untouched. */
                } else {
                    return -1;
                }
            }

            p[i] = saved;
        }
    }
    return 0;
}

int32_t ge_posix_write_file_mode(
    const uint8_t *path,
    size_t path_len,
    const uint8_t *data,
    size_t data_len,
    uint32_t mode
) {
    if (!data && data_len > 0) return -1;
    char p[GE_PATH_MAX_LEN];
    if (ge_copy_path_z(path, path_len, p) != 0) return -1;

    int fd = open(p, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, (mode_t)mode);
    if (fd < 0) return -1;

    if (fchmod(fd, (mode_t)mode) != 0) {
        close(fd);
        return -1;
    }

    size_t off = 0;
    while (off < data_len) {
        ssize_t n = write(fd, data + off, data_len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        off += (size_t)n;
    }

    if (close(fd) != 0) return -1;
    return 0;
}

int32_t ge_posix_rename(
    const uint8_t *from,
    size_t from_len,
    const uint8_t *to,
    size_t to_len
) {
    char p_from[GE_PATH_MAX_LEN];
    char p_to[GE_PATH_MAX_LEN];
    if (ge_copy_path_z(from, from_len, p_from) != 0) return -1;
    if (ge_copy_path_z(to, to_len, p_to) != 0) return -1;
    return (rename(p_from, p_to) == 0) ? 0 : -1;
}

static int ge_remove_dir_fd_recursive(int dirfd, int depth) {
    if (depth > GE_RM_MAX_DEPTH) {
        close(dirfd);
        return -1;
    }
    DIR *dir = fdopendir(dirfd);
    if (!dir) {
        close(dirfd);
        return -1;
    }

    int rc = 0;
    for (;;) {
        errno = 0;
        struct dirent *ent = readdir(dir);
        if (!ent) {
            if (errno != 0) rc = -1;
            break;
        }
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        struct stat st;
        if (fstatat(dirfd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            rc = -1;
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            int subfd = openat(dirfd, ent->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (subfd < 0) {
                rc = -1;
                continue;
            }
            if (ge_remove_dir_fd_recursive(subfd, depth + 1) != 0) {
                rc = -1;
                continue;
            }
            if (unlinkat(dirfd, ent->d_name, AT_REMOVEDIR) != 0) {
                rc = -1;
            }
        } else {
            /* Regular files, symlinks (never followed), fifos, sockets */
            if (unlinkat(dirfd, ent->d_name, 0) != 0) {
                rc = -1;
            }
        }
    }

    if (closedir(dir) != 0) rc = -1;
    return rc;
}

int32_t ge_posix_remove_dir_all(const uint8_t *path, size_t path_len) {
    char p[GE_PATH_MAX_LEN];
    if (ge_copy_path_z(path, path_len, p) != 0) return -1;
    if (strcmp(p, "/") == 0) return -1;

    struct stat st;
    if (lstat(p, &st) != 0) return -1;
    if (!S_ISDIR(st.st_mode)) {
        return (unlink(p) == 0) ? 0 : -1;
    }

    int dirfd = open(p, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0) return -1;
    if (ge_remove_dir_fd_recursive(dirfd, 0) != 0) return -1;
    return (rmdir(p) == 0) ? 0 : -1;
}

int32_t ge_posix_getpid(void) {
    return (int32_t)getpid();
}

int32_t ge_posix_close_fd(int32_t fd) {
    if (fd < 0) return -1;
    return (close(fd) == 0) ? 0 : -1;
}

int32_t ge_posix_shutdown_wr(int32_t fd) {
    if (fd < 0) return -1;
    return (shutdown(fd, SHUT_WR) == 0) ? 0 : -1;
}

int32_t ge_posix_set_nonblock(int32_t fd, int32_t nonblock) {
    if (fd < 0) return -1;
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    if (nonblock) {
        flags |= O_NONBLOCK;
    } else {
        flags &= ~O_NONBLOCK;
    }
    return (fcntl(fd, F_SETFL, flags) == 0) ? 0 : -1;
}

int32_t ge_posix_read_fd(int32_t fd, uint8_t *buf, size_t cap, int32_t *errno_out) {
    if (errno_out) *errno_out = 0;
    if (fd < 0 || (!buf && cap > 0)) {
        if (errno_out) *errno_out = EINVAL;
        return -1;
    }
    if (cap == 0) return 0;
    size_t to_read = (cap > (size_t)INT32_MAX) ? (size_t)INT32_MAX : cap;
    for (;;) {
        ssize_t n = read(fd, buf, to_read);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno_out) *errno_out = errno;
            return -1;
        }
        return (int32_t)n;
    }
}

int32_t ge_posix_write_fd(int32_t fd, const uint8_t *buf, size_t len, int32_t *errno_out) {
    if (errno_out) *errno_out = 0;
    if (fd < 0 || (!buf && len > 0)) {
        if (errno_out) *errno_out = EINVAL;
        return -1;
    }
    if (len == 0) return 0;
    size_t to_write = (len > (size_t)INT32_MAX) ? (size_t)INT32_MAX : len;
    for (;;) {
#ifdef MSG_NOSIGNAL
        ssize_t n = send(fd, buf, to_write, MSG_NOSIGNAL);
        if (n < 0 && errno == ENOTSOCK) {
            n = write(fd, buf, to_write);
        }
#else
        ssize_t n = write(fd, buf, to_write);
#endif
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno_out) *errno_out = errno;
            return -1;
        }
        return (int32_t)n;
    }
}

int32_t ge_posix_poll_fd(int32_t fd, int32_t want_read, int32_t want_write, int64_t timeout_ms) {
    if (fd < 0) return -1;
    short events = 0;
    if (want_read) events |= POLLIN;
    if (want_write) events |= POLLOUT;

    int has_deadline = (timeout_ms >= 0);
    uint64_t deadline = has_deadline ? (ge_monotonic_ms() + (uint64_t)timeout_ms) : 0;

    for (;;) {
        int tmo = -1;
        if (has_deadline) {
            if (timeout_ms == 0) {
                tmo = 0;
            } else {
                uint64_t now = ge_monotonic_ms();
                if (now >= deadline) return 0;
                uint64_t rem = deadline - now;
                tmo = (rem > (uint64_t)INT_MAX) ? INT_MAX : (int)rem;
            }
        }
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, tmo);
        if (rc < 0) {
            if (errno == EINTR) {
                if (timeout_ms == 0) return 0;
                continue;
            }
            return -1;
        }
        if (rc == 0) return 0;
        int32_t mask = 0;
        if (pfd.revents & POLLIN) mask |= 1;
        if (pfd.revents & POLLOUT) mask |= 2;
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) mask |= 4;
        return mask;
    }
}

int32_t ge_posix_sleep_ms(int64_t ms) {
    if (ms <= 0) return 0;
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000);
    req.tv_nsec = (long)((ms % 1000) * 1000000L);
    struct timespec rem;
    while (nanosleep(&req, &rem) < 0) {
        if (errno == EINTR) {
            req = rem;
            continue;
        }
        return -1;
    }
    return 0;
}

static int ge_tcp_connect_deadline(
    const char *host_clean,
    uint16_t port,
    int has_deadline,
    uint64_t deadline_ms,
    char *err_str,
    size_t err_cap
) {
    if (!host_clean || host_clean[0] == '\0' || port == 0) {
        ge_format_err_str(err_str, err_cap, "tcp_connect: invalid host or port");
        return -1;
    }

    char port_s[16];
    snprintf(port_s, sizeof(port_s), "%u", (unsigned)port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    int gai_rc = getaddrinfo(host_clean, port_s, &hints, &res);
    if (gai_rc != 0 || !res) {
        ge_format_err_str(err_str, err_cap, "tcp_connect: resolve failed: %s",
                          gai_strerror(gai_rc));
        return -1;
    }

    int last_err = 0;
    int timed_out = 0;
    int connected_fd = -1;

    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        if (has_deadline && ge_monotonic_ms() >= deadline_ms) {
            timed_out = 1;
            break;
        }

        int sock_type = ai->ai_socktype;
#ifdef SOCK_NONBLOCK
        sock_type |= SOCK_NONBLOCK;
#endif
#ifdef SOCK_CLOEXEC
        sock_type |= SOCK_CLOEXEC;
#endif
        int fd = socket(ai->ai_family, sock_type, ai->ai_protocol);
        if (fd < 0) {
            last_err = errno;
            continue;
        }
#ifndef SOCK_NONBLOCK
        (void)ge_posix_set_nonblock(fd, 1);
#endif
#ifndef SOCK_CLOEXEC
        (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
#endif

        int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc == 0) {
            connected_fd = fd;
            break;
        }
        if (errno != EINPROGRESS) {
            last_err = errno;
            close(fd);
            continue;
        }

        int prc = ge_poll_once(fd, POLLOUT, has_deadline, deadline_ms);
        if (prc == 0) {
            timed_out = 1;
            close(fd);
            break;
        }
        if (prc < 0) {
            last_err = errno;
            close(fd);
            continue;
        }

        int so_err = 0;
        socklen_t so_len = (socklen_t)sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) < 0) {
            last_err = errno;
            close(fd);
            continue;
        }
        if (so_err != 0) {
            last_err = so_err;
            close(fd);
            continue;
        }

        connected_fd = fd;
        break;
    }

    freeaddrinfo(res);

    if (connected_fd >= 0) return connected_fd;
    if (timed_out) {
        ge_format_err_str(err_str, err_cap, "tcp_connect: timed out");
        return -2;
    }
    ge_format_err_str(err_str, err_cap, "tcp_connect: connect failed (errno %d)", last_err);
    return -1;
}

static int ge_normalize_host_z(const uint8_t *host, size_t host_len, char out[256]) {
    if (!host || host_len == 0 || host_len >= 256) return -1;
    if (ge_has_ctl_bytes(host, host_len, 0)) return -1;
    const uint8_t *p = host;
    size_t n = host_len;
    if (n >= 2 && p[0] == '[' && p[n - 1] == ']') {
        p++;
        n -= 2;
    }
    if (n == 0 || n >= 256) return -1;
    memcpy(out, p, n);
    out[n] = '\0';
    return 0;
}

int32_t ge_posix_tcp_connect(
    const uint8_t *host,
    size_t host_len,
    uint16_t port,
    int64_t timeout_ms,
    uint8_t *err_buf,
    size_t err_cap,
    size_t *err_len_out
) {
    if (err_len_out) *err_len_out = 0;
    char host_clean[256];
    if (ge_normalize_host_z(host, host_len, host_clean) != 0) {
        ge_write_err_buf(err_buf, err_cap, err_len_out, "tcp_connect: invalid host");
        return -1;
    }
    int has_deadline = (timeout_ms >= 0);
    uint64_t deadline = has_deadline ? (ge_monotonic_ms() + (uint64_t)timeout_ms) : 0;
    char err_str[256];
    err_str[0] = '\0';
    int rc = ge_tcp_connect_deadline(host_clean, port, has_deadline, deadline,
                                     err_str, sizeof(err_str));
    if (rc < 0) {
        ge_write_err_buf(err_buf, err_cap, err_len_out, err_str);
    }
    return (int32_t)rc;
}

/* =========================================================================
 * 2. OpenSSL 3.x HTTP/1.1 + HTTPS Client
 * ========================================================================= */

typedef struct {
    int is_https;
    char host[256];       /* unbracketed hostname or IP literal */
    uint16_t port;
    char path_query[GE_HTTP_MAX_URL_BYTES];
} ge_url_t;

typedef struct {
    int fd;
    SSL *ssl;             /* NULL for plain TCP */
    int has_deadline;
    uint64_t deadline_ms;
} ge_io_t;

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} ge_dynbuf_t;

static int ge_dynbuf_append(ge_dynbuf_t *b, const uint8_t *src, size_t n, uint64_t max_len) {
    if (n == 0) return 0;
    if ((uint64_t)b->len > max_len || (uint64_t)n > max_len - (uint64_t)b->len) {
        return -2; /* limit exceeded */
    }
    size_t needed = b->len + n;
    if (needed > b->cap) {
        size_t new_cap = (b->cap == 0) ? 4096 : b->cap;
        while (new_cap < needed) {
            if (new_cap > SIZE_MAX / 2) {
                new_cap = needed;
                break;
            }
            new_cap *= 2;
        }
        if ((uint64_t)new_cap > max_len && max_len <= (uint64_t)SIZE_MAX) {
            new_cap = (size_t)max_len;
        }
        if (new_cap < needed) new_cap = needed;
        uint8_t *grown = (uint8_t *)realloc(b->data, new_cap);
        if (!grown) return -1;
        b->data = grown;
        b->cap = new_cap;
    }
    memcpy(b->data + b->len, src, n);
    b->len += n;
    return 0;
}

static ge_http_resp_t *ge_resp_new_err(const char *msg) {
    ge_http_resp_t *r = (ge_http_resp_t *)calloc(1, sizeof(ge_http_resp_t));
    if (!r) return NULL;
    r->ok = 0;
    r->status = 0;
    if (msg && msg[0] != '\0') {
        size_t n = strlen(msg);
        r->err = (char *)malloc(n + 1);
        if (r->err) {
            memcpy(r->err, msg, n + 1);
            r->err_len = n;
        }
    }
    return r;
}

static ge_http_resp_t *ge_resp_new_ok(int32_t status, uint8_t *body, size_t body_len) {
    ge_http_resp_t *r = (ge_http_resp_t *)calloc(1, sizeof(ge_http_resp_t));
    if (!r) {
        free(body);
        return NULL;
    }
    r->ok = 1;
    r->status = status;
    r->body = body;
    r->body_len = body_len;
    return r;
}

static int ge_parse_u16_port(const char *s, size_t n, uint16_t *out) {
    if (n == 0 || n > 5) return -1;
    unsigned long acc = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') return -1;
        acc = acc * 10UL + (unsigned long)(s[i] - '0');
        if (acc > 65535UL) return -1;
    }
    if (acc == 0) return -1;
    *out = (uint16_t)acc;
    return 0;
}

static int ge_parse_url(const uint8_t *url, size_t url_len, ge_url_t *out,
                        char *err_str, size_t err_cap) {
    memset(out, 0, sizeof(*out));
    if (!url || url_len == 0 || url_len >= GE_HTTP_MAX_URL_BYTES) {
        ge_format_err_str(err_str, err_cap, "http: invalid or overly long URL");
        return -1;
    }
    if (ge_has_ctl_bytes(url, url_len, 0)) {
        ge_format_err_str(err_str, err_cap, "http: URL contains control characters");
        return -1;
    }
    for (size_t i = 0; i < url_len; i++) {
        if (url[i] == ' ') {
            ge_format_err_str(err_str, err_cap, "http: URL contains whitespace");
            return -1;
        }
    }

    char buf[GE_HTTP_MAX_URL_BYTES];
    memcpy(buf, url, url_len);
    buf[url_len] = '\0';

    /* Strip fragment '#' */
    char *hash = strchr(buf, '#');
    if (hash) *hash = '\0';

    const char *rest = NULL;
    if (strncasecmp(buf, "http://", 7) == 0) {
        out->is_https = 0;
        out->port = 80;
        rest = buf + 7;
    } else if (strncasecmp(buf, "https://", 8) == 0) {
        out->is_https = 1;
        out->port = 443;
        rest = buf + 8;
    } else {
        ge_format_err_str(err_str, err_cap, "http: unsupported URL scheme");
        return -1;
    }

    const char *path_start = rest;
    while (*path_start && *path_start != '/' && *path_start != '?') {
        path_start++;
    }
    size_t auth_len = (size_t)(path_start - rest);
    if (auth_len == 0 || auth_len >= 300) {
        ge_format_err_str(err_str, err_cap, "http: URL missing host");
        return -1;
    }
    /* Reject userinfo '@' in authority */
    if (memchr(rest, '@', auth_len) != NULL) {
        ge_format_err_str(err_str, err_cap, "http: URL userinfo not supported");
        return -1;
    }

    if (rest[0] == '[') {
        const char *rb = (const char *)memchr(rest, ']', auth_len);
        if (!rb || rb == rest + 1) {
            ge_format_err_str(err_str, err_cap, "http: invalid IPv6 host in URL");
            return -1;
        }
        size_t hlen = (size_t)(rb - (rest + 1));
        if (hlen >= sizeof(out->host)) {
            ge_format_err_str(err_str, err_cap, "http: host too long");
            return -1;
        }
        memcpy(out->host, rest + 1, hlen);
        out->host[hlen] = '\0';

        const char *after_rb = rb + 1;
        size_t rem_auth = (size_t)((rest + auth_len) - after_rb);
        if (rem_auth > 0) {
            if (after_rb[0] != ':' || ge_parse_u16_port(after_rb + 1, rem_auth - 1, &out->port) != 0) {
                ge_format_err_str(err_str, err_cap, "http: invalid port in URL");
                return -1;
            }
        }
    } else {
        const char *colon = (const char *)memchr(rest, ':', auth_len);
        size_t hlen = colon ? (size_t)(colon - rest) : auth_len;
        if (hlen == 0 || hlen >= sizeof(out->host)) {
            ge_format_err_str(err_str, err_cap, "http: invalid host in URL");
            return -1;
        }
        memcpy(out->host, rest, hlen);
        out->host[hlen] = '\0';

        if (colon) {
            size_t plen = (size_t)((rest + auth_len) - (colon + 1));
            if (ge_parse_u16_port(colon + 1, plen, &out->port) != 0) {
                ge_format_err_str(err_str, err_cap, "http: invalid port in URL");
                return -1;
            }
        }
    }

    if (*path_start == '\0') {
        strcpy(out->path_query, "/");
    } else if (*path_start == '?') {
        snprintf(out->path_query, sizeof(out->path_query), "/%s", path_start);
    } else {
        snprintf(out->path_query, sizeof(out->path_query), "%s", path_start);
    }
    return 0;
}

static int ge_same_origin(const ge_url_t *a, const ge_url_t *b) {
    return (a->is_https == b->is_https) &&
           (a->port == b->port) &&
           (strcasecmp(a->host, b->host) == 0);
}

static int ge_resolve_redirect(
    const ge_url_t *cur,
    const char *loc,
    ge_url_t *next,
    char *err_str,
    size_t err_cap
) {
    if (!loc || loc[0] == '\0') {
        ge_format_err_str(err_str, err_cap, "http: empty redirect Location");
        return -1;
    }
    size_t loc_len = strlen(loc);
    if (ge_has_ctl_bytes((const uint8_t *)loc, loc_len, 0)) {
        ge_format_err_str(err_str, err_cap, "http: invalid redirect Location");
        return -1;
    }

    if (strncasecmp(loc, "http://", 7) == 0 || strncasecmp(loc, "https://", 8) == 0) {
        return ge_parse_url((const uint8_t *)loc, loc_len, next, err_str, err_cap);
    }

    if (loc_len >= 2 && loc[0] == '/' && loc[1] == '/') {
        char combined[GE_HTTP_MAX_URL_BYTES];
        int n = snprintf(combined, sizeof(combined), "%s:%s",
                         cur->is_https ? "https" : "http", loc);
        if (n < 0 || (size_t)n >= sizeof(combined)) {
            ge_format_err_str(err_str, err_cap, "http: redirect URL too long");
            return -1;
        }
        return ge_parse_url((const uint8_t *)combined, (size_t)n, next, err_str, err_cap);
    }

    /* Relative URL on the same origin */
    *next = *cur;
    char loc_clean[GE_HTTP_MAX_URL_BYTES];
    if (loc_len >= sizeof(loc_clean)) {
        ge_format_err_str(err_str, err_cap, "http: redirect path too long");
        return -1;
    }
    memcpy(loc_clean, loc, loc_len + 1);
    char *hash = strchr(loc_clean, '#');
    if (hash) *hash = '\0';

    if (loc_clean[0] == '/') {
        snprintf(next->path_query, sizeof(next->path_query), "%s", loc_clean);
    } else if (loc_clean[0] == '?') {
        /* Keep current path (before '?'), replace query */
        char base_path[GE_HTTP_MAX_URL_BYTES];
        snprintf(base_path, sizeof(base_path), "%s", cur->path_query);
        char *q = strchr(base_path, '?');
        if (q) *q = '\0';
        if (base_path[0] == '\0') strcpy(base_path, "/");
        int n = snprintf(next->path_query, sizeof(next->path_query), "%s%s", base_path, loc_clean);
        if (n < 0 || (size_t)n >= sizeof(next->path_query)) {
            ge_format_err_str(err_str, err_cap, "http: redirect path too long");
            return -1;
        }
    } else {
        /* Resolve against current directory */
        char base_dir[GE_HTTP_MAX_URL_BYTES];
        snprintf(base_dir, sizeof(base_dir), "%s", cur->path_query);
        char *q = strchr(base_dir, '?');
        if (q) *q = '\0';
        char *slash = strrchr(base_dir, '/');
        if (slash) {
            slash[1] = '\0';
        } else {
            strcpy(base_dir, "/");
        }
        int n = snprintf(next->path_query, sizeof(next->path_query), "%s%s", base_dir, loc_clean);
        if (n < 0 || (size_t)n >= sizeof(next->path_query)) {
            ge_format_err_str(err_str, err_cap, "http: redirect path too long");
            return -1;
        }
    }
    return 0;
}

static int ge_tls_setup_and_handshake(
    int fd,
    const char *host_clean,
    int has_deadline,
    uint64_t deadline_ms,
    SSL_CTX **ctx_out,
    SSL **ssl_out,
    char *err_str,
    size_t err_cap
) {
    *ctx_out = NULL;
    *ssl_out = NULL;

    /* Fresh SSL_CTX per connection ensures SSL_CERT_FILE / SSL_CERT_DIR are always respected. */
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        ge_format_ossl_err(err_str, err_cap, "tls: SSL_CTX_new failed");
        return -1;
    }
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) {
        ge_format_ossl_err(err_str, err_cap, "tls: set min TLS 1.2 failed");
        SSL_CTX_free(ctx);
        return -1;
    }
    SSL_CTX_set_mode(ctx, SSL_MODE_RELEASE_BUFFERS | SSL_MODE_ENABLE_PARTIAL_WRITE |
                              SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
        ge_format_ossl_err(err_str, err_cap, "tls: SSL_CTX_set_default_verify_paths failed");
        SSL_CTX_free(ctx);
        return -1;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        ge_format_ossl_err(err_str, err_cap, "tls: SSL_new failed");
        SSL_CTX_free(ctx);
        return -1;
    }

    /* RFC 6066 §3: SNI must not be sent for IP literals; verify IP SAN or DNS hostname. */
    struct in_addr addr4;
    struct in6_addr addr6;
    int is_ip = (inet_pton(AF_INET, host_clean, &addr4) == 1) ||
                (inet_pton(AF_INET6, host_clean, &addr6) == 1);

    X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
    X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    if (is_ip) {
        if (X509_VERIFY_PARAM_set1_ip_asc(param, host_clean) != 1) {
            ge_format_ossl_err(err_str, err_cap, "tls: X509_VERIFY_PARAM_set1_ip_asc failed");
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            return -1;
        }
    } else {
        if (SSL_set_tlsext_host_name(ssl, host_clean) != 1) {
            ge_format_ossl_err(err_str, err_cap, "tls: SSL_set_tlsext_host_name failed");
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            return -1;
        }
        if (X509_VERIFY_PARAM_set1_host(param, host_clean, strlen(host_clean)) != 1) {
            ge_format_ossl_err(err_str, err_cap, "tls: X509_VERIFY_PARAM_set1_host failed");
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            return -1;
        }
    }

    static const unsigned char alpn[] = {8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    (void)SSL_set_alpn_protos(ssl, alpn, sizeof(alpn));

    if (SSL_set_fd(ssl, fd) != 1) {
        ge_format_ossl_err(err_str, err_cap, "tls: SSL_set_fd failed");
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return -1;
    }

    for (;;) {
        ERR_clear_error();
        int rc = SSL_connect(ssl);
        if (rc == 1) {
            *ctx_out = ctx;
            *ssl_out = ssl;
            return 0;
        }
        int ssl_err = SSL_get_error(ssl, rc);
        if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE) {
            short ev = (ssl_err == SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT;
            int prc = ge_poll_once(fd, ev, has_deadline, deadline_ms);
            if (prc == 0) {
                ge_format_err_str(err_str, err_cap, "tls: handshake timed out");
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                return -1;
            }
            if (prc < 0) {
                ge_format_err_str(err_str, err_cap, "tls: poll failed during handshake");
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                return -1;
            }
            continue;
        }
        long vres = SSL_get_verify_result(ssl);
        if (vres != X509_V_OK) {
            ge_format_err_str(err_str, err_cap, "tls: certificate verify failed: %s",
                              X509_verify_cert_error_string(vres));
        } else {
            ge_format_ossl_err(err_str, err_cap, "tls: handshake failed");
        }
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return -1;
    }
}

static int ge_io_write_all(ge_io_t *io, const uint8_t *buf, size_t len,
                           char *err_str, size_t err_cap) {
    size_t off = 0;
    while (off < len) {
        size_t rem = len - off;
        if (io->ssl) {
            int chunk = (rem > 16384) ? 16384 : (int)rem;
            ERR_clear_error();
            int rc = SSL_write(io->ssl, buf + off, chunk);
            if (rc > 0) {
                off += (size_t)rc;
                continue;
            }
            int ssl_err = SSL_get_error(io->ssl, rc);
            if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE) {
                short ev = (ssl_err == SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT;
                int prc = ge_poll_once(io->fd, ev, io->has_deadline, io->deadline_ms);
                if (prc == 0) {
                    ge_format_err_str(err_str, err_cap, "http: write timed out");
                    return -1;
                }
                if (prc < 0) {
                    ge_format_err_str(err_str, err_cap, "http: poll error on write");
                    return -1;
                }
                continue;
            }
            ge_format_ossl_err(err_str, err_cap, "http: SSL_write failed");
            return -1;
        } else {
#ifdef MSG_NOSIGNAL
            ssize_t n = send(io->fd, buf + off, rem, MSG_NOSIGNAL);
            if (n < 0 && errno == ENOTSOCK) {
                n = write(io->fd, buf + off, rem);
            }
#else
            ssize_t n = write(io->fd, buf + off, rem);
#endif
            if (n > 0) {
                off += (size_t)n;
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                int prc = ge_poll_once(io->fd, POLLOUT, io->has_deadline, io->deadline_ms);
                if (prc == 0) {
                    ge_format_err_str(err_str, err_cap, "http: write timed out");
                    return -1;
                }
                if (prc < 0) {
                    ge_format_err_str(err_str, err_cap, "http: poll error on write");
                    return -1;
                }
                continue;
            }
            ge_format_err_str(err_str, err_cap, "http: write failed (errno %d)", errno);
            return -1;
        }
    }
    return 0;
}

static ssize_t ge_io_read_some(ge_io_t *io, uint8_t *buf, size_t cap, int *eof_out,
                               char *err_str, size_t err_cap) {
    *eof_out = 0;
    for (;;) {
        if (io->ssl) {
            int chunk = (cap > 16384) ? 16384 : (int)cap;
            ERR_clear_error();
            int rc = SSL_read(io->ssl, buf, chunk);
            if (rc > 0) return (ssize_t)rc;
            int ssl_err = SSL_get_error(io->ssl, rc);
            if (ssl_err == SSL_ERROR_ZERO_RETURN) {
                *eof_out = 1;
                return 0;
            }
            if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE) {
                short ev = (ssl_err == SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT;
                int prc = ge_poll_once(io->fd, ev, io->has_deadline, io->deadline_ms);
                if (prc == 0) {
                    ge_format_err_str(err_str, err_cap, "http: read timed out");
                    return -1;
                }
                if (prc < 0) {
                    ge_format_err_str(err_str, err_cap, "http: poll error on read");
                    return -1;
                }
                continue;
            }
            if (ssl_err == SSL_ERROR_SYSCALL && ERR_peek_error() == 0 && rc == 0) {
                *eof_out = 1;
                return 0;
            }
#ifdef SSL_R_UNEXPECTED_EOF_WHILE_READING
            if (ssl_err == SSL_ERROR_SSL &&
                ERR_GET_REASON(ERR_peek_error()) == SSL_R_UNEXPECTED_EOF_WHILE_READING) {
                ERR_clear_error();
                *eof_out = 1;
                return 0;
            }
#endif
            ge_format_ossl_err(err_str, err_cap, "http: SSL_read failed");
            return -1;
        } else {
            ssize_t n = read(io->fd, buf, cap);
            if (n > 0) return n;
            if (n == 0) {
                *eof_out = 1;
                return 0;
            }
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                int prc = ge_poll_once(io->fd, POLLIN, io->has_deadline, io->deadline_ms);
                if (prc == 0) {
                    ge_format_err_str(err_str, err_cap, "http: read timed out");
                    return -1;
                }
                if (prc < 0) {
                    ge_format_err_str(err_str, err_cap, "http: poll error on read");
                    return -1;
                }
                continue;
            }
            ge_format_err_str(err_str, err_cap, "http: read failed (errno %d)", errno);
            return -1;
        }
    }
}

/* Buffered reader for HTTP response parsing */
typedef struct {
    ge_io_t *io;
    uint8_t buf[16384];
    size_t pos;
    size_t end;
    int eof;
} ge_http_reader_t;

static int ge_reader_fill(ge_http_reader_t *rd, char *err_str, size_t err_cap) {
    if (rd->pos < rd->end) return 1;
    if (rd->eof) return 0;
    rd->pos = 0;
    rd->end = 0;
    int eof = 0;
    ssize_t n = ge_io_read_some(rd->io, rd->buf, sizeof(rd->buf), &eof, err_str, err_cap);
    if (n < 0) return -1;
    if (eof) {
        rd->eof = 1;
        return 0;
    }
    rd->end = (size_t)n;
    return 1;
}

static int ge_reader_read_line(
    ge_http_reader_t *rd,
    char *line,
    size_t line_cap,
    size_t *line_len_out,
    char *err_str,
    size_t err_cap
) {
    size_t len = 0;
    for (;;) {
        if (rd->pos >= rd->end) {
            int frc = ge_reader_fill(rd, err_str, err_cap);
            if (frc < 0) return -1;
            if (frc == 0) {
                ge_format_err_str(err_str, err_cap, "http: unexpected EOF reading line");
                return -1;
            }
        }
        uint8_t ch = rd->buf[rd->pos++];
        if (ch == '\n') {
            if (len > 0 && line[len - 1] == '\r') len--;
            line[len] = '\0';
            if (line_len_out) *line_len_out = len;
            return 0;
        }
        if (len + 1 >= line_cap) {
            ge_format_err_str(err_str, err_cap, "http: header or chunk line too long");
            return -1;
        }
        line[len++] = (char)ch;
    }
}

static int ge_reader_read_exact(
    ge_http_reader_t *rd,
    ge_dynbuf_t *dst,
    uint64_t count,
    uint64_t max_total,
    char *err_str,
    size_t err_cap
) {
    if ((uint64_t)dst->len > max_total || count > max_total - (uint64_t)dst->len) {
        ge_format_err_str(err_str, err_cap, "http: response body exceeds max_body_bytes");
        return -1;
    }
    uint64_t rem = count;
    while (rem > 0) {
        if (rd->pos >= rd->end) {
            int frc = ge_reader_fill(rd, err_str, err_cap);
            if (frc < 0) return -1;
            if (frc == 0) {
                ge_format_err_str(err_str, err_cap, "http: truncated response body");
                return -1;
            }
        }
        size_t avail = rd->end - rd->pos;
        size_t take = ((uint64_t)avail > rem) ? (size_t)rem : avail;
        int arc = ge_dynbuf_append(dst, rd->buf + rd->pos, take, max_total);
        if (arc == -2) {
            ge_format_err_str(err_str, err_cap, "http: response body exceeds max_body_bytes");
            return -1;
        }
        if (arc != 0) {
            ge_format_err_str(err_str, err_cap, "http: out of memory reading body");
            return -1;
        }
        rd->pos += take;
        rem -= (uint64_t)take;
    }
    return 0;
}

static int ge_str_contains_token_ci(const char *haystack, const char *token) {
    size_t tlen = strlen(token);
    const char *p = haystack;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ',') p++;
        const char *start = p;
        while (*p && *p != ',') p++;
        const char *end = p;
        while (end > start && (end[-1] == ' ' || end[-1] == '\t')) end--;
        if ((size_t)(end - start) == tlen && strncasecmp(start, token, tlen) == 0) {
            return 1;
        }
    }
    return 0;
}

static int ge_parse_u64_strict(const char *s, uint64_t *out) {
    if (!s || *s == '\0') return -1;
    uint64_t acc = 0;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') return -1;
        uint64_t d = (uint64_t)(*p - '0');
        if (acc > (UINT64_MAX - d) / 10ULL) return -1;
        acc = acc * 10ULL + d;
    }
    *out = acc;
    return 0;
}

static int ge_parse_hex_u64(const char *s, uint64_t *out) {
    while (*s == ' ' || *s == '\t') s++;
    uint64_t acc = 0;
    int digits = 0;
    while (*s) {
        char c = *s;
        uint64_t v = 0;
        if (c >= '0' && c <= '9') v = (uint64_t)(c - '0');
        else if (c >= 'a' && c <= 'f') v = (uint64_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v = (uint64_t)(c - 'A' + 10);
        else break;
        if (acc > (UINT64_MAX - v) / 16ULL) return -1;
        acc = acc * 16ULL + v;
        digits++;
        s++;
    }
    if (digits == 0) return -1;
    while (*s == ' ' || *s == '\t') s++;
    if (*s != '\0' && *s != ';') return -1;
    *out = acc;
    return 0;
}

typedef struct {
    int32_t status;
    uint8_t *body;
    size_t body_len;
    char location[GE_HTTP_MAX_URL_BYTES];
} ge_http_exchange_t;

static int ge_http_exchange(
    ge_io_t *io,
    const char *method,
    const char *host_clean,
    uint16_t port,
    int is_https,
    const char *path_query,
    const uint8_t *bearer,
    size_t bearer_len,
    const uint8_t *user_agent,
    size_t ua_len,
    uint64_t max_body_bytes,
    ge_http_exchange_t *out,
    char *err_str,
    size_t err_cap
) {
    memset(out, 0, sizeof(*out));

    /* Format Host header (bracket IPv6, omit default port 80/443). */
    char host_hdr[300];
    int is_v6 = (strchr(host_clean, ':') != NULL);
    int is_default_port = (is_https ? (port == 443) : (port == 80));
    if (is_v6) {
        if (is_default_port) {
            snprintf(host_hdr, sizeof(host_hdr), "[%s]", host_clean);
        } else {
            snprintf(host_hdr, sizeof(host_hdr), "[%s]:%u", host_clean, (unsigned)port);
        }
    } else {
        if (is_default_port) {
            snprintf(host_hdr, sizeof(host_hdr), "%s", host_clean);
        } else {
            snprintf(host_hdr, sizeof(host_hdr), "%s:%u", host_clean, (unsigned)port);
        }
    }

    /* Build HTTP/1.1 request head */
    ge_dynbuf_t req = {0};
    char req_line[GE_HTTP_MAX_URL_BYTES + 128];
    int n = snprintf(req_line, sizeof(req_line),
                     "%s %s HTTP/1.1\r\nHost: %s\r\n",
                     method, path_query, host_hdr);
    if (n < 0 || (size_t)n >= sizeof(req_line) ||
        ge_dynbuf_append(&req, (const uint8_t *)req_line, (size_t)n, 131072) != 0) {
        free(req.data);
        ge_format_err_str(err_str, err_cap, "http: request line build failed");
        return -1;
    }

    if (user_agent && ua_len > 0) {
        const char *hdr = "User-Agent: ";
        if (ge_dynbuf_append(&req, (const uint8_t *)hdr, strlen(hdr), 131072) != 0 ||
            ge_dynbuf_append(&req, user_agent, ua_len, 131072) != 0 ||
            ge_dynbuf_append(&req, (const uint8_t *)"\r\n", 2, 131072) != 0) {
            free(req.data);
            ge_format_err_str(err_str, err_cap, "http: User-Agent header build failed");
            return -1;
        }
    }

    if (bearer && bearer_len > 0) {
        const char *hdr = "Authorization: Bearer ";
        if (ge_dynbuf_append(&req, (const uint8_t *)hdr, strlen(hdr), 131072) != 0 ||
            ge_dynbuf_append(&req, bearer, bearer_len, 131072) != 0 ||
            ge_dynbuf_append(&req, (const uint8_t *)"\r\n", 2, 131072) != 0) {
            free(req.data);
            ge_format_err_str(err_str, err_cap, "http: Authorization header build failed");
            return -1;
        }
    }

    const char *tail = "Accept-Encoding: identity\r\nConnection: close\r\n\r\n";
    if (ge_dynbuf_append(&req, (const uint8_t *)tail, strlen(tail), 131072) != 0) {
        free(req.data);
        ge_format_err_str(err_str, err_cap, "http: request build failed");
        return -1;
    }

    int wrc = ge_io_write_all(io, req.data, req.len, err_str, err_cap);
    free(req.data);
    if (wrc != 0) return -1;

    /* Parse response headers (skipping 1xx interim responses except 101) */
    ge_http_reader_t rd;
    memset(&rd, 0, sizeof(rd));
    rd.io = io;

    int32_t status = 0;
    int is_chunked = 0;
    int has_content_len = 0;
    uint64_t content_len = 0;
    int ce_mode = 0; /* 0 = identity, 1 = gzip, 2 = deflate */

    for (;;) {
        status = 0;
        is_chunked = 0;
        has_content_len = 0;
        content_len = 0;
        ce_mode = 0;
        out->location[0] = '\0';

        char line[8192];
        size_t line_len = 0;
        size_t hdr_bytes = 0;

        if (ge_reader_read_line(&rd, line, sizeof(line), &line_len, err_str, err_cap) != 0) {
            return -1;
        }
        hdr_bytes += line_len + 2;

        if (line_len < 12 || strncasecmp(line, "HTTP/1.", 7) != 0 || line[8] != ' ') {
            ge_format_err_str(err_str, err_cap, "http: malformed status line");
            return -1;
        }
        if (line[9] < '1' || line[9] > '5' ||
            line[10] < '0' || line[10] > '9' ||
            line[11] < '0' || line[11] > '9' ||
            (line[12] != '\0' && line[12] != ' ')) {
            ge_format_err_str(err_str, err_cap, "http: invalid HTTP status code");
            return -1;
        }
        status = (line[9] - '0') * 100 + (line[10] - '0') * 10 + (line[11] - '0');

        for (;;) {
            if (ge_reader_read_line(&rd, line, sizeof(line), &line_len, err_str, err_cap) != 0) {
                return -1;
            }
            hdr_bytes += line_len + 2;
            if (hdr_bytes > GE_HTTP_MAX_HDR_BYTES) {
                ge_format_err_str(err_str, err_cap, "http: response headers exceed limit");
                return -1;
            }
            if (line_len == 0) break;

            char *colon = strchr(line, ':');
            if (!colon) continue;
            *colon = '\0';
            const char *name = line;
            char *val = colon + 1;
            while (*val == ' ' || *val == '\t') val++;
            size_t vlen = strlen(val);
            while (vlen > 0 && (val[vlen - 1] == ' ' || val[vlen - 1] == '\t')) {
                val[--vlen] = '\0';
            }

            if (strcasecmp(name, "Transfer-Encoding") == 0) {
                if (ge_str_contains_token_ci(val, "chunked")) {
                    is_chunked = 1;
                }
            } else if (strcasecmp(name, "Content-Length") == 0) {
                uint64_t parsed = 0;
                if (ge_parse_u64_strict(val, &parsed) != 0) {
                    ge_format_err_str(err_str, err_cap, "http: invalid Content-Length");
                    return -1;
                }
                if (has_content_len && content_len != parsed) {
                    ge_format_err_str(err_str, err_cap, "http: conflicting Content-Length headers");
                    return -1;
                }
                has_content_len = 1;
                content_len = parsed;
            } else if (strcasecmp(name, "Content-Encoding") == 0) {
                if (ge_str_contains_token_ci(val, "gzip") ||
                    ge_str_contains_token_ci(val, "x-gzip")) {
                    ce_mode = 1;
                } else if (ge_str_contains_token_ci(val, "deflate")) {
                    ce_mode = 2;
                }
            } else if (strcasecmp(name, "Location") == 0) {
                if (vlen < sizeof(out->location)) {
                    memcpy(out->location, val, vlen + 1);
                }
            }
        }

        if (status >= 100 && status <= 199 && status != 101) {
            continue;
        }
        break;
    }

    out->status = status;

    /* Responses without a message body (RFC 9112 §6.3) */
    if (strcasecmp(method, "HEAD") == 0 || status == 204 || status == 304 ||
        (status >= 100 && status <= 199)) {
        return 0;
    }

    /* Raw wire limit: exact max_body_bytes for identity; bounded for compressed bodies too. */
    uint64_t wire_limit = max_body_bytes;
    if (ce_mode != 0) {
        if (wire_limit <= UINT64_MAX - 65536ULL) {
            wire_limit += 65536ULL;
        } else {
            wire_limit = UINT64_MAX;
        }
    }

    ge_dynbuf_t body = {0};
    if (is_chunked) {
        char cline[256];
        for (;;) {
            if (ge_reader_read_line(&rd, cline, sizeof(cline), NULL, err_str, err_cap) != 0) {
                free(body.data);
                return -1;
            }
            uint64_t chunk_sz = 0;
            if (ge_parse_hex_u64(cline, &chunk_sz) != 0) {
                free(body.data);
                ge_format_err_str(err_str, err_cap, "http: invalid chunked size line");
                return -1;
            }
            if (chunk_sz == 0) {
                /* Consume optional trailer lines until empty line (tolerate EOF after 0\r\n). */
                for (int t = 0; t < 64; t++) {
                    size_t tlen = 0;
                    if (ge_reader_read_line(&rd, cline, sizeof(cline), &tlen, err_str, err_cap) != 0) {
                        break;
                    }
                    if (tlen == 0) break;
                }
                break;
            }
            if (ge_reader_read_exact(&rd, &body, chunk_sz, wire_limit, err_str, err_cap) != 0) {
                free(body.data);
                return -1;
            }
            size_t crlf_len = 0;
            if (ge_reader_read_line(&rd, cline, sizeof(cline), &crlf_len, err_str, err_cap) != 0 ||
                crlf_len != 0) {
                free(body.data);
                ge_format_err_str(err_str, err_cap, "http: malformed chunk terminator");
                return -1;
            }
        }
    } else if (has_content_len) {
        if (ge_reader_read_exact(&rd, &body, content_len, wire_limit, err_str, err_cap) != 0) {
            free(body.data);
            return -1;
        }
    } else {
        /* EOF-terminated body */
        for (;;) {
            if (rd.pos < rd.end) {
                size_t avail = rd.end - rd.pos;
                int arc = ge_dynbuf_append(&body, rd.buf + rd.pos, avail, wire_limit);
                if (arc == -2) {
                    free(body.data);
                    ge_format_err_str(err_str, err_cap, "http: response body exceeds max_body_bytes");
                    return -1;
                }
                if (arc != 0) {
                    free(body.data);
                    ge_format_err_str(err_str, err_cap, "http: out of memory reading body");
                    return -1;
                }
                rd.pos = rd.end;
            }
            int frc = ge_reader_fill(&rd, err_str, err_cap);
            if (frc < 0) {
                free(body.data);
                return -1;
            }
            if (frc == 0) break;
        }
    }

    /* Transparent zlib decompression if server sent Content-Encoding: gzip or deflate */
    if (ce_mode != 0 && body.len > 0) {
        uint8_t *inflated = NULL;
        size_t inflated_len = 0;
        int irc = -1;
        if (ce_mode == 1) {
            irc = ge_zlib_inflate_raw_impl(body.data, body.len, MAX_WBITS + 32, max_body_bytes,
                                           &inflated, &inflated_len, err_str, err_cap);
        } else {
            /* Try zlib-wrapped deflate first; fall back to raw deflate if not a size violation. */
            irc = ge_zlib_inflate_raw_impl(body.data, body.len, MAX_WBITS, max_body_bytes,
                                           &inflated, &inflated_len, err_str, err_cap);
            if (irc == -1) {
                irc = ge_zlib_inflate_raw_impl(body.data, body.len, -MAX_WBITS, max_body_bytes,
                                               &inflated, &inflated_len, err_str, err_cap);
            }
        }
        free(body.data);
        if (irc != 0) return -1;
        out->body = inflated;
        out->body_len = inflated_len;
        return 0;
    }

    out->body = body.data;
    out->body_len = body.len;
    return 0;
}

void *ge_http_request(
    const uint8_t *method,
    size_t method_len,
    const uint8_t *url,
    size_t url_len,
    const uint8_t *bearer,
    size_t bearer_len,
    const uint8_t *user_agent,
    size_t ua_len,
    int64_t timeout_ms,
    uint64_t max_body_bytes,
    int32_t max_redirects,
    int32_t allow_cross_host_redirect
) {
    char err_str[512];
    err_str[0] = '\0';

    if (!ge_is_http_token(method, method_len)) {
        return ge_resp_new_err("http: invalid HTTP method");
    }
    if (bearer && bearer_len > 0 && ge_has_ctl_bytes(bearer, bearer_len, 0)) {
        return ge_resp_new_err("http: invalid bearer token");
    }
    if (user_agent && ua_len > 0 && ge_has_ctl_bytes(user_agent, ua_len, 1)) {
        return ge_resp_new_err("http: invalid user-agent");
    }

    char cur_method[36];
    memcpy(cur_method, method, method_len);
    cur_method[method_len] = '\0';

    ge_url_t orig_url;
    if (ge_parse_url(url, url_len, &orig_url, err_str, sizeof(err_str)) != 0) {
        return ge_resp_new_err(err_str);
    }
    ge_url_t cur_url = orig_url;

    int has_deadline = (timeout_ms >= 0);
    uint64_t deadline = has_deadline ? (ge_monotonic_ms() + (uint64_t)timeout_ms) : 0;
    int32_t redirects_done = 0;

    for (;;) {
        int fd = ge_tcp_connect_deadline(cur_url.host, cur_url.port, has_deadline, deadline,
                                         err_str, sizeof(err_str));
        if (fd < 0) {
            return ge_resp_new_err(err_str);
        }

        SSL_CTX *ctx = NULL;
        SSL *ssl = NULL;
        if (cur_url.is_https) {
            if (ge_tls_setup_and_handshake(fd, cur_url.host, has_deadline, deadline,
                                           &ctx, &ssl, err_str, sizeof(err_str)) != 0) {
                close(fd);
                return ge_resp_new_err(err_str);
            }
        }

        /* NEVER forward Authorization across different origins on redirect. */
        int send_auth = (bearer && bearer_len > 0 && ge_same_origin(&orig_url, &cur_url));

        ge_io_t io;
        io.fd = fd;
        io.ssl = ssl;
        io.has_deadline = has_deadline;
        io.deadline_ms = deadline;

        ge_http_exchange_t ex;
        int ex_rc = ge_http_exchange(
            &io,
            cur_method,
            cur_url.host,
            cur_url.port,
            cur_url.is_https,
            cur_url.path_query,
            send_auth ? bearer : NULL,
            send_auth ? bearer_len : 0,
            user_agent,
            ua_len,
            max_body_bytes,
            &ex,
            err_str,
            sizeof(err_str)
        );

        if (ssl) {
            (void)SSL_shutdown(ssl);
            SSL_free(ssl);
        }
        if (ctx) SSL_CTX_free(ctx);
        close(fd);

        if (ex_rc != 0) {
            return ge_resp_new_err(err_str);
        }

        int is_redir = (ex.status == 301 || ex.status == 302 || ex.status == 303 ||
                        ex.status == 307 || ex.status == 308);
        if (!is_redir || ex.location[0] == '\0' || max_redirects <= 0) {
            return ge_resp_new_ok(ex.status, ex.body, ex.body_len);
        }

        free(ex.body);
        ex.body = NULL;
        ex.body_len = 0;

        if (redirects_done >= max_redirects) {
            return ge_resp_new_err("http: too many redirects");
        }

        ge_url_t next_url;
        if (ge_resolve_redirect(&cur_url, ex.location, &next_url, err_str, sizeof(err_str)) != 0) {
            return ge_resp_new_err(err_str);
        }
        if (!allow_cross_host_redirect && !ge_same_origin(&orig_url, &next_url)) {
            return ge_resp_new_err("http: cross-host redirect refused");
        }

        if (ex.status == 303 ||
            ((ex.status == 301 || ex.status == 302) && strcasecmp(cur_method, "POST") == 0)) {
            strcpy(cur_method, "GET");
        }
        cur_url = next_url;
        redirects_done++;
    }
}

void *ge_http_get_over_fd(
    int32_t fd,
    int32_t use_tls,
    const uint8_t *host,
    size_t host_len,
    uint16_t port,
    const uint8_t *path_query,
    size_t path_len,
    const uint8_t *user_agent,
    size_t ua_len,
    int64_t timeout_ms,
    uint64_t max_body_bytes
) {
    char err_str[512];
    err_str[0] = '\0';

    if (fd < 0) {
        return ge_resp_new_err("http: invalid socket fd");
    }
    char host_clean[256];
    if (ge_normalize_host_z(host, host_len, host_clean) != 0) {
        return ge_resp_new_err("http: invalid host");
    }
    if (port == 0) {
        return ge_resp_new_err("http: invalid port");
    }
    if (user_agent && ua_len > 0 && ge_has_ctl_bytes(user_agent, ua_len, 1)) {
        return ge_resp_new_err("http: invalid user-agent");
    }

    char pq[GE_HTTP_MAX_URL_BYTES];
    if (!path_query || path_len == 0) {
        strcpy(pq, "/");
    } else {
        if (path_len >= sizeof(pq) || ge_has_ctl_bytes(path_query, path_len, 0)) {
            return ge_resp_new_err("http: invalid path_query");
        }
        memcpy(pq, path_query, path_len);
        pq[path_len] = '\0';
    }

    int orig_flags = fcntl(fd, F_GETFL, 0);
    int restore_flags = 0;
    if (orig_flags >= 0 && !(orig_flags & O_NONBLOCK)) {
        if (fcntl(fd, F_SETFL, orig_flags | O_NONBLOCK) == 0) {
            restore_flags = 1;
        }
    }

    int has_deadline = (timeout_ms >= 0);
    uint64_t deadline = has_deadline ? (ge_monotonic_ms() + (uint64_t)timeout_ms) : 0;

    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    if (use_tls != 0) {
        if (ge_tls_setup_and_handshake(fd, host_clean, has_deadline, deadline,
                                       &ctx, &ssl, err_str, sizeof(err_str)) != 0) {
            if (restore_flags) (void)fcntl(fd, F_SETFL, orig_flags);
            return ge_resp_new_err(err_str);
        }
    }

    ge_io_t io;
    io.fd = fd;
    io.ssl = ssl;
    io.has_deadline = has_deadline;
    io.deadline_ms = deadline;

    ge_http_exchange_t ex;
    int ex_rc = ge_http_exchange(
        &io,
        "GET",
        host_clean,
        port,
        (use_tls != 0),
        pq,
        NULL,
        0,
        user_agent,
        ua_len,
        max_body_bytes,
        &ex,
        err_str,
        sizeof(err_str)
    );

    if (ssl) {
        (void)SSL_shutdown(ssl);
        SSL_free(ssl);
    }
    if (ctx) SSL_CTX_free(ctx);
    if (restore_flags) (void)fcntl(fd, F_SETFL, orig_flags);

    if (ex_rc != 0) {
        return ge_resp_new_err(err_str);
    }
    return ge_resp_new_ok(ex.status, ex.body, ex.body_len);
}

int32_t ge_http_resp_ok(void *h) {
    ge_http_resp_t *r = (ge_http_resp_t *)h;
    if (!r) return 0;
    return r->ok ? 1 : 0;
}

int32_t ge_http_resp_status(void *h) {
    ge_http_resp_t *r = (ge_http_resp_t *)h;
    if (!r) return 0;
    return r->status;
}

uint64_t ge_http_resp_body_len(void *h) {
    ge_http_resp_t *r = (ge_http_resp_t *)h;
    if (!r) return 0;
    return (uint64_t)r->body_len;
}

uint64_t ge_http_resp_copy_body(void *h, uint64_t offset, uint8_t *dst, size_t dst_len) {
    ge_http_resp_t *r = (ge_http_resp_t *)h;
    if (!r || !dst || dst_len == 0 || offset >= (uint64_t)r->body_len) return 0;
    size_t off = (size_t)offset;
    size_t avail = r->body_len - off;
    size_t n = (dst_len < avail) ? dst_len : avail;
    memcpy(dst, r->body + off, n);
    return (uint64_t)n;
}

uint64_t ge_http_resp_copy_err(void *h, uint8_t *dst, size_t dst_len) {
    ge_http_resp_t *r = (ge_http_resp_t *)h;
    if (!r || !r->err || !dst || dst_len == 0 || r->err_len == 0) return 0;
    size_t n = (dst_len < r->err_len) ? dst_len : r->err_len;
    memcpy(dst, r->err, n);
    return (uint64_t)n;
}

void ge_http_resp_free(void *h) {
    ge_http_resp_t *r = (ge_http_resp_t *)h;
    if (!r) return;
    free(r->body);
    free(r->err);
    free(r);
}

/*
 * Non-destructive MSG_PEEK check for peer FIN/RST on a non-blocking socket:
 *   1 = peer closed (EOF) or fatal socket error (RST/broken)
 *   2 = unread pipelined data is buffered (peer has not closed yet)
 *   0 = EAGAIN / EWOULDBLOCK (no data and still open)
 */
int32_t ge_posix_peek_eof(int32_t fd) {
    if (fd < 0) return 1;
    uint8_t b = 0;
    for (;;) {
        ssize_t n = recv((int)fd, &b, 1, MSG_PEEK | MSG_DONTWAIT);
        if (n == 0) return 1;
        if (n > 0) return 2;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        return 1;
    }
}
