#ifndef GE_CORE_H
#define GE_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * 1. OpenSSL 3.x Cryptographic Primitives
 * ========================================================================= */

/*
 * Constant-time byte-slice equality backed by OpenSSL CRYPTO_memcmp.
 * Returns 1 iff a_len == b_len and (a_len == 0 or CRYPTO_memcmp == 0), else 0.
 */
int32_t ge_crypto_ct_eq(
    const uint8_t *a,
    size_t a_len,
    const uint8_t *b,
    size_t b_len
);

/*
 * Fills buf[0..len] with cryptographically strong random bytes via RAND_bytes.
 * Returns 0 on success, -1 on failure.
 */
int32_t ge_crypto_rand_bytes(uint8_t *buf, size_t len);

/* =========================================================================
 * 2. OpenSSL 3.x HTTP/1.1 + HTTPS Client (direct & over-existing-fd)
 * ========================================================================= */

/*
 * Executes an HTTP/1.1 or HTTPS request directly (never reads HTTP_PROXY or
 * HTTPS_PROXY). Always returns a non-NULL opaque ge_http_resp_t* handle unless
 * allocation fails (OOM). Caller must release with ge_http_resp_free().
 */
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
);

/*
 * Executes an HTTP/1.1 GET (optionally wrapping with OpenSSL 3.x TLS + strict
 * SSL_VERIFY_PEER & SNI/IP-SAN verification when use_tls != 0) over an
 * already-connected socket descriptor fd. Does NOT close fd.
 * Always returns a non-NULL opaque ge_http_resp_t* handle unless OOM.
 */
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
);

/* Response handle accessors */
int32_t ge_http_resp_ok(void *h);
int32_t ge_http_resp_status(void *h);
uint64_t ge_http_resp_body_len(void *h);
uint64_t ge_http_resp_copy_body(void *h, uint64_t offset, uint8_t *dst, size_t dst_len);
uint64_t ge_http_resp_copy_err(void *h, uint8_t *dst, size_t dst_len);
void ge_http_resp_free(void *h);

/* =========================================================================
 * 3. zlib Decompression & CRC32 Helpers
 * ========================================================================= */

/*
 * Inflates src[0..src_len] into an opaque ge_buf_t* handle.
 *   mode == 0: raw deflate (-MAX_WBITS)
 *   mode == 1: zlib wrapper (MAX_WBITS)
 *   mode == 2: auto zlib/gzip (MAX_WBITS + 32)
 * Strictly rejects any output exceeding max_out_bytes.
 * Returns NULL on error (writing diagnostic into err_buf/err_len_out).
 */
void *ge_zlib_inflate(
    const uint8_t *src,
    size_t src_len,
    int32_t mode,
    uint64_t max_out_bytes,
    uint8_t *err_buf,
    size_t err_cap,
    size_t *err_len_out
);

uint64_t ge_buf_len(void *h);
uint64_t ge_buf_copy(void *h, uint64_t offset, uint8_t *dst, size_t dst_len);
void ge_buf_free(void *h);
uint32_t ge_zlib_crc32(const uint8_t *src, size_t src_len);

/* =========================================================================
 * 4. POSIX Filesystem & Socket/FD Helpers
 * ========================================================================= */

int32_t ge_posix_chmod(const uint8_t *path, size_t path_len, uint32_t mode);
int32_t ge_posix_stat_mode(const uint8_t *path, size_t path_len, uint32_t *mode_out);
int32_t ge_posix_is_symlink(const uint8_t *path, size_t path_len);
int32_t ge_posix_mkdir_private_all(const uint8_t *path, size_t path_len, uint32_t mode);
int32_t ge_posix_mkdir_single(const uint8_t *path, size_t path_len, uint32_t mode);
int32_t ge_posix_mkdir_mode(const uint8_t *path, size_t path_len, uint32_t mode);
int32_t ge_posix_write_file_mode(
    const uint8_t *path,
    size_t path_len,
    const uint8_t *data,
    size_t data_len,
    uint32_t mode
);
int32_t ge_posix_rename(
    const uint8_t *from,
    size_t from_len,
    const uint8_t *to,
    size_t to_len
);
int32_t ge_posix_remove_dir_all(const uint8_t *path, size_t path_len);
int32_t ge_posix_getpid(void);
int32_t ge_posix_close_fd(int32_t fd);
int32_t ge_posix_shutdown_wr(int32_t fd);
int32_t ge_posix_set_nonblock(int32_t fd, int32_t nonblock);
int32_t ge_posix_read_fd(int32_t fd, uint8_t *buf, size_t cap, int32_t *errno_out);
int32_t ge_posix_write_fd(int32_t fd, const uint8_t *buf, size_t len, int32_t *errno_out);
int32_t ge_posix_poll_fd(int32_t fd, int32_t want_read, int32_t want_write, int64_t timeout_ms);
int32_t ge_posix_peek_eof(int32_t fd);
int32_t ge_posix_sleep_ms(int64_t ms);
int32_t ge_posix_tcp_connect(
    const uint8_t *host,
    size_t host_len,
    uint16_t port,
    int64_t timeout_ms,
    uint8_t *err_buf,
    size_t err_cap,
    size_t *err_len_out
);

#ifdef __cplusplus
}
#endif

#endif /* GE_CORE_H */
