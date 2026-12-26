#ifndef GE_ASYNC_H
#define GE_ASYNC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GE_ASYNC_PENDING (-99)

/*
 * Starts an asynchronous non-blocking WireGuard in-tunnel TCP dial on a
 * detached worker thread, writing a non-blocking eventfd to *notify_fd_out
 * so an epoll reactor can wait without blocking.
 * Returns an opaque job handle, or NULL on allocation/thread error.
 */
void *ge_async_dial_wg(
    void *wg_handle,
    const uint8_t *host,
    size_t host_len,
    uint16_t port,
    int64_t timeout_ms,
    int64_t dns_ttl_ms,
    int32_t *notify_fd_out
);

/*
 * Starts an asynchronous non-blocking embedded Tor 3-hop circuit + stream dial
 * on a detached worker thread, writing a non-blocking eventfd to *notify_fd_out.
 * Returns an opaque job handle, or NULL on allocation/thread error.
 */
void *ge_async_dial_tor(
    void *tor_handle,
    const uint8_t *host,
    size_t host_len,
    uint16_t port,
    const uint8_t *session_key,
    size_t session_len,
    const uint8_t *exit_country,
    size_t cc_len,
    int64_t timeout_ms,
    int32_t *notify_fd_out
);

/* Returns 1 if the async dial job has completed, 0 if still running. */
int32_t ge_async_dial_is_ready(void *job);

/*
 * Consumes a completed async dial job, closes its notify_fd, frees the job,
 * and returns the resulting stream_fd (>= 0) or negative transport error code.
 * If still running, returns GE_ASYNC_PENDING without freeing the job.
 */
int32_t ge_async_dial_take(
    void *job,
    uint64_t *rtt_ns_out,
    uint8_t *err_buf,
    size_t err_cap,
    size_t *err_len_out
);

/*
 * Cancels an in-flight (or completed) async dial job.
 * Caller MUST deregister notify_fd from epoll before calling cancel, and MUST
 * NOT close notify_fd directly (cancel/worker closes it race-free).
 */
void ge_async_dial_cancel(void *job);

#ifdef __cplusplus
}
#endif

#endif /* GE_ASYNC_H */
