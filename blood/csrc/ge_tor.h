/*
 * ge_tor.h - Production C11 Embedded Tor Client for global-egress.
 *
 * Implements Tor OR protocol v4/v5 over OpenSSL 3.x TLS, consensus &
 * microdescriptor fetching with authority signature verification, 3-hop ntor
 * onion circuits, stream multiplexing with authenticated SENDME v1, sticky
 * session circuit caching, and bundled GeoIP exit country filtering.
 */

#ifndef GE_TOR_H
#define GE_TOR_H

#include "ge_tor_geoip.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Dial error codes returned by ge_tor_dial (< 0). */
#define GE_TOR_ERR_OTHER        (-1)
#define GE_TOR_ERR_TIMEOUT      (-2)
#define GE_TOR_ERR_CONN_REFUSED (-3)
#define GE_TOR_ERR_EXIT_POLICY  (-4)

/*
 * Opens and bootstraps an embedded Tor client using private (0700) state_dir
 * and cache_dir without modifying preexisting parent directories.
 *
 * Fetches (or loads from cache if still valid) and cryptographically verifies
 * the live Tor microdesc consensus against the 9 Tor Directory Authorities.
 *
 * Returns an opaque handle on success, or NULL on failure with an error
 * message written to err_buf / err_len_out.
 */
void *ge_tor_open(const uint8_t *state_dir, size_t state_len,
                  const uint8_t *cache_dir, size_t cache_len,
                  int64_t bootstrap_timeout_ms,
                  uint8_t *err_buf, size_t err_cap, size_t *err_len_out);

/*
 * Closes all active Tor circuits, joins background reactor threads, and frees
 * all resources associated with handle. Safe to call with NULL.
 */
void ge_tor_retain(void *handle);
void ge_tor_release(void *handle);
void ge_tor_close(void *handle);

/*
 * Dials (host, port) over a 3-hop Tor onion circuit.
 *
 * - If session_key is non-empty, reuses a dedicated sticky circuit keyed by
 *   (session_key, exit_country).
 * - If session_key is empty, isolates this stream onto a fresh circuit.
 * - If exit_country is non-empty (2-letter ISO code, case-insensitive), selects
 *   an exit relay whose IPv4 GeoIP matches exit_country and whose exit policy
 *   permits port.
 *
 * On success returns a non-blocking AF_UNIX SOCK_STREAM fd (>= 0) connected to
 * the circuit reactor. Caller owns and must close() the returned fd.
 * On error returns a negative code (GE_TOR_ERR_*) and writes err_buf/err_len_out.
 */
int32_t ge_tor_dial(void *handle,
                    const uint8_t *host, size_t host_len, uint16_t port,
                    const uint8_t *session_key, size_t session_len,
                    const uint8_t *exit_country, size_t cc_len,
                    int64_t timeout_ms,
                    uint8_t *err_buf, size_t err_cap, size_t *err_len_out);

/*
 * Rotates (evicts) all cached sticky circuits matching session_key so the next
 * ge_tor_dial builds a brand-new circuit and exit IP.
 * Returns the number of circuits rotated (>= 0), or -1 on invalid arguments.
 */
int32_t ge_tor_rotate_session(void *handle,
                              const uint8_t *session_key, size_t session_len);

/*
 * Inspects the currently loaded Tor consensus and writes JSON summary:
 *   {"relays":N,"exits":N,"exit_countries":N,"countries":[{"country":"de","exits":N},...]}
 * sorted by (-exits, country).
 *
 * Returns 0 on success (with written length in *json_len_out), or -1 on error.
 */
int32_t ge_tor_inspect_consensus(void *handle,
                                 uint8_t *json_buf, size_t json_cap,
                                 size_t *json_len_out,
                                 uint8_t *err_buf, size_t err_cap,
                                 size_t *err_len_out);

#ifdef __cplusplus
}
#endif

#endif /* GE_TOR_H */
