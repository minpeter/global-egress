#ifndef GE_WGTUNNEL_H
#define GE_WGTUNNEL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Error codes returned by ge_wg_dial_tcp_measured / ge_wg_listen_tcp_once:
 *   >= 0 : connected UNIX socketpair fd (caller owns & closes)
 *   -1   : general/config/internal error
 *   -2   : timeout
 *   -3   : connection refused (peer TCP RST)
 *   -4   : in-tunnel DNS failure
 */
#define GE_WG_ERR_OTHER   (-1)
#define GE_WG_ERR_TIMEOUT (-2)
#define GE_WG_ERR_REFUSED (-3)
#define GE_WG_ERR_DNS     (-4)

/* Key utilities (never leak key bytes into error strings). */
int32_t ge_wg_validate_key_b64(const uint8_t *b64, size_t len);

int32_t ge_wg_derive_pubkey_b64(
    const uint8_t *priv_b64, size_t priv_len,
    uint8_t *out_b64, size_t out_cap, size_t *out_len);

int32_t ge_wg_generate_keypair_b64(
    uint8_t *priv_out, size_t priv_cap, size_t *priv_len,
    uint8_t *pub_out, size_t pub_cap, size_t *pub_len);

/* Tunnel lifecycle. */
void *ge_wg_tunnel_open(
    const uint8_t *priv_b64, size_t priv_len,
    const uint8_t *peer_pub_b64, size_t peer_pub_len,
    const uint8_t *psk_b64, size_t psk_len,
    const uint8_t *endpoint, size_t ep_len,
    const uint8_t *addresses_csv, size_t addr_len,
    const uint8_t *dns_csv, size_t dns_len,
    uint16_t mtu, uint16_t keepalive_secs, uint16_t local_port,
    uint8_t *err_buf, size_t err_cap, size_t *err_len_out);

void ge_wg_tunnel_retain(void *handle);
void ge_wg_tunnel_release(void *handle);
void ge_wg_tunnel_close(void *handle);

int32_t ge_wg_tunnel_local_port(void *handle);

int32_t ge_wg_tunnel_set_peer_endpoint(
    void *handle, const uint8_t *ep, size_t ep_len);

/* In-tunnel TCP dial (with in-tunnel DNS + cache + pure TCP RTT measurement)
 * and single-accept passive TCP listener (for loopback tests). */
int32_t ge_wg_dial_tcp_measured(
    void *handle,
    const uint8_t *host, size_t host_len,
    uint16_t port,
    int64_t timeout_ms,
    int64_t dns_ttl_ms,
    uint64_t *tcp_rtt_ns_out,
    uint8_t *err_buf, size_t err_cap, size_t *err_len_out);

int32_t ge_wg_listen_tcp_once(
    void *handle,
    uint16_t port,
    int64_t timeout_ms,
    uint8_t *err_buf, size_t err_cap, size_t *err_len_out);

/* Telemetry & handshake readiness. */
void ge_wg_tunnel_stats(
    void *handle,
    uint64_t *bytes_sent,
    uint64_t *bytes_received,
    uint64_t *active_conns);

int32_t ge_wg_tunnel_handshake_ready(void *handle);

#ifdef __cplusplus
}
#endif

#endif /* GE_WGTUNNEL_H */
