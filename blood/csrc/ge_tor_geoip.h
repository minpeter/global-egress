/*
 * ge_tor_geoip.h - Bundled IPv4 GeoIP database for global-egress embedded Tor.
 *
 * GeoIP data derived from Tor Project `tor-geoip-db` 0.1.1 (MIT OR Apache-2.0;
 * underlying IPFire Location database CC BY-SA 4.0).
 */

#ifndef GE_TOR_GEOIP_H
#define GE_TOR_GEOIP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Looks up a host-byte-order IPv4 address (e.g. 0x08080808 for 8.8.8.8).
 * If found, writes two lowercase ASCII country code characters plus NUL into
 * out_cc[0..2] and returns 1. Otherwise writes NUL to out_cc[0] (if non-NULL)
 * and returns 0.
 */
int32_t ge_tor_geoip_lookup_v4(uint32_t ipv4_host_order, char out_cc[3]);

/*
 * Parses an IPv4 dotted-quad literal in ip[0..ip_len] and looks up its country
 * code. If found and out_cc != NULL && out_cap >= 2, writes 2 lowercase ASCII
 * bytes (no NUL required) and returns 2. Otherwise returns 0.
 */
int32_t ge_tor_geoip_lookup_str(const uint8_t *ip, size_t ip_len,
                                uint8_t *out_cc, size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif /* GE_TOR_GEOIP_H */
