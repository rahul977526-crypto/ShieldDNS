#ifndef SHIELDDNS_DNS_PACKET_H
#define SHIELDDNS_DNS_PACKET_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SDNS_QTYPE_A     1
#define SDNS_QTYPE_AAAA  28
#define SDNS_QTYPE_SVCB  64
#define SDNS_QTYPE_HTTPS 65

#define SDNS_SINKHOLE_IP       0 /* 0.0.0.0 for A, :: for AAAA, NODATA for others */
#define SDNS_SINKHOLE_NXDOMAIN 1 /* RCODE = NXDOMAIN */

typedef struct {
    uint16_t tx_id;
    uint16_t flags;
    uint16_t qtype;
    uint16_t qclass;
    size_t question_end_offset; /* offset immediately after QNAME+QTYPE+QCLASS */
    char qname[256];
} sdns_dns_query_t;

/*
 * Safely parse a raw RFC 1035 DNS query packet (UDP payload).
 * Handles compression pointers safely with jump limits to avoid DoS loops.
 * Returns 1 on valid standard query, 0 if malformed/not a query.
 */
int sdns_dns_parse_query(const uint8_t *packet, size_t packet_len, sdns_dns_query_t *out_query);

/*
 * Build a valid RFC 1035 DNS response blocking the parsed query.
 * Returns response byte length written to out_buf, or 0 on error/insufficient space.
 */
size_t sdns_dns_build_block_response(
    const uint8_t *query_packet,
    size_t query_len,
    const sdns_dns_query_t *query,
    int sinkhole_mode,
    uint8_t *out_buf,
    size_t out_cap
);

#ifdef __cplusplus
}
#endif

#endif /* SHIELDDNS_DNS_PACKET_H */
