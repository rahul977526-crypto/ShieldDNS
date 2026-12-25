#include "dns_packet.h"

#include <ctype.h>
#include <string.h>

#define DNS_HEADER_LEN 12
#define DNS_MAX_JUMPS  16
#define DNS_DEFAULT_TTL 60u

static uint16_t read_u16_be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static void write_u16_be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void write_u32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

int sdns_dns_parse_query(const uint8_t *packet, size_t packet_len, sdns_dns_query_t *out_query) {
    if (!packet || !out_query || packet_len < DNS_HEADER_LEN + 5) {
        return 0;
    }

    uint16_t flags = read_u16_be(packet + 2);
    /* Must be a query (QR == 0) */
    if ((flags & 0x8000u) != 0) {
        return 0;
    }

    uint16_t qdcount = read_u16_be(packet + 4);
    if (qdcount == 0) {
        return 0;
    }

    size_t pos = DNS_HEADER_LEN;
    size_t end_pos = 0;
    int jumped = 0;
    int jumps = 0;
    size_t name_len = 0;

    while (1) {
        if (pos >= packet_len) {
            return 0;
        }
        uint8_t label_len = packet[pos];
        if (label_len == 0) {
            if (!jumped) {
                end_pos = pos + 1;
            }
            break;
        }
        if ((label_len & 0xC0u) == 0xC0u) {
            if (pos + 1 >= packet_len) {
                return 0;
            }
            if (++jumps > DNS_MAX_JUMPS) {
                return 0; /* compression loop protection */
            }
            uint16_t ptr = (uint16_t)(((uint16_t)(label_len & 0x3Fu) << 8) | packet[pos + 1]);
            if (ptr >= packet_len || ptr < DNS_HEADER_LEN) {
                return 0;
            }
            if (!jumped) {
                end_pos = pos + 2;
                jumped = 1;
            }
            pos = ptr;
            continue;
        }
        if ((label_len & 0xC0u) != 0 || label_len > 63) {
            return 0; /* invalid label flags/length */
        }
        pos++;
        if (pos + label_len > packet_len) {
            return 0;
        }
        if (name_len > 0) {
            if (name_len + 1 >= sizeof(out_query->qname)) {
                return 0;
            }
            out_query->qname[name_len++] = '.';
        }
        if (name_len + label_len >= sizeof(out_query->qname)) {
            return 0;
        }
        for (uint8_t i = 0; i < label_len; i++) {
            out_query->qname[name_len++] = (char)tolower((unsigned char)packet[pos + i]);
        }
        pos += label_len;
    }

    out_query->qname[name_len] = '\0';
    if (name_len == 0 || end_pos + 4 > packet_len) {
        return 0;
    }

    out_query->tx_id = read_u16_be(packet);
    out_query->flags = flags;
    out_query->qtype = read_u16_be(packet + end_pos);
    out_query->qclass = read_u16_be(packet + end_pos + 2);
    out_query->question_end_offset = end_pos + 4;
    return 1;
}

size_t sdns_dns_build_block_response(
    const uint8_t *query_packet,
    size_t query_len,
    const sdns_dns_query_t *query,
    int sinkhole_mode,
    uint8_t *out_buf,
    size_t out_cap
) {
    if (!query_packet || !query || !out_buf) {
        return 0;
    }
    if (query->question_end_offset < DNS_HEADER_LEN + 5 ||
        query->question_end_offset > query_len) {
        return 0;
    }

    size_t q_section_len = query->question_end_offset - DNS_HEADER_LEN;
    size_t base_len = DNS_HEADER_LEN + q_section_len;

    int add_a = (sinkhole_mode == SDNS_SINKHOLE_IP && query->qtype == SDNS_QTYPE_A);
    int add_aaaa = (sinkhole_mode == SDNS_SINKHOLE_IP && query->qtype == SDNS_QTYPE_AAAA);

    /* Answer RR using compression pointer 0xC00C pointing to question QNAME */
    size_t answer_len = 0;
    if (add_a) {
        answer_len = 12 + 4;
    } else if (add_aaaa) {
        answer_len = 12 + 16;
    }

    size_t total_len = base_len + answer_len;
    if (total_len > out_cap) {
        return 0;
    }

    /* Header */
    write_u16_be(out_buf + 0, query->tx_id);
    /* QR=1 (response), AA=0, TC=0, RD=copied, RA=1, Z=0, RCODE=0 or 3 (NXDOMAIN) */
    uint16_t rd = query->flags & 0x0100u;
    uint16_t rcode = (sinkhole_mode == SDNS_SINKHOLE_NXDOMAIN) ? 3u : 0u;
    uint16_t resp_flags = (uint16_t)(0x8080u | rd | rcode);
    write_u16_be(out_buf + 2, resp_flags);
    write_u16_be(out_buf + 4, 1); /* QDCOUNT */
    write_u16_be(out_buf + 6, (uint16_t)(answer_len > 0 ? 1 : 0)); /* ANCOUNT */
    write_u16_be(out_buf + 8, 0); /* NSCOUNT */
    write_u16_be(out_buf + 10, 0); /* ARCOUNT */

    /* Copy exact question section */
    memcpy(out_buf + DNS_HEADER_LEN, query_packet + DNS_HEADER_LEN, q_section_len);

    if (answer_len > 0) {
        uint8_t *ans = out_buf + base_len;
        write_u16_be(ans + 0, 0xC00Cu); /* pointer to offset 12 (QNAME) */
        write_u16_be(ans + 2, query->qtype);
        write_u16_be(ans + 4, query->qclass);
        write_u32_be(ans + 8, DNS_DEFAULT_TTL);
        if (add_a) {
            write_u16_be(ans + 10, 4);
            memset(ans + 12, 0, 4); /* 0.0.0.0 */
        } else {
            write_u16_be(ans + 10, 16);
            memset(ans + 12, 0, 16); /* :: */
        }
    }

    return total_len;
}
