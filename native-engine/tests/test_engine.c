#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../../app/src/main/cpp/blocklist_engine.h"
#include "../../app/src/main/cpp/dns_packet.h"

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static size_t build_raw_query(uint8_t *out, uint16_t tx_id, const char *domain, uint16_t qtype) {
    size_t pos = 0;
    out[pos++] = (uint8_t)(tx_id >> 8);
    out[pos++] = (uint8_t)(tx_id & 0xFF);
    out[pos++] = 0x01; /* RD = 1 */
    out[pos++] = 0x00;
    out[pos++] = 0x00; out[pos++] = 0x01; /* QDCOUNT = 1 */
    out[pos++] = 0x00; out[pos++] = 0x00;
    out[pos++] = 0x00; out[pos++] = 0x00;
    out[pos++] = 0x00; out[pos++] = 0x00;

    const char *p = domain;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen(p);
        out[pos++] = (uint8_t)len;
        memcpy(out + pos, p, len);
        pos += len;
        if (!dot) break;
        p = dot + 1;
    }
    out[pos++] = 0x00;
    out[pos++] = (uint8_t)(qtype >> 8); out[pos++] = (uint8_t)(qtype & 0xFF);
    out[pos++] = 0x00; out[pos++] = 0x01; /* IN */
    return pos;
}

static void test_blocklist_rules(void) {
    sdns_engine_t *e = sdns_engine_create(64);
    assert(e != NULL);

    /* Comments / metadata / cosmetic / unsupported should be ignored */
    assert(sdns_engine_add_rule_line(e, "") == 0);
    assert(sdns_engine_add_rule_line(e, "   # comment line") == 0);
    assert(sdns_engine_add_rule_line(e, "! AdGuard header") == 0);
    assert(sdns_engine_add_rule_line(e, "[Adblock Plus 2.0]") == 0);
    assert(sdns_engine_add_rule_line(e, "example.com##.banner") == 0);
    assert(sdns_engine_add_rule_line(e, "||example.com/ads.js^") == 0);
    assert(sdns_engine_add_rule_line(e, "||*.example.com^") == 0);
    assert(sdns_engine_add_rule_line(e, "0.0.0.0 localhost") == 0);
    assert(sdns_engine_add_rule_line(e, "0.0.0.0 127.0.0.1") == 0);

    /* Hosts format */
    assert(sdns_engine_add_rule_line(e, "0.0.0.0 doubleclick.net # google ads") == 1);
    assert(sdns_engine_add_rule_line(e, "127.0.0.1   ads.example.com  tracker.example.com") == 1);
    /* Duplicate should return 0 */
    assert(sdns_engine_add_rule_line(e, "0.0.0.0 DOUBLECLICK.NET.") == 0);

    /* AdBlock domain rules & allowlist */
    assert(sdns_engine_add_rule_line(e, "||unityads.unity3d.com^$important") == 1);
    assert(sdns_engine_add_rule_line(e, "@@||safe.ads.example.com^") == 1);
    assert(sdns_engine_add_rule_line(e, "applovin.com") == 1);

    /* Exact & subdomain matching */
    assert(sdns_engine_check_domain(e, "doubleclick.net") == SDNS_DECISION_BLOCKED);
    assert(sdns_engine_check_domain(e, "ad.g.doubleclick.net") == SDNS_DECISION_BLOCKED);
    assert(sdns_engine_check_domain(e, "AD.G.DOUBLECLICK.NET.") == SDNS_DECISION_BLOCKED);
    assert(sdns_engine_check_domain(e, "unityads.unity3d.com") == SDNS_DECISION_BLOCKED);
    assert(sdns_engine_check_domain(e, "cdn.applovin.com") == SDNS_DECISION_BLOCKED);

    /* Label-boundary safety (MUST NOT over-block!) */
    assert(sdns_engine_check_domain(e, "notdoubleclick.net") == SDNS_DECISION_DEFAULT);
    assert(sdns_engine_check_domain(e, "myapplovin.com") == SDNS_DECISION_DEFAULT);
    assert(sdns_engine_check_domain(e, "unity3d.com") == SDNS_DECISION_DEFAULT);
    assert(sdns_engine_check_domain(e, "example.com") == SDNS_DECISION_DEFAULT);

    /* Allowlist overrides parent block rule */
    assert(sdns_engine_check_domain(e, "ads.example.com") == SDNS_DECISION_BLOCKED);
    assert(sdns_engine_check_domain(e, "safe.ads.example.com") == SDNS_DECISION_ALLOWED);
    assert(sdns_engine_check_domain(e, "sub.safe.ads.example.com") == SDNS_DECISION_ALLOWED);

    sdns_stats_t st;
    sdns_engine_get_stats(e, &st);
    assert(st.block_count == 5);
    assert(st.allow_count == 1);

    sdns_engine_destroy(e);
    printf("[PASS] test_blocklist_rules\n");
}

static void test_dns_packet_parsing_and_sinkhole(void) {
    uint8_t qbuf[512];
    uint8_t rbuf[512];
    sdns_dns_query_t q;

    /* 1. IPv4 A query */
    size_t qlen = build_raw_query(qbuf, 0xABCD, "PageAd2.GoogleSyndication.com", SDNS_QTYPE_A);
    assert(sdns_dns_parse_query(qbuf, qlen, &q) == 1);
    assert(q.tx_id == 0xABCD);
    assert(q.qtype == SDNS_QTYPE_A);
    assert(strcmp(q.qname, "pagead2.googlesyndication.com") == 0);

    size_t rlen = sdns_dns_build_block_response(qbuf, qlen, &q, SDNS_SINKHOLE_IP, rbuf, sizeof(rbuf));
    assert(rlen == qlen + 16);
    assert(rbuf[0] == 0xAB && rbuf[1] == 0xCD);
    assert((rbuf[2] & 0x80) == 0x80); /* QR=1 */
    assert((rbuf[3] & 0x0F) == 0);    /* NOERROR */
    assert(rbuf[7] == 1);             /* ANCOUNT=1 */
    /* Last 4 bytes must be 0.0.0.0 */
    assert(rbuf[rlen - 4] == 0 && rbuf[rlen - 3] == 0 && rbuf[rlen - 2] == 0 && rbuf[rlen - 1] == 0);

    /* 2. IPv6 AAAA query */
    qlen = build_raw_query(qbuf, 0x1234, "ads.example.com", SDNS_QTYPE_AAAA);
    assert(sdns_dns_parse_query(qbuf, qlen, &q) == 1);
    rlen = sdns_dns_build_block_response(qbuf, qlen, &q, SDNS_SINKHOLE_IP, rbuf, sizeof(rbuf));
    assert(rlen == qlen + 28);
    for (size_t i = rlen - 16; i < rlen; i++) assert(rbuf[i] == 0);

    /* 3. HTTPS (SVCB) query returns NODATA in IP sinkhole mode */
    qlen = build_raw_query(qbuf, 0x4321, "ads.example.com", SDNS_QTYPE_HTTPS);
    assert(sdns_dns_parse_query(qbuf, qlen, &q) == 1);
    rlen = sdns_dns_build_block_response(qbuf, qlen, &q, SDNS_SINKHOLE_IP, rbuf, sizeof(rbuf));
    assert(rlen == qlen);
    assert(rbuf[7] == 0); /* ANCOUNT=0 */

    /* 4. NXDOMAIN mode */
    rlen = sdns_dns_build_block_response(qbuf, qlen, &q, SDNS_SINKHOLE_NXDOMAIN, rbuf, sizeof(rbuf));
    assert(rlen == qlen);
    assert((rbuf[3] & 0x0F) == 3); /* NXDOMAIN */

    /* 5. Compression pointer loop DoS protection */
    memset(qbuf, 0, 24);
    qbuf[5] = 1;       /* QDCOUNT=1 */
    qbuf[12] = 0xC0;   /* pointer to offset 12 (self-loop!) */
    qbuf[13] = 0x0C;
    assert(sdns_dns_parse_query(qbuf, 20, &q) == 0);

    /* 6. Truncated packet rejected */
    assert(sdns_dns_parse_query(qbuf, 8, &q) == 0);

    /* 7. DNS response (QR=1) rejected */
    qbuf[2] = 0x80;
    assert(sdns_dns_parse_query(qbuf, 20, &q) == 0);

    printf("[PASS] test_dns_packet_parsing_and_sinkhole\n");
}

static void benchmark_scale(void) {
    const int N = 100000;
    sdns_engine_t *e = sdns_engine_create(131072);
    assert(e != NULL);

    char domain[64];
    double t0 = now_ms();
    for (int i = 0; i < N; i++) {
        snprintf(domain, sizeof(domain), "ad-tracker-%d.network%d.example.com", i, i % 500);
        sdns_engine_add_domain(e, domain, 0);
    }
    double t_load = now_ms() - t0;

    int hits = 0;
    double t1 = now_ms();
    for (int i = 0; i < N; i++) {
        snprintf(domain, sizeof(domain), "sub.ad-tracker-%d.network%d.example.com", i, i % 500);
        if (sdns_engine_check_domain(e, domain) == SDNS_DECISION_BLOCKED) {
            hits++;
        }
    }
    double t_lookup = now_ms() - t1;
    assert(hits == N);

    sdns_stats_t st;
    sdns_engine_get_stats(e, &st);
    printf("[BENCH] %d rules loaded in %.1f ms | %d subdomain lookups in %.1f ms (%.0f lookups/sec) | arena %.2f MB\n",
           (int)st.block_count, t_load, N, t_lookup, (N / (t_lookup / 1000.0)),
           (double)st.arena_bytes / (1024.0 * 1024.0));

    sdns_engine_destroy(e);
}

int main(void) {
    test_blocklist_rules();
    test_dns_packet_parsing_and_sinkhole();
    benchmark_scale();
    printf("ALL NATIVE ENGINE TESTS PASSED!\n");
    return 0;
}
