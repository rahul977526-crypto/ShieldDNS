#define _POSIX_C_SOURCE 200809L
#include "blocklist_engine.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SDNS_MAX_DOMAIN_LEN 253
#define SDNS_MAX_LINE_LEN   4096
#define SDNS_ARENA_BLOCK_SZ (256 * 1024)
#define SDNS_DEFAULT_CAP    16384

#define SDNS_FLAG_NONE  0u
#define SDNS_FLAG_BLOCK 1u
#define SDNS_FLAG_ALLOW 2u

typedef struct sdns_arena_chunk {
    struct sdns_arena_chunk *next;
    size_t used;
    size_t capacity;
    char data[];
} sdns_arena_chunk_t;

typedef struct {
    uint64_t hash;
    const char *domain;
    uint16_t len;
    uint8_t flags;
} sdns_entry_t;

struct sdns_engine {
    sdns_entry_t *entries;
    size_t capacity;
    size_t used;
    size_t block_count;
    size_t allow_count;
    size_t arena_bytes;
    sdns_arena_chunk_t *arena_head;
};

static uint64_t fnv1a_64(const char *s, size_t len) {
    uint64_t hash = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        hash ^= (uint64_t)(unsigned char)s[i];
        hash *= 1099511628211ULL;
    }
    return hash == 0 ? 1ULL : hash;
}

static size_t next_pow2(size_t n) {
    size_t p = 64;
    while (p < n && p < (SIZE_MAX >> 1)) {
        p <<= 1;
    }
    return p;
}

static char *arena_strdup(sdns_engine_t *engine, const char *src, size_t len) {
    size_t need = len + 1;
    sdns_arena_chunk_t *chunk = engine->arena_head;
    if (!chunk || chunk->capacity - chunk->used < need) {
        size_t cap = SDNS_ARENA_BLOCK_SZ;
        if (need > cap) {
            cap = need;
        }
        chunk = (sdns_arena_chunk_t *)malloc(sizeof(sdns_arena_chunk_t) + cap);
        if (!chunk) {
            return NULL;
        }
        chunk->next = engine->arena_head;
        chunk->used = 0;
        chunk->capacity = cap;
        engine->arena_head = chunk;
        engine->arena_bytes += sizeof(sdns_arena_chunk_t) + cap;
    }
    char *dst = chunk->data + chunk->used;
    memcpy(dst, src, len);
    dst[len] = '\0';
    chunk->used += need;
    return dst;
}

static void arena_free_all(sdns_engine_t *engine) {
    sdns_arena_chunk_t *chunk = engine->arena_head;
    while (chunk) {
        sdns_arena_chunk_t *next = chunk->next;
        free(chunk);
        chunk = next;
    }
    engine->arena_head = NULL;
    engine->arena_bytes = 0;
}

static int is_valid_hostname_char(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_';
}

/*
 * Normalizes a domain to lowercase without leading/trailing dots.
 * Rejects empty strings, IP literals, single-label names without a dot,
 * and strings containing invalid characters.
 */
static int normalize_domain(const char *raw, size_t raw_len, char *out, size_t *out_len) {
    while (raw_len > 0 && (*raw == ' ' || *raw == '\t' || *raw == '\r' || *raw == '\n' || *raw == '.')) {
        raw++;
        raw_len--;
    }
    while (raw_len > 0 && (raw[raw_len - 1] == ' ' || raw[raw_len - 1] == '\t' ||
                           raw[raw_len - 1] == '\r' || raw[raw_len - 1] == '\n' ||
                           raw[raw_len - 1] == '.')) {
        raw_len--;
    }

    if (raw_len == 0 || raw_len > SDNS_MAX_DOMAIN_LEN) {
        return 0;
    }

    int has_dot = 0;
    int all_digits_or_dots = 1;
    size_t label_len = 0;

    for (size_t i = 0; i < raw_len; i++) {
        unsigned char c = (unsigned char)tolower((unsigned char)raw[i]);
        if (!is_valid_hostname_char(c)) {
            return 0;
        }
        if (c == '.') {
            if (label_len == 0) {
                return 0; /* consecutive dots */
            }
            has_dot = 1;
            label_len = 0;
        } else {
            label_len++;
            if (label_len > 63) {
                return 0;
            }
            if (!(c >= '0' && c <= '9')) {
                all_digits_or_dots = 0;
            }
        }
        out[i] = (char)c;
    }

    if (!has_dot || all_digits_or_dots || label_len == 0) {
        return 0;
    }

    out[raw_len] = '\0';
    if (strcmp(out, "localhost.localdomain") == 0) {
        return 0;
    }

    *out_len = raw_len;
    return 1;
}

static int engine_grow(sdns_engine_t *engine) {
    size_t new_cap = engine->capacity * 2;
    sdns_entry_t *new_entries = (sdns_entry_t *)calloc(new_cap, sizeof(sdns_entry_t));
    if (!new_entries) {
        return 0;
    }
    size_t mask = new_cap - 1;
    for (size_t i = 0; i < engine->capacity; i++) {
        if (engine->entries[i].domain != NULL) {
            size_t idx = (size_t)engine->entries[i].hash & mask;
            while (new_entries[idx].domain != NULL) {
                idx = (idx + 1) & mask;
            }
            new_entries[idx] = engine->entries[i];
        }
    }
    free(engine->entries);
    engine->entries = new_entries;
    engine->capacity = new_cap;
    return 1;
}

static const sdns_entry_t *engine_find(const sdns_engine_t *engine, const char *domain, size_t len) {
    if (!engine || !engine->entries || engine->capacity == 0 || len == 0) {
        return NULL;
    }
    uint64_t hash = fnv1a_64(domain, len);
    size_t mask = engine->capacity - 1;
    size_t idx = (size_t)hash & mask;
    while (engine->entries[idx].domain != NULL) {
        const sdns_entry_t *e = &engine->entries[idx];
        if (e->hash == hash && e->len == len && memcmp(e->domain, domain, len) == 0) {
            return e;
        }
        idx = (idx + 1) & mask;
    }
    return NULL;
}

sdns_engine_t *sdns_engine_create(size_t initial_capacity) {
    sdns_engine_t *engine = (sdns_engine_t *)calloc(1, sizeof(sdns_engine_t));
    if (!engine) {
        return NULL;
    }
    size_t cap = next_pow2(initial_capacity > 0 ? initial_capacity : SDNS_DEFAULT_CAP);
    engine->entries = (sdns_entry_t *)calloc(cap, sizeof(sdns_entry_t));
    if (!engine->entries) {
        free(engine);
        return NULL;
    }
    engine->capacity = cap;
    return engine;
}

void sdns_engine_destroy(sdns_engine_t *engine) {
    if (!engine) {
        return;
    }
    arena_free_all(engine);
    free(engine->entries);
    free(engine);
}

void sdns_engine_reset(sdns_engine_t *engine) {
    if (!engine) {
        return;
    }
    arena_free_all(engine);
    memset(engine->entries, 0, engine->capacity * sizeof(sdns_entry_t));
    engine->used = 0;
    engine->block_count = 0;
    engine->allow_count = 0;
}

int sdns_engine_add_domain(sdns_engine_t *engine, const char *domain, int is_allow) {
    if (!engine || !domain) {
        return 0;
    }
    char norm[SDNS_MAX_DOMAIN_LEN + 1];
    size_t len = 0;
    if (!normalize_domain(domain, strlen(domain), norm, &len)) {
        return 0;
    }

    /* Grow when load factor exceeds 0.65 to keep probing fast */
    if ((engine->used + 1) * 100 >= engine->capacity * 65) {
        if (!engine_grow(engine)) {
            return 0;
        }
    }

    uint64_t hash = fnv1a_64(norm, len);
    size_t mask = engine->capacity - 1;
    size_t idx = (size_t)hash & mask;
    uint8_t flag = is_allow ? SDNS_FLAG_ALLOW : SDNS_FLAG_BLOCK;

    while (engine->entries[idx].domain != NULL) {
        sdns_entry_t *e = &engine->entries[idx];
        if (e->hash == hash && e->len == len && memcmp(e->domain, norm, len) == 0) {
            if ((e->flags & flag) == 0) {
                e->flags |= flag;
                if (is_allow) {
                    engine->allow_count++;
                } else {
                    engine->block_count++;
                }
                return 1;
            }
            return 0;
        }
        idx = (idx + 1) & mask;
    }

    char *stored = arena_strdup(engine, norm, len);
    if (!stored) {
        return 0;
    }

    engine->entries[idx].hash = hash;
    engine->entries[idx].domain = stored;
    engine->entries[idx].len = (uint16_t)len;
    engine->entries[idx].flags = flag;
    engine->used++;
    if (is_allow) {
        engine->allow_count++;
    } else {
        engine->block_count++;
    }
    return 1;
}

static int is_sinkhole_ip_token(const char *tok, size_t len) {
    if (len == 7 && memcmp(tok, "0.0.0.0", 7) == 0) return 1;
    if (len == 9 && memcmp(tok, "127.0.0.1", 9) == 0) return 1;
    if (len == 3 && memcmp(tok, "::1", 3) == 0) return 1;
    if (len == 2 && memcmp(tok, "::", 2) == 0) return 1;
    return 0;
}

int sdns_engine_add_rule_line(sdns_engine_t *engine, const char *line) {
    if (!engine || !line) {
        return 0;
    }

    char buf[SDNS_MAX_LINE_LEN];
    size_t n = strlen(line);
    if (n >= sizeof(buf)) {
        n = sizeof(buf) - 1;
    }
    memcpy(buf, line, n);
    buf[n] = '\0';

    /* Skip AdBlock cosmetic / scriptlet rules BEFORE stripping inline # comments */
    if (strstr(buf, "##") || strstr(buf, "#@#") || strstr(buf, "#?#") || strstr(buf, "#$#")) {
        return 0;
    }

    /* Strip inline # comment (hosts files) and trailing whitespace */
    char *hash_pos = strchr(buf, '#');
    if (hash_pos) {
        *hash_pos = '\0';
    }
    char *p = buf;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;

    /* Trim trailing whitespace */
    size_t plen = strlen(p);
    while (plen > 0 && (p[plen - 1] == ' ' || p[plen - 1] == '\t' ||
                        p[plen - 1] == '\r' || p[plen - 1] == '\n')) {
        p[--plen] = '\0';
    }

    /* Skip comments, empty lines, metadata */
    if (plen == 0 || p[0] == '!' || p[0] == ';' || p[0] == '[' || p[0] == '/') {
        return 0;
    }

    /* AdBlock / DNS filter rule: @@||domain^... or ||domain^... */
    int is_allow = 0;
    if (strncmp(p, "@@", 2) == 0) {
        is_allow = 1;
        p += 2;
        plen -= 2;
    }

    if (strncmp(p, "||", 2) == 0) {
        p += 2;
        /* Ignore path/wildcard/query rules; only pure domain rules */
        char *end = p;
        while (*end && *end != '^' && *end != '$' && *end != '/') {
            if (*end == '*' || *end == '?') {
                return 0;
            }
            end++;
        }
        /* Reject URL path rules like ||example.com/ads.js */
        if (*end == '/' && end[1] != '\0') {
            return 0;
        }
        *end = '\0';
        return sdns_engine_add_domain(engine, p, is_allow);
    }

    if (is_allow) {
        /* Plain allow rule: @@example.com */
        if (strchr(p, '/') || strchr(p, '*') || strchr(p, ' ')) {
            return 0;
        }
        return sdns_engine_add_domain(engine, p, 1);
    }

    /* Hosts format or plain domain(s) */
    char *save = NULL;
    char *tok = strtok_r(p, " \t", &save);
    if (!tok) {
        return 0;
    }

    int added = 0;
    size_t tok_len = strlen(tok);
    if (is_sinkhole_ip_token(tok, tok_len)) {
        /* One or more hostnames after the sinkhole IP */
        while ((tok = strtok_r(NULL, " \t", &save)) != NULL) {
            added += sdns_engine_add_domain(engine, tok, 0);
        }
        return added > 0 ? 1 : 0;
    }

    /* Reject multi-token non-hosts lines (likely unsupported syntax) */
    if (strtok_r(NULL, " \t", &save) != NULL) {
        return 0;
    }

    /* Reject regex/path/wildcard plain rules */
    if (strchr(tok, '/') || strchr(tok, '*') || strchr(tok, '$') || strchr(tok, '|')) {
        return 0;
    }

    return sdns_engine_add_domain(engine, tok, 0);
}

long sdns_engine_load_file(sdns_engine_t *engine, const char *path) {
    if (!engine || !path) {
        return -1;
    }
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return -1;
    }
    char line[SDNS_MAX_LINE_LEN];
    long added = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        added += sdns_engine_add_rule_line(engine, line);
    }
    fclose(fp);
    return added;
}

sdns_decision_t sdns_engine_check_domain(const sdns_engine_t *engine, const char *domain) {
    if (!engine || !domain || engine->used == 0) {
        return SDNS_DECISION_DEFAULT;
    }
    char norm[SDNS_MAX_DOMAIN_LEN + 1];
    size_t len = 0;
    if (!normalize_domain(domain, strlen(domain), norm, &len)) {
        return SDNS_DECISION_DEFAULT;
    }

    int matched_block = 0;
    const char *cursor = norm;
    size_t rem = len;

    /* Walk from full domain up through parent domains (exact label boundaries only). */
    while (rem > 0) {
        const sdns_entry_t *e = engine_find(engine, cursor, rem);
        if (e) {
            if (e->flags & SDNS_FLAG_ALLOW) {
                return SDNS_DECISION_ALLOWED;
            }
            if (e->flags & SDNS_FLAG_BLOCK) {
                matched_block = 1;
            }
        }
        const char *dot = (const char *)memchr(cursor, '.', rem);
        if (!dot) {
            break;
        }
        size_t skip = (size_t)(dot - cursor) + 1;
        cursor += skip;
        rem -= skip;
    }

    return matched_block ? SDNS_DECISION_BLOCKED : SDNS_DECISION_DEFAULT;
}

void sdns_engine_get_stats(const sdns_engine_t *engine, sdns_stats_t *out_stats) {
    if (!out_stats) {
        return;
    }
    if (!engine) {
        memset(out_stats, 0, sizeof(*out_stats));
        return;
    }
    out_stats->block_count = engine->block_count;
    out_stats->allow_count = engine->allow_count;
    out_stats->arena_bytes = engine->arena_bytes;
    out_stats->table_capacity = engine->capacity;
}
