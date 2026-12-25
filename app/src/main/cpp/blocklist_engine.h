#ifndef SHIELDDNS_BLOCKLIST_ENGINE_H
#define SHIELDDNS_BLOCKLIST_ENGINE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    SDNS_DECISION_DEFAULT = 0,
    SDNS_DECISION_BLOCKED = 1,
    SDNS_DECISION_ALLOWED = 2
} sdns_decision_t;

typedef struct {
    size_t block_count;
    size_t allow_count;
    size_t arena_bytes;
    size_t table_capacity;
} sdns_stats_t;

typedef struct sdns_engine sdns_engine_t;

/* Create/destroy engine instance */
sdns_engine_t *sdns_engine_create(size_t initial_capacity);
void sdns_engine_destroy(sdns_engine_t *engine);
void sdns_engine_reset(sdns_engine_t *engine);

/*
 * Parse a single rule line in any supported format:
 *   - Hosts format:   "0.0.0.0 ads.example.com # comment"
 *   - Plain domain:   "ads.example.com"
 *   - AdBlock domain: "||ads.example.com^" or "||ads.example.com^$important"
 *   - Allow rule:     "@@||ok.example.com^" or "@@ok.example.com"
 * Returns 1 if a rule was added, 0 if ignored (comment/unsupported/duplicate).
 */
int sdns_engine_add_rule_line(sdns_engine_t *engine, const char *line);

/*
 * Explicitly insert a normalized or unnormalized domain as block or allow.
 * Returns 1 if newly inserted, 0 if duplicate/invalid.
 */
int sdns_engine_add_domain(sdns_engine_t *engine, const char *domain, int is_allow);

/*
 * Load rules line-by-line from a local file path.
 * Returns number of newly added rules, or -1 if file could not be opened.
 */
long sdns_engine_load_file(sdns_engine_t *engine, const char *path);

/*
 * Match a domain and all of its parent labels (e.g. a.b.doubleclick.net -> doubleclick.net).
 * Explicit allow rules take precedence over block rules.
 */
sdns_decision_t sdns_engine_check_domain(const sdns_engine_t *engine, const char *domain);

/* Populate stats snapshot */
void sdns_engine_get_stats(const sdns_engine_t *engine, sdns_stats_t *out_stats);

#ifdef __cplusplus
}
#endif

#endif /* SHIELDDNS_BLOCKLIST_ENGINE_H */
