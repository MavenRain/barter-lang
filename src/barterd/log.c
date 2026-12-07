/* Reader of the barterd text log (see log.h for the grammar). */
#include "log.h"

#include <string.h>

static const char log_magic[] = "barter-log 1 ";
static const char log_abi[] = LAYOUT_ABI_LINE;

const char *log_err_str(LogErr err) {
  switch (err) {
    case LOG_OK: return "ok";
    case LOG_ERR_HEADER: return "no_header";
    case LOG_ERR_ABI: return "bad_abi";
    case LOG_ERR_NO_GENESIS: return "no_genesis";
    case LOG_ERR_GENESIS_DUP: return "dup_genesis";
    case LOG_ERR_RECORD: return "bad_record";
    case LOG_ERR_NUL: return "nul";
    case LOG_ERR_CR: return "cr";
    case LOG_ERR_LINE_LONG: return "long_line";
    case LOG_ERR_NO_LF: return "no_lf";
    case LOG_ERR_GROUP: return "bad_group";
    case LOG_ERR_WORD: return "bad_word";
    case LOG_ERR_RANGE: return "range";
    case LOG_ERR_OVERLAP: return "overlap";
  }
  return "unknown";
}

void log_reader_init(LogReader *r, const unsigned char *buf, size_t len) {
  r->buf = buf;
  r->len = len;
  r->pos = 0u;
  r->line = 0u;
}

/* Gives the next line with no LF in *S and *N. The caller makes sure that
 * the reader is not at the end of the log. */
static LogErr log_next_line(LogReader *r, const unsigned char **s, size_t *n) {
  const unsigned char *p = r->buf + r->pos;
  size_t rest = r->len - r->pos;
  size_t cap = rest < LOG_LINE_MAX ? rest : LOG_LINE_MAX;
  size_t i, j;
  r->line++;
  for (i = 0u; i < cap; i++) {
    if (p[i] == '\n') break;
  }
  if (i == cap) return rest >= LOG_LINE_MAX ? LOG_ERR_LINE_LONG : LOG_ERR_NO_LF;
  for (j = 0u; j < i; j++) {
    if (p[j] == '\0') return LOG_ERR_NUL;
    if (p[j] == '\r') return LOG_ERR_CR;
  }
  *s = p;
  *n = i;
  r->pos += i + 1u;
  return LOG_OK;
}

/* Reads a decimal or 0x hex u64 that fills S[0..N). Returns 1 on success. */
static int log_parse_u64(const unsigned char *s, size_t n, uint64_t *out) {
  uint64_t v = 0u;
  size_t i;
  if (n == 0u) return 0;
  if (n > 2u && s[0] == '0' && s[1] == 'x') {
    for (i = 2u; i < n; i++) {
      unsigned char c = s[i];
      uint64_t d;
      if (c >= '0' && c <= '9') d = (uint64_t)(c - '0');
      else if (c >= 'a' && c <= 'f') d = (uint64_t)(c - 'a') + 10u;
      else if (c >= 'A' && c <= 'F') d = (uint64_t)(c - 'A') + 10u;
      else return 0;
      if (v > (UINT64_MAX >> 4u)) return 0;
      v = (v << 4u) | d;
    }
    *out = v;
    return 1;
  }
  for (i = 0u; i < n; i++) {
    uint64_t d;
    if (s[i] < '0' || s[i] > '9') return 0;
    d = (uint64_t)(s[i] - '0');
    if (v > (UINT64_MAX - d) / 10u) return 0;
    v = v * 10u + d;
  }
  *out = v;
  return 1;
}

/* Applies the groups of S[0..N) to IMG, an image of LIMIT words that is
 * all 0 on entry. LIMIT is at most LAYOUT_PAYLOAD_WORDS. */
static LogErr log_parse_groups(const unsigned char *s, size_t n, uint64_t *img,
                               size_t limit) {
  unsigned char seen[LAYOUT_PAYLOAD_WORDS];
  size_t i = 0u;
  memset(seen, 0, sizeof seen);
  while (i < n) {
    uint64_t off = 0u;
    size_t j = i;
    while (j < n && s[j] != ':' && s[j] != ' ') j++;
    if (j == n || s[j] != ':') return LOG_ERR_GROUP;
    if (!log_parse_u64(s + i, j - i, &off)) return LOG_ERR_GROUP;
    i = j + 1u;
    for (;;) {
      uint64_t w = 0u;
      size_t k = i;
      while (k < n && s[k] != ',' && s[k] != ' ') k++;
      if (!log_parse_u64(s + i, k - i, &w)) return LOG_ERR_WORD;
      if (off >= (uint64_t)limit) return LOG_ERR_RANGE;
      if (seen[off] != 0u) return LOG_ERR_OVERLAP;
      seen[off] = 1u;
      img[off] = w;
      off++;
      i = k;
      if (i == n) break;
      i++;
      if (s[k] == ',') continue;
      if (i == n) return LOG_ERR_GROUP;
      break;
    }
  }
  return LOG_OK;
}

/* Splits a record line into its name S[0..*NAME_N) and its groups. */
static LogErr log_split(const unsigned char *s, size_t n, size_t *name_n,
                        const unsigned char **groups, size_t *groups_n) {
  size_t i = 0u;
  while (i < n && s[i] != ' ') i++;
  *name_n = i;
  if (i == n) {
    *groups = s + n;
    *groups_n = 0u;
    return LOG_OK;
  }
  if (i + 1u == n) return LOG_ERR_GROUP;
  *groups = s + i + 1u;
  *groups_n = n - i - 1u;
  return LOG_OK;
}

static int log_name_is(const unsigned char *s, size_t n, const char *name) {
  return strlen(name) == n && memcmp(s, name, n) == 0;
}

LogErr log_read_head(LogReader *r, uint64_t *params) {
  const unsigned char *s = NULL, *g = NULL;
  size_t n = 0u, name_n = 0u, gn = 0u;
  const size_t magic_n = sizeof log_magic - 1u, abi_n = sizeof log_abi - 1u;
  LogErr err;
  if (r->pos == r->len) return LOG_ERR_HEADER;
  if ((err = log_next_line(r, &s, &n)) != LOG_OK) return err;
  if (n < magic_n || memcmp(s, log_magic, magic_n) != 0) return LOG_ERR_HEADER;
  if (n - magic_n != abi_n || memcmp(s + magic_n, log_abi, abi_n) != 0) return LOG_ERR_ABI;
  if (r->pos == r->len) return LOG_ERR_NO_GENESIS;
  if ((err = log_next_line(r, &s, &n)) != LOG_OK) return err;
  if ((err = log_split(s, n, &name_n, &g, &gn)) != LOG_OK) {
    return log_name_is(s, name_n, "genesis") ? err : LOG_ERR_NO_GENESIS;
  }
  if (!log_name_is(s, name_n, "genesis")) return LOG_ERR_NO_GENESIS;
  memset(params, 0, (size_t)LAYOUT_PARAMS_WORDS * sizeof *params);
  return log_parse_groups(g, gn, params, (size_t)LAYOUT_PARAMS_WORDS);
}

LogErr log_read_entry(LogReader *r, uint64_t *entry, int *got) {
  static const char *const names[LAYOUT_TAG_COUNT] = {"fill", "amend", "deposit", "withdraw"};
  const unsigned char *s = NULL, *g = NULL;
  size_t n = 0u, name_n = 0u, gn = 0u;
  uint64_t tag;
  LogErr err, split_err;
  *got = 0;
  if (r->pos == r->len) return LOG_OK;
  if ((err = log_next_line(r, &s, &n)) != LOG_OK) return err;
  split_err = log_split(s, n, &name_n, &g, &gn);
  if (log_name_is(s, name_n, "genesis")) return LOG_ERR_GENESIS_DUP;
  for (tag = 0u; tag < (uint64_t)LAYOUT_TAG_COUNT; tag++) {
    if (log_name_is(s, name_n, names[tag])) break;
  }
  if (tag == (uint64_t)LAYOUT_TAG_COUNT) return LOG_ERR_RECORD;
  if (split_err != LOG_OK) return split_err;
  memset(entry, 0, (size_t)LAYOUT_ENTRY_WORDS * sizeof *entry);
  entry[0] = tag;
  if ((err = log_parse_groups(g, gn, entry + 1, (size_t)LAYOUT_PAYLOAD_WORDS)) != LOG_OK) return err;
  *got = 1;
  return LOG_OK;
}
