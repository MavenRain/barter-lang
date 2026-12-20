/* Static JSON report writer for `langc [--kit] report PROG` (see report.h). */
#include "front/report.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "front/json.h"

typedef struct {
  char *data;
  size_t len;
  size_t cap;
  int oom;
} ReportBuf;

static int rbuf_grow(ReportBuf *b, size_t need) {
  size_t ncap;
  char *nd;
  if (b->oom) return 0;
  if (need > SIZE_MAX - b->len) {
    b->oom = 1;
    return 0;
  }
  if (b->len + need <= b->cap) return 1;
  ncap = b->cap == 0u ? 1024u : b->cap;
  while (ncap < b->len + need) {
    if (ncap > SIZE_MAX / 2u) {
      ncap = b->len + need;
      break;
    }
    ncap *= 2u;
  }
  nd = realloc(b->data, ncap);
  if (nd == NULL) {
    b->oom = 1;
    return 0;
  }
  b->data = nd;
  b->cap = ncap;
  return 1;
}

static void rbuf_bytes(ReportBuf *b, const char *s, size_t n) {
  if (!rbuf_grow(b, n)) return;
  memcpy(b->data + b->len, s, n);
  b->len += n;
}

static void rbuf_lit(ReportBuf *b, const char *s) {
  rbuf_bytes(b, s, strlen(s));
}

static void rbuf_char(ReportBuf *b, char c) {
  if (!rbuf_grow(b, 1u)) return;
  b->data[b->len++] = c;
}

static void rbuf_put_char(ReportBuf *b, unsigned char c) {
  static const char hex[] = "0123456789abcdef";
  if (c == '"') {
    rbuf_bytes(b, "\\\"", 2u);
  } else if (c == '\\') {
    rbuf_bytes(b, "\\\\", 2u);
  } else if (c == '\n') {
    rbuf_bytes(b, "\\n", 2u);
  } else if (c == '\t') {
    rbuf_bytes(b, "\\t", 2u);
  } else if (c < 0x20u) {
    char esc[6];
    esc[0] = '\\';
    esc[1] = 'u';
    esc[2] = '0';
    esc[3] = '0';
    esc[4] = hex[(c >> 4) & 0x0fu];
    esc[5] = hex[c & 0x0fu];
    rbuf_bytes(b, esc, 6u);
  } else {
    rbuf_char(b, (char)c);
  }
}

/* Matches utf8_size in src/front/json.c so diagnostic strings agree byte for
   byte with `langc check --json`. */
static size_t rbuf_utf8_size(const unsigned char *text, size_t len) {
  unsigned char first = text[0];
  size_t want = first < 0x80u ? 1u
              : first >= 0xc2u && first <= 0xdfu ? 2u
              : first >= 0xe0u && first <= 0xefu ? 3u
              : first >= 0xf0u && first <= 0xf4u ? 4u
              : 0u;
  size_t i;
  if (want == 0u || want > len) return 0u;
  for (i = 1u; i < want; i++)
    if ((text[i] & 0xc0u) != 0x80u) return 0u;
  if (want == 3u && ((first == 0xe0u && text[1] < 0xa0u) || (first == 0xedu && text[1] >= 0xa0u))) return 0u;
  if (want == 4u && ((first == 0xf0u && text[1] < 0x90u) || (first == 0xf4u && text[1] >= 0x90u))) return 0u;
  return want;
}

static void rbuf_str_n(ReportBuf *b, const char *text, size_t len) {
  const unsigned char *bytes = (const unsigned char *)text;
  size_t pos = 0u;
  rbuf_char(b, '"');
  while (pos < len) {
    size_t width = rbuf_utf8_size(bytes + pos, len - pos);
    size_t i;
    if (width == 0u) {
      rbuf_bytes(b, "\\ufffd", 6u);
      pos++;
      continue;
    }
    for (i = 0u; i < width; i++) rbuf_put_char(b, bytes[pos + i]);
    pos += width;
  }
  rbuf_char(b, '"');
}

static void rbuf_str(ReportBuf *b, const char *text) {
  rbuf_str_n(b, text, strlen(text));
}

static void rbuf_str_or_null(ReportBuf *b, const char *text) {
  if (text == NULL) {
    rbuf_lit(b, "null");
    return;
  }
  rbuf_str(b, text);
}

static void rbuf_uint(ReportBuf *b, uint64_t v) {
  char tmp[24];
  int n = snprintf(tmp, sizeof tmp, "%llu", (unsigned long long)v);
  if (n > 0) rbuf_bytes(b, tmp, (size_t)n);
}

static void rbuf_pos(ReportBuf *b, int value) {
  if (value <= 0) {
    rbuf_lit(b, "null");
    return;
  }
  rbuf_uint(b, (uint64_t)value);
}

/* Matches diag_position in src/front/json.c. */
static void report_diag_position(const char *path, const Diag *diag,
                                 const CheckProgress *progress,
                                 int *line, int *col, const char **rest) {
  size_t path_len = strlen(path);
  const char *p = diag->msg + path_len;
  char *end = NULL;
  long l;
  long c;
  *line = progress->fail_line;
  *col = progress->fail_col;
  *rest = diag->msg;
  if (strncmp(diag->msg, path, path_len) != 0 || *p != ':') return;
  l = strtol(p + 1, &end, 10);
  if (end == p + 1 || *end != ':') return;
  p = end;
  c = strtol(p + 1, &end, 10);
  if (end == p + 1 || strncmp(end, ": ", 2u) != 0) return;
  *line = (int)l;
  *col = (int)c;
  *rest = end + 2;
}

typedef enum {
  LAW_GRP_ENC,
  LAW_GRP_VERDICT,
  LAW_GRP_SWAP,
  LAW_GRP_NULLIFIER,
  LAW_GRP_GOVERNANCE
} LawGroup;

/* The 24 domain law definitions grouped by area. Any domain law not in this
   table increments `unclassified`. */
static const struct {
  const char *name;
  LawGroup group;
} DOMAIN_LAW_GROUPS[] = {
  {"open", LAW_GRP_ENC},
  {"openSeal", LAW_GRP_ENC},
  {"openBind", LAW_GRP_ENC},
  {"openMap2", LAW_GRP_ENC},
  {"vdOk", LAW_GRP_VERDICT},
  {"vdBad", LAW_GRP_VERDICT},
  {"s2Cross", LAW_GRP_SWAP},
  {"s5Fill", LAW_GRP_SWAP},
  {"s1Accept", LAW_GRP_SWAP},
  {"s1Unfilled", LAW_GRP_SWAP},
  {"s1Expired", LAW_GRP_SWAP},
  {"s1BadPair", LAW_GRP_SWAP},
  {"s1BadProof", LAW_GRP_SWAP},
  {"s1BadCert", LAW_GRP_SWAP},
  {"s1BadShare", LAW_GRP_SWAP},
  {"s1BelowFloor", LAW_GRP_SWAP},
  {"s3Quote", LAW_GRP_SWAP},
  {"n1Reused", LAW_GRP_NULLIFIER},
  {"n1Replay", LAW_GRP_NULLIFIER},
  {"g1Go", LAW_GRP_GOVERNANCE},
  {"g1Fix", LAW_GRP_GOVERNANCE},
  {"g2Cur", LAW_GRP_GOVERNANCE},
  {"g2Same", LAW_GRP_GOVERNANCE},
  {"g3Floor", LAW_GRP_GOVERNANCE},
};

/* PLAN section 6 obligation buckets (Q-S0-31 (a): four buckets, 18 total). */
enum {
  BUCKET_DISCHARGED = 8,
  BUCKET_ASSUMED = 7,
  BUCKET_AT_TARGET = 1,
  BUCKET_EXTERNAL = 2
};

static const char *const SWAP_FAMILIES[] = {
  "Intent", "Quote", "Fill", "Entry", "Log", "Book", "Verdict"
};

static const char *const GOV_FAMILIES[] = {
  "Params", "Members", "Statement", "Amendment", "GovState"
};

static int find_law_group(const char *name, LawGroup *out) {
  size_t i;
  if (name == NULL) return 0;
  for (i = 0u; i < sizeof DOMAIN_LAW_GROUPS / sizeof DOMAIN_LAW_GROUPS[0]; i++) {
    if (strcmp(DOMAIN_LAW_GROUPS[i].name, name) == 0) {
      *out = DOMAIN_LAW_GROUPS[i].group;
      return 1;
    }
  }
  return 0;
}

size_t report_law_count(void) {
  return sizeof DOMAIN_LAW_GROUPS / sizeof DOMAIN_LAW_GROUPS[0];
}

const char *report_law_group(const char *name) {
  LawGroup group;
  if (!find_law_group(name, &group)) return NULL;
  switch (group) {
    case LAW_GRP_ENC: return "enc";
    case LAW_GRP_VERDICT: return "verdict";
    case LAW_GRP_SWAP: return "swap";
    case LAW_GRP_NULLIFIER: return "nullifier";
    case LAW_GRP_GOVERNANCE: return "governance";
  }
  return NULL;
}

static int in_name_list(const char *name, const char *const *list, size_t count) {
  size_t i;
  if (name == NULL) return 0;
  for (i = 0u; i < count; i++) {
    if (strcmp(list[i], name) == 0) return 1;
  }
  return 0;
}

static int find_family(const Machine *m, const char *name, uint32_t *out) {
  uint32_t i;
  if (m == NULL || m->families == NULL) return 0;
  for (i = 0u; i < m->family_count; i++) {
    if (m->families[i].name != NULL && strcmp(m->families[i].name, name) == 0) {
      *out = i;
      return 1;
    }
  }
  return 0;
}

/* Extracts the return type head family index without using evaluation fuel. */
static int type_head_family(const Value *t, uint32_t *fam_out) {
  while (t != NULL && t->kind == VAL_PI) {
    if (t->tag != CLOS_CORE) return 0;
    if (t->body == NULL) {
      t = t->arg;
    } else {
      const Core *c = t->body;
      while (c != NULL && c->kind == CORE_PI) c = c->b;
      if (c != NULL && c->kind == CORE_OP && c->op == OP_FAMILY) {
        *fam_out = c->inst;
        return 1;
      }
      return 0;
    }
  }
  if (t != NULL && t->kind == VAL_OP && t->op == OP_FAMILY) {
    *fam_out = t->inst;
    return 1;
  }
  return 0;
}

/* Reads the bounded list cap of Book through family_bound. Book is a record
   whose list fields (Accts, Spent) carry the list bound. */
static uint32_t book_cap_of(const Machine *m) {
  uint32_t fam;
  uint32_t cap;
  if (!find_family(m, "Book", &fam)) return 0u;
  cap = family_bound(m, fam);
  if (cap != 0u) return cap;
  if (m->families[fam].ctor_count > 0u && m->ctors != NULL) {
    const CtorInfo *ct = &m->ctors[m->families[fam].first_ctor];
    uint32_t k;
    for (k = 0u; k < ct->field_count; k++) {
      const Core *ft = ct->fields[k].type;
      if (ft != NULL && ft->kind == CORE_OP && ft->op == OP_FAMILY) {
        cap = family_bound(m, ft->inst);
        if (cap != 0u) return cap;
      }
    }
  }
  return 0u;
}

/* Reads the tier count from the single constructor of Prices. */
static uint32_t price_count_of(const Machine *m) {
  uint32_t fam;
  if (!find_family(m, "Prices", &fam)) return 0u;
  if (m->families[fam].ctor_count == 0u || m->ctors == NULL) return 0u;
  return m->ctors[m->families[fam].first_ctor].field_count;
}

static void write_family_ctors(ReportBuf *b, const Machine *m, const char *fam_name) {
  uint32_t fam;
  uint32_t i;
  rbuf_char(b, '[');
  if (find_family(m, fam_name, &fam) && m->ctors != NULL) {
    uint32_t first = m->families[fam].first_ctor;
    uint32_t count = m->families[fam].ctor_count;
    for (i = 0u; i < count; i++) {
      if (i > 0u) rbuf_char(b, ',');
      rbuf_str(b, m->ctors[first + i].name);
    }
  }
  rbuf_char(b, ']');
}

static void write_entries(ReportBuf *b, int ok, Machine *m) {
  uint32_t i;
  int first = 1;
  rbuf_char(b, '[');
  if (ok && m != NULL && m->defs != NULL) {
    for (i = 0u; i < m->def_count; i++) {
      Entry e;
      int er;
      if (m->defs[i].origin != ORIGIN_PROGRAM) continue;
      m->fuel = EVAL_FUEL_STEPS;
      er = entry_of(m, m->defs[i].type, &e);
      if (er != 1 || e.result_option) continue;
      if (!first) rbuf_char(b, ',');
      first = 0;
      if (e.out_words == 0u) {
        rbuf_str(b, m->defs[i].name);
      } else {
        char suffix[128];
        /* S14b1 (Q-S14b-16 (a)): the same text as target_abi_line. */
        int n = e.wide_words != 0u
                    ? snprintf(suffix, sizeof suffix, " slot %u out %u err %u wide %llu %u",
                               (unsigned)e.slot_words, (unsigned)e.out_words, (unsigned)e.err_words,
                               (unsigned long long)8 * ((unsigned long long)ENTRY_OUT_WORDS_MAX + e.slot_words),
                               (unsigned)e.wide_words)
                    : snprintf(suffix, sizeof suffix, " slot %u out %u err %u",
                               (unsigned)e.slot_words, (unsigned)e.out_words,
                               (unsigned)e.err_words);
        size_t name_len = strlen(m->defs[i].name);
        char *line;
        if (n < 0 || (size_t)n >= sizeof suffix || name_len > SIZE_MAX - (size_t)n - 1u) {
          b->oom = 1;
          return;
        }
        line = malloc(name_len + (size_t)n + 1u);
        if (line == NULL) {
          b->oom = 1;
          return;
        }
        memcpy(line, m->defs[i].name, name_len);
        memcpy(line + name_len, suffix, (size_t)n + 1u);
        rbuf_str_n(b, line, name_len + (size_t)n);
        free(line);
      }
    }
  }
  rbuf_char(b, ']');
}

int report_static_json(FILE *out, const char *path, CheckMode mode, int ok,
                       Machine *m, const Diag *diag,
                       const CheckProgress *progress) {
  ReportBuf b;
  uint32_t dom_laws = 0u;
  uint32_t grp_enc = 0u;
  uint32_t grp_verdict = 0u;
  uint32_t grp_swap = 0u;
  uint32_t grp_nullifier = 0u;
  uint32_t grp_gov = 0u;
  uint32_t unclassified = 0u;
  uint32_t swap_defs = 0u;
  uint32_t gov_defs = 0u;
  uint32_t i;
  const char *mode_str = "guest";
  int wrote;

  memset(&b, 0, sizeof b);
  switch (mode) {
    case CHECK_GUEST: mode_str = "guest"; break;
    case CHECK_KIT: mode_str = "kit"; break;
  }

  if (m != NULL && m->defs != NULL) {
    for (i = 0u; i < m->def_count; i++) {
      const DefInfo *d = &m->defs[i];
      if (d->law_only && d->origin != ORIGIN_PROGRAM) {
        LawGroup grp;
        dom_laws++;
        if (find_law_group(d->name, &grp)) {
          switch (grp) {
            case LAW_GRP_ENC: grp_enc++; break;
            case LAW_GRP_VERDICT: grp_verdict++; break;
            case LAW_GRP_SWAP: grp_swap++; break;
            case LAW_GRP_NULLIFIER: grp_nullifier++; break;
            case LAW_GRP_GOVERNANCE: grp_gov++; break;
          }
        } else {
          unclassified++;
        }
      }
      if (d->origin == ORIGIN_PROGRAM) {
        uint32_t fam;
        if (type_head_family(d->type, &fam) && fam < m->family_count) {
          const char *fname = m->families[fam].name;
          if (in_name_list(fname, SWAP_FAMILIES, sizeof SWAP_FAMILIES / sizeof SWAP_FAMILIES[0])) {
            swap_defs++;
          } else if (in_name_list(fname, GOV_FAMILIES, sizeof GOV_FAMILIES / sizeof GOV_FAMILIES[0])) {
            gov_defs++;
          }
        }
      }
    }
  }

  rbuf_lit(&b, "{\"schema\":\"barter-t5-static-v1\",\"mode\":");
  rbuf_str(&b, mode_str);
  rbuf_lit(&b, ",\"ok\":");
  rbuf_lit(&b, ok ? "true" : "false");

  rbuf_lit(&b, ",\"diagnostics\":[");
  if (diag != NULL && diag->set) {
    int line;
    int col;
    const char *rest;
    int has_kernel = diag->kernel != NULL && strcmp(diag->kernel, diag->code) != 0;
    int has_def = diag->def[0] != '\0' && strcmp(diag->def, "-") != 0;
    report_diag_position(path, diag, progress, &line, &col, &rest);
    rbuf_lit(&b, "{\"code\":");
    rbuf_str(&b, diag->code);
    rbuf_lit(&b, ",\"kernel\":");
    rbuf_str_or_null(&b, has_kernel ? diag->kernel : NULL);
    rbuf_lit(&b, ",\"file\":");
    rbuf_str(&b, path);
    rbuf_lit(&b, ",\"line\":");
    rbuf_pos(&b, line);
    rbuf_lit(&b, ",\"col\":");
    rbuf_pos(&b, col);
    rbuf_lit(&b, ",\"def\":");
    rbuf_str_or_null(&b, has_def ? diag->def : NULL);
    rbuf_lit(&b, ",\"message\":");
    rbuf_str(&b, rest);
    rbuf_lit(&b, ",\"hint\":");
    rbuf_str_or_null(&b, code_hint(diag->code));
    rbuf_char(&b, '}');
  }
  rbuf_lit(&b, "],\"progress\":{\"parsed\":");
  rbuf_uint(&b, (uint64_t)(progress->parsed > 0 ? progress->parsed : 0));
  rbuf_lit(&b, ",\"typed\":");
  rbuf_uint(&b, (uint64_t)(progress->typed > 0 ? progress->typed : 0));
  rbuf_lit(&b, ",\"laws_discharged\":");
  rbuf_uint(&b, (uint64_t)(progress->laws_discharged > 0 ? progress->laws_discharged : 0));
  rbuf_lit(&b, ",\"laws_total\":");
  rbuf_uint(&b, (uint64_t)(progress->laws_total > 0 ? progress->laws_total : 0));

  rbuf_lit(&b, "},\"laws\":{\"domain_law_defs\":");
  rbuf_uint(&b, (uint64_t)dom_laws);
  rbuf_lit(&b, ",\"groups\":{\"enc\":");
  rbuf_uint(&b, (uint64_t)grp_enc);
  rbuf_lit(&b, ",\"verdict\":");
  rbuf_uint(&b, (uint64_t)grp_verdict);
  rbuf_lit(&b, ",\"swap\":");
  rbuf_uint(&b, (uint64_t)grp_swap);
  rbuf_lit(&b, ",\"nullifier\":");
  rbuf_uint(&b, (uint64_t)grp_nullifier);
  rbuf_lit(&b, ",\"governance\":");
  rbuf_uint(&b, (uint64_t)grp_gov);
  rbuf_lit(&b, "},\"unclassified\":");
  rbuf_uint(&b, (uint64_t)unclassified);
  rbuf_lit(&b, ",\"buckets\":{\"discharged\":");
  rbuf_uint(&b, (uint64_t)BUCKET_DISCHARGED);
  rbuf_lit(&b, ",\"assumed\":");
  rbuf_uint(&b, (uint64_t)BUCKET_ASSUMED);
  rbuf_lit(&b, ",\"at_target\":");
  rbuf_uint(&b, (uint64_t)BUCKET_AT_TARGET);
  rbuf_lit(&b, ",\"external\":");
  rbuf_uint(&b, (uint64_t)BUCKET_EXTERNAL);
  rbuf_lit(&b, "},\"program_discharged\":");
  rbuf_uint(&b, (uint64_t)(progress->laws_discharged > 0 ? progress->laws_discharged : 0));
  rbuf_lit(&b, ",\"program_total\":");
  rbuf_uint(&b, (uint64_t)(progress->laws_total > 0 ? progress->laws_total : 0));

  rbuf_lit(&b, "},\"swap\":{\"reasons\":");
  write_family_ctors(&b, m, "Reason");
  rbuf_lit(&b, ",\"entry_kinds\":");
  write_family_ctors(&b, m, "Entry");
  rbuf_lit(&b, ",\"book_cap\":");
  rbuf_uint(&b, (uint64_t)book_cap_of(m));
  rbuf_lit(&b, ",\"program_defs\":");
  rbuf_uint(&b, (uint64_t)swap_defs);

  rbuf_lit(&b, "},\"governance\":{\"price_count\":");
  rbuf_uint(&b, (uint64_t)price_count_of(m));
  rbuf_lit(&b, ",\"program_defs\":");
  rbuf_uint(&b, (uint64_t)gov_defs);

  rbuf_lit(&b, "},\"liveness\":{\"guaranteed_output\":false,\"aborted_run\":\"liveness_loss\",\"safety\":\"kept\",\"item\":\"OI-12\",\"protocol\":\"WRK\"}");

  rbuf_lit(&b, ",\"entries\":");
  write_entries(&b, ok, m);
  rbuf_lit(&b, "}\n");

  if (b.oom) {
    free(b.data);
    return 0;
  }
  wrote = fwrite(b.data, 1u, b.len, out) == b.len && fflush(out) == 0;
  free(b.data);
  return wrote;
}
