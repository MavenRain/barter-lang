/* CLI driver for barterd (check, call, replay, price and serve modes).
 * Subcommands:
 *   barterd check MODULE.wasm
 *   barterd call [--limit N] [--stats] MODULE.wasm NAME [ARGS...]
 *   barterd call [--limit N] [--stats] MODULE.wasm -
 *   barterd replay [--json] [--limit N] [--stats] [--dump W:N] MODULE.wasm LOG
 *   barterd price [--limit N] MODULE.wasm LOG
 *   barterd serve --port P [--limit N] MODULE.wasm LOG
 * Exit codes:
 *   0 ok, replay accept, price line or clean serve stop, 1 check refused
 *   or domain reject, 2 usage, IO or listen error, 3 halt (bad module,
 *   trap, limit, bound, status, xcheck, genesis, bad log, memory). */
#include "layout.h"
#include "member.h"
#include "log.h"
#include "price.h"
#include "replay.h"
#include "report.h"
#include "wasm_interp.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum {
  EXIT_OK = 0,
  EXIT_REFUSE = 1,
  EXIT_USAGE = 2,
  EXIT_HALT = 3,
  READ_WORDS_MAX = 65536u,
  /* S14b1 (Q-S14b-16 (a)): the largest M of a wide:B:M token. */
  WIDE_WORDS_MAX = 131072u
};

static uint64_t clock_us(void) {
  clock_t c = clock();
  return c == (clock_t)-1 ? 0u : (uint64_t)((double)c * 1000000.0 / (double)CLOCKS_PER_SEC);
}

static unsigned char *read_file_all(const char *path, size_t *len_out) {
  FILE *f = fopen(path, "rb");
  unsigned char *buf = NULL;
  size_t len = 0u, cap = 0u, got;
  if (f == NULL) return NULL;
  for (;;) {
    if (len == cap) {
      size_t nc;
      unsigned char *nb;
      if (cap > SIZE_MAX / 2u) { free(buf); fclose(f); return NULL; }
      nc = cap == 0u ? 65536u : cap * 2u;
      nb = realloc(buf, nc);
      if (nb == NULL) { free(buf); fclose(f); return NULL; }
      buf = nb;
      cap = nc;
    }
    got = fread(buf + len, 1u, cap - len, f);
    len += got;
    if (got == 0u) {
      if (ferror(f)) { free(buf); fclose(f); return NULL; }
      break;
    }
  }
  fclose(f);
  *len_out = len;
  return buf;
}

static int parse_u64_tok(const char *s, int allow_w, uint64_t *out) {
  size_t len = strlen(s), i = 0u;
  uint64_t v = 0u;
  if (len == 0u) return 0;
  if (allow_w && len > 1u && s[len - 1u] == 'w') len--;
  if (len > 2u && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
    for (i = 2u; i < len; i++) {
      unsigned d;
      char c = s[i];
      if (c >= '0' && c <= '9') d = (unsigned)(c - '0');
      else if (c >= 'a' && c <= 'f') d = (unsigned)(c - 'a' + 10);
      else if (c >= 'A' && c <= 'F') d = (unsigned)(c - 'A' + 10);
      else return 0;
      if (v > (UINT64_MAX >> 4u)) return 0;
      v = (v << 4u) | (uint64_t)d;
    }
    *out = v;
    return 1;
  }
  for (i = 0u; i < len; i++) {
    unsigned d;
    if (s[i] < '0' || s[i] > '9') return 0;
    d = (unsigned)(s[i] - '0');
    if (v > (UINT64_MAX - (uint64_t)d) / 10u) return 0;
    v = v * 10u + (uint64_t)d;
  }
  *out = v;
  return 1;
}

typedef struct {
  uint64_t off;
  uint64_t *words;
  size_t count;
} AtWrite;

typedef struct {
  uint64_t off;
  size_t count; /* mem:B:N: N words. wide:B:M: the bound M of the count word */
  int wide;
} MemRead;

static void free_writes(AtWrite *writes, size_t n) {
  size_t i;
  for (i = 0u; i < n; i++) free(writes[i].words);
  free(writes);
}

static int parse_at_tok(const char *tok, AtWrite *aw, char *eb, size_t ec) {
  const char *p = tok + 3, *colon = strchr(p, ':');
  char tmp[64];
  size_t olen, wlen = 0u, wcap = 0u;
  uint64_t off = 0u, *words = NULL;
  if (colon == NULL) { snprintf(eb, ec, "bad at: argument"); return 0; }
  olen = (size_t)(colon - p);
  if (olen == 0u || olen >= sizeof tmp) { snprintf(eb, ec, "bad at: offset"); return 0; }
  memcpy(tmp, p, olen);
  tmp[olen] = '\0';
  if (!parse_u64_tok(tmp, 0, &off)) { snprintf(eb, ec, "invalid at: offset"); return 0; }
  p = colon + 1;
  if (*p == '\0') { snprintf(eb, ec, "empty at: word list"); return 0; }
  for (;;) {
    const char *cm = strchr(p, ',');
    size_t tl = cm == NULL ? strlen(p) : (size_t)(cm - p);
    uint64_t val = 0u;
    if (tl == 0u || tl >= sizeof tmp) { free(words); snprintf(eb, ec, "bad word in at:"); return 0; }
    memcpy(tmp, p, tl);
    tmp[tl] = '\0';
    if (!parse_u64_tok(tmp, 1, &val)) { free(words); snprintf(eb, ec, "bad u64 in at:"); return 0; }
    if (wlen == wcap) {
      size_t nc;
      uint64_t *nb;
      if (wcap > SIZE_MAX / (2u * sizeof *nb)) { free(words); snprintf(eb, ec, "out of memory"); return 0; }
      nc = wcap == 0u ? 64u : wcap * 2u;
      nb = realloc(words, nc * sizeof *nb);
      if (nb == NULL) { free(words); snprintf(eb, ec, "out of memory"); return 0; }
      words = nb;
      wcap = nc;
    }
    words[wlen++] = val;
    if (cm == NULL) break;
    p = cm + 1;
  }
  aw->off = off;
  aw->words = words;
  aw->count = wlen;
  return 1;
}

/* Parses mem:B:N (skip 4) or wide:B:M (skip 5, B is a multiple of 8). */
static int parse_mem_tok(const char *tok, size_t skip, uint64_t max, int wide, MemRead *mr) {
  const char *p = tok + skip, *colon = strchr(p, ':');
  char tmp[64];
  size_t olen;
  uint64_t off = 0u, cnt = 0u;
  if (colon == NULL) return 0;
  olen = (size_t)(colon - p);
  if (olen == 0u || olen >= sizeof tmp) return 0;
  memcpy(tmp, p, olen);
  tmp[olen] = '\0';
  if (!parse_u64_tok(tmp, 0, &off)) return 0;
  if (!parse_u64_tok(colon + 1, 0, &cnt) || cnt > max) return 0;
  if (wide && off % 8u != 0u) return 0;
  mr->off = off;
  mr->count = (size_t)cnt;
  mr->wide = wide;
  return 1;
}

static int print_mem_words(const WasmInstance *inst, uint64_t off, size_t count) {
  uint64_t *buf;
  size_t k;
  WasmErr err;
  if (count == 0u) return EXIT_OK;
  buf = malloc(count * sizeof *buf);
  if (buf == NULL) { fputs("\nbarterd: out of memory\n", stderr); return EXIT_HALT; }
  err = wasm_mem_read_u64s(inst, off, buf, count);
  if (err != WASM_OK) {
    free(buf);
    fprintf(stderr, "\nbarterd: memory read failed: %s\n", wasm_err_str(err));
    return EXIT_HALT;
  }
  for (k = 0u; k < count; k++) printf(" %llu", (unsigned long long)buf[k]);
  free(buf);
  return EXIT_OK;
}

/* S14b1 (Q-S14b-16 (a)): the wide-out region at byte off is a count word K,
   then K words. It prints K and the K words (one read, so the bounds check
   is for the full K + 1 words). K above max is an error, as is a region
   outside memory. The host does not interpret the words (D-4). */
static int print_wide_words(const WasmInstance *inst, uint64_t off, size_t max) {
  uint64_t count = 0u;
  WasmErr err = wasm_mem_read_u64s(inst, off, &count, 1u);
  if (err != WASM_OK) {
    fprintf(stderr, "\nbarterd: wide: count read failed: %s\n", wasm_err_str(err));
    return EXIT_HALT;
  }
  if (count > (uint64_t)max) {
    fprintf(stderr, "\nbarterd: wide: count %llu is above the bound %llu\n", (unsigned long long)count,
            (unsigned long long)max);
    return EXIT_HALT;
  }
  return print_mem_words(inst, off, (size_t)count + 1u);
}

static int run_one_call(WasmModule *m, WasmInstance *inst, char **toks, size_t ntok,
                        uint64_t step_limit, int show_stats,
                        uint64_t *tot_us, uint64_t *tot_st) {
  const char *entry = toks[0];
  uint32_t fidx = 0u, pcnt = 0u, rcnt = 0u, argc = 0u;
  uint64_t out_n = 0u, err_n = 0u, res = 0u, t0, dt, argv[1024];
  AtWrite *writes = NULL;
  size_t nw = 0u, cw = 0u;
  MemRead *mems = NULL;
  size_t nm = 0u, cm = 0u, i;
  int host = 0, rrc;
  WasmStats st;
  WasmErr err;
  char eb[128];

  if (!wasm_find_export_func(m, entry, &fidx, &pcnt, &rcnt)) {
    fprintf(stderr, "barterd: no exported entry '%s'\n", entry);
    return EXIT_USAGE;
  }
  for (i = 1u; i < ntok; i++) {
    if (strncmp(toks[i], "at:", 3u) == 0) {
      AtWrite aw;
      if (!parse_at_tok(toks[i], &aw, eb, sizeof eb)) {
        fprintf(stderr, "barterd: %s\n", eb);
        free_writes(writes, nw);
        free(mems);
        return EXIT_USAGE;
      }
      if (nw == cw) {
        size_t nc = cw == 0u ? 16u : cw * 2u;
        AtWrite *nb;
        if (cw > SIZE_MAX / (2u * sizeof *nb)) {
          free(aw.words);
          free_writes(writes, nw);
          free(mems);
          fputs("barterd: out of memory\n", stderr);
          return EXIT_HALT;
        }
        nb = realloc(writes, nc * sizeof *nb);
        if (nb == NULL) {
          free(aw.words);
          free_writes(writes, nw);
          free(mems);
          fputs("barterd: out of memory\n", stderr);
          return EXIT_HALT;
        }
        writes = nb;
        cw = nc;
      }
      writes[nw++] = aw;
      host = 1;
    } else if (strncmp(toks[i], "out:", 4u) == 0) {
      if (!parse_u64_tok(toks[i] + 4, 0, &out_n) || out_n > READ_WORDS_MAX) {
        fprintf(stderr, "barterd: bad out: token '%s'\n", toks[i]);
        free_writes(writes, nw);
        free(mems);
        return EXIT_USAGE;
      }
      host = 1;
    } else if (strncmp(toks[i], "err:", 4u) == 0) {
      if (!parse_u64_tok(toks[i] + 4, 0, &err_n) || err_n > READ_WORDS_MAX) {
        fprintf(stderr, "barterd: bad err: token '%s'\n", toks[i]);
        free_writes(writes, nw);
        free(mems);
        return EXIT_USAGE;
      }
      host = 1;
    } else if (strncmp(toks[i], "mem:", 4u) == 0 || strncmp(toks[i], "wide:", 5u) == 0) {
      MemRead mr;
      int wide = toks[i][0] == 'w';
      if (!parse_mem_tok(toks[i], wide ? 5u : 4u, wide ? WIDE_WORDS_MAX : READ_WORDS_MAX, wide, &mr)) {
        fprintf(stderr, "barterd: bad %s token '%s'\n", wide ? "wide:" : "mem:", toks[i]);
        free_writes(writes, nw);
        free(mems);
        return EXIT_USAGE;
      }
      if (nm == cm) {
        size_t nc = cm == 0u ? 8u : cm * 2u;
        MemRead *nb;
        if (cm > SIZE_MAX / (2u * sizeof *nb)) {
          free_writes(writes, nw);
          free(mems);
          fputs("barterd: out of memory\n", stderr);
          return EXIT_HALT;
        }
        nb = realloc(mems, nc * sizeof *nb);
        if (nb == NULL) {
          free_writes(writes, nw);
          free(mems);
          fputs("barterd: out of memory\n", stderr);
          return EXIT_HALT;
        }
        mems = nb;
        cm = nc;
      }
      mems[nm++] = mr;
      host = 1;
    } else if (argc >= 1024u) {
      fputs("barterd: too many arguments (max 1024)\n", stderr);
      free_writes(writes, nw);
      free(mems);
      return EXIT_USAGE;
    } else if (!parse_u64_tok(toks[i], 1, &argv[argc++])) {
      fprintf(stderr, "barterd: bad argument '%s'\n", toks[i]);
      free_writes(writes, nw);
      free(mems);
      return EXIT_USAGE;
    }
  }
  if (argc != pcnt) {
    fprintf(stderr, "barterd: entry '%s' wants %u arguments, got %u\n", entry, pcnt, argc);
    free_writes(writes, nw);
    free(mems);
    return EXIT_USAGE;
  }
  if (host) {
    wasm_mem_zero(inst);
    for (i = 0u; i < nw; i++) {
      err = wasm_mem_write_u64s(inst, writes[i].off, writes[i].words, writes[i].count);
      if (err != WASM_OK) {
        fprintf(stderr, "barterd: at: write failed: %s\n", wasm_err_str(err));
        free_writes(writes, nw);
        free(mems);
        return EXIT_HALT;
      }
    }
  }
  free_writes(writes, nw);
  memset(&st, 0, sizeof st);
  eb[0] = '\0';
  t0 = clock_us();
  err = wasm_call(inst, fidx, argv, argc, step_limit, &res, &st, eb, sizeof eb);
  dt = clock_us() - t0;
  *tot_us += dt;
  *tot_st += st.steps;
  if (show_stats) {
    fprintf(stderr, "STATS %s err=%s steps=%llu call_depth=%u vstack=%u lstack=%u ctrl=%u exec_us=%llu\n",
            entry, wasm_err_str(err), (unsigned long long)st.steps, st.max_call_depth,
            st.max_vstack, st.max_lstack, st.max_ctrl_depth, (unsigned long long)dt);
  }
  if (wasm_err_is_trap(err)) {
    free(mems);
    puts("trap");
    fflush(stdout);
    fprintf(stderr, "barterd: %s: %s\n", entry, wasm_err_str(err));
    return EXIT_HALT;
  }
  if (err != WASM_OK) {
    free(mems);
    fprintf(stderr, "barterd: call %s failed: %s (%s)\n", entry, wasm_err_str(err), eb);
    return err == WASM_ERR_ARITY || err == WASM_ERR_NO_EXPORT ? EXIT_USAGE : EXIT_HALT;
  }
  printf("%llu", (unsigned long long)res);
  if (host) {
    if (res == 0u) {
      if ((rrc = print_mem_words(inst, 0u, (size_t)out_n)) != EXIT_OK) { free(mems); return rrc; }
      for (i = 0u; i < nm; i++) {
        if (!mems[i].wide && (rrc = print_mem_words(inst, mems[i].off, mems[i].count)) != EXIT_OK) {
          free(mems);
          return rrc;
        }
      }
      /* The wide: regions come after all the mem: words (as run-wasm.mjs). */
      for (i = 0u; i < nm; i++) {
        if (mems[i].wide && (rrc = print_wide_words(inst, mems[i].off, mems[i].count)) != EXIT_OK) {
          free(mems);
          return rrc;
        }
      }
    } else if (res == 2u && err_n > 0u) {
      if ((rrc = print_mem_words(inst, 0u, (size_t)err_n)) != EXIT_OK) { free(mems); return rrc; }
    }
  }
  putchar('\n');
  fflush(stdout);
  free(mems);
  return EXIT_OK;
}

static char *read_line_dyn(FILE *f, int *err_rc) {
  size_t len = 0u, cap = 0u;
  char *buf = NULL;
  int ch;
  *err_rc = EXIT_OK;
  for (;;) {
    ch = fgetc(f);
    if (ch == EOF) {
      if (ferror(f)) { free(buf); *err_rc = EXIT_USAGE; return NULL; }
      if (len == 0u) { free(buf); return NULL; }
      break;
    }
    if (ch == '\n') break;
    if (len + 2u > cap) {
      size_t nc;
      char *nb;
      if (cap > SIZE_MAX / 2u) { free(buf); *err_rc = EXIT_HALT; return NULL; }
      nc = cap == 0u ? 1024u : cap * 2u;
      nb = realloc(buf, nc);
      if (nb == NULL) { free(buf); *err_rc = EXIT_HALT; return NULL; }
      buf = nb;
      cap = nc;
    }
    buf[len++] = (char)ch;
  }
  if (buf == NULL) {
    buf = malloc(1u);
    if (buf == NULL) { *err_rc = EXIT_HALT; return NULL; }
  }
  if (len > 0u && buf[len - 1u] == '\r') len--;
  buf[len] = '\0';
  return buf;
}

static int run_stdin_batch(WasmModule *m, WasmInstance *inst, uint64_t step_limit,
                           int show_stats, uint64_t *tot_us, uint64_t *tot_st, uint64_t *calls) {
  char **toks = NULL;
  size_t tcap = 0u;
  int read_rc = EXIT_OK, batch_rc = EXIT_OK;
  for (;;) {
    char *line = read_line_dyn(stdin, &read_rc), *p;
    size_t ntok = 0u;
    if (line == NULL) break;
    for (p = line; *p != '\0'; ) {
      while (*p == ' ' || *p == '\t') p++;
      if (*p == '\0') break;
      if (ntok == tcap) {
        size_t nc;
        char **nb;
        if (tcap > SIZE_MAX / (2u * sizeof *nb)) {
          free(line);
          free(toks);
          fputs("barterd: out of memory\n", stderr);
          return EXIT_HALT;
        }
        nc = tcap == 0u ? 64u : tcap * 2u;
        nb = realloc(toks, nc * sizeof *nb);
        if (nb == NULL) {
          free(line);
          free(toks);
          fputs("barterd: out of memory\n", stderr);
          return EXIT_HALT;
        }
        toks = nb;
        tcap = nc;
      }
      toks[ntok++] = p;
      while (*p != '\0' && *p != ' ' && *p != '\t') p++;
      if (*p != '\0') *p++ = '\0';
    }
    if (ntok > 0u) {
      int rrc;
      (*calls)++;
      rrc = run_one_call(m, inst, toks, ntok, step_limit, show_stats, tot_us, tot_st);
      if (rrc == EXIT_USAGE) {
        free(line);
        free(toks);
        return EXIT_USAGE;
      }
      if (rrc != EXIT_OK) batch_rc = EXIT_HALT;
    }
    free(line);
  }
  free(toks);
  if (read_rc != EXIT_OK) {
    fputs("barterd: stdin read error\n", stderr);
    return read_rc;
  }
  return batch_rc;
}

static int load_mod(const char *path, WasmModule **out, int fail_rc, char *eb, size_t ec) {
  size_t len = 0u;
  unsigned char *bytes = read_file_all(path, &len);
  WasmErr err;
  if (bytes == NULL) { fprintf(stderr, "barterd: cannot read '%s'\n", path); return EXIT_USAGE; }
  eb[0] = '\0';
  err = wasm_module_load(bytes, len, out, eb, ec);
  free(bytes);
  if (err != WASM_OK) {
    fprintf(stderr, "barterd: load %s failed: %s (%s)\n", path, wasm_err_str(err), eb);
    return fail_rc;
  }
  return EXIT_OK;
}

static int cmd_check(int argc, char **argv) {
  WasmModule *mod = NULL;
  WasmInfo info;
  uint32_t mc = 0u;
  char eb[128];
  int rc;
  WasmErr err;
  if (argc != 3) { fputs("usage: barterd check MODULE.wasm\n", stderr); return EXIT_USAGE; }
  if ((rc = load_mod(argv[2], &mod, EXIT_REFUSE, eb, sizeof eb)) != EXIT_OK) return rc;
  eb[0] = '\0';
  if ((err = wasm_module_validate_all(mod, &mc, eb, sizeof eb)) != WASM_OK) {
    fprintf(stderr, "barterd: validate %s failed: %s (%s)\n", argv[2], wasm_err_str(err), eb);
    wasm_module_free(mod);
    return EXIT_REFUSE;
  }
  wasm_module_info(mod, &info);
  printf("ok funcs=%u exports=%u globals=%u pages=%u max_ctrl=%u\n",
         info.func_count, info.export_count, info.global_count, info.mem_pages, mc);
  wasm_module_free(mod);
  return EXIT_OK;
}

static int cmd_call(int argc, char **argv) {
  int i = 2, show_stats = 0, rc;
  uint64_t step_limit = WASM_STEP_LIMIT_DEFAULT;
  uint64_t t0, load_us, tot_us = 0u, tot_st = 0u, calls = 0u;
  uint32_t mod_ctrl = 0u;
  WasmModule *mod = NULL;
  WasmInstance *inst = NULL;
  WasmInfo info;
  WasmErr err;
  char eb[128];

  while (i < argc && argv[i][0] == '-' && argv[i][1] != '\0') {
    if (strcmp(argv[i], "--stats") == 0) { show_stats = 1; i++; }
    else if (strcmp(argv[i], "--limit") == 0 && i + 1 < argc) {
      if (!parse_u64_tok(argv[i + 1], 0, &step_limit)) {
        fputs("barterd: bad --limit value\n", stderr);
        return EXIT_USAGE;
      }
      i += 2;
    } else {
      fprintf(stderr, "barterd: unknown option '%s'\n", argv[i]);
      return EXIT_USAGE;
    }
  }
  if (i + 1 >= argc) {
    fputs("usage: barterd call [--limit N] [--stats] MODULE.wasm NAME [ARGS...] | MODULE.wasm -\n", stderr);
    return EXIT_USAGE;
  }
  t0 = clock_us();
  if ((rc = load_mod(argv[i], &mod, EXIT_HALT, eb, sizeof eb)) != EXIT_OK) return rc;
  eb[0] = '\0';
  if ((err = wasm_module_validate_all(mod, &mod_ctrl, eb, sizeof eb)) != WASM_OK) {
    fprintf(stderr, "barterd: validate %s failed: %s (%s)\n", argv[i], wasm_err_str(err), eb);
    wasm_module_free(mod);
    return EXIT_HALT;
  }
  wasm_module_info(mod, &info);
  i++;
  if ((err = wasm_instance_new(mod, &inst)) != WASM_OK) {
    fprintf(stderr, "barterd: instance failed: %s\n", wasm_err_str(err));
    wasm_module_free(mod);
    return EXIT_HALT;
  }
  load_us = clock_us() - t0;
  if (show_stats) {
    fprintf(stderr, "LOAD funcs=%u exports=%u globals=%u pages=%u mod_max_ctrl=%u load_us=%llu\n",
            info.func_count, info.export_count, info.global_count, info.mem_pages,
            mod_ctrl, (unsigned long long)load_us);
  }
  if (strcmp(argv[i], "-") == 0) {
    if (i + 1 != argc) {
      fputs("barterd: unexpected arguments after '-'\n", stderr);
      wasm_instance_free(inst);
      wasm_module_free(mod);
      return EXIT_USAGE;
    }
    rc = run_stdin_batch(mod, inst, step_limit, show_stats, &tot_us, &tot_st, &calls);
  } else {
    calls = 1u;
    rc = run_one_call(mod, inst, &argv[i], (size_t)(argc - i), step_limit, show_stats, &tot_us, &tot_st);
  }
  if (show_stats) {
    fprintf(stderr, "TOTAL calls=%llu load_us=%llu exec_us=%llu steps=%llu\n",
            (unsigned long long)calls, (unsigned long long)load_us,
            (unsigned long long)tot_us, (unsigned long long)tot_st);
  }
  wasm_instance_free(inst);
  wasm_module_free(mod);
  return rc;
}

/* The interpreter side of one replay: the step function of replay.h. */
typedef struct {
  WasmInstance *inst;
  uint32_t fidx;
  uint64_t step_limit, calls, steps;
  uint32_t max_call_depth, max_vstack, max_lstack, max_ctrl_depth;
} ReplayCtx;

static const char *replay_wasm_step(void *ctx, const uint64_t *gs, const uint64_t *entry,
                                    ReplayStep *res) {
  ReplayCtx *c = ctx;
  WasmStats st;
  WasmErr err;
  uint64_t none = 0u, ret = 0u;
  char eb[128];
  wasm_mem_zero(c->inst);
  if (wasm_mem_write_u64s(c->inst, LAYOUT_GS_BYTE, gs, LAYOUT_GS_WORDS) != WASM_OK) return "memory";
  if (wasm_mem_write_u64s(c->inst, LAYOUT_ENTRY_BYTE, entry, LAYOUT_ENTRY_WORDS) != WASM_OK) return "memory";
  memset(&st, 0, sizeof st);
  eb[0] = '\0';
  err = wasm_call(c->inst, c->fidx, &none, 0u, c->step_limit, &ret, &st, eb, sizeof eb);
  c->calls++;
  c->steps += st.steps;
  if (st.max_call_depth > c->max_call_depth) c->max_call_depth = st.max_call_depth;
  if (st.max_vstack > c->max_vstack) c->max_vstack = st.max_vstack;
  if (st.max_lstack > c->max_lstack) c->max_lstack = st.max_lstack;
  if (st.max_ctrl_depth > c->max_ctrl_depth) c->max_ctrl_depth = st.max_ctrl_depth;
  if (err != WASM_OK) return wasm_err_str(err);
  res->status = ret;
  if (wasm_mem_read_u64s(c->inst, LAYOUT_OUT_BYTE, res->out, LAYOUT_OUT_WORDS) != WASM_OK) return "memory";
  return NULL;
}

/* Reads the W:N value of --dump. Returns 1 for a range inside the image. */
static int parse_dump_tok(const char *tok, ReplayOpts *opts) {
  const char *colon = strchr(tok, ':');
  char wbuf[24];
  size_t wn;
  if (colon == NULL) return 0;
  wn = (size_t)(colon - tok);
  if (wn == 0u || wn >= sizeof wbuf) return 0;
  memcpy(wbuf, tok, wn);
  wbuf[wn] = '\0';
  if (!parse_u64_tok(wbuf, 0, &opts->dump_w) || !parse_u64_tok(colon + 1, 0, &opts->dump_n)) return 0;
  if (opts->dump_n == 0u || opts->dump_w > (uint64_t)LAYOUT_GS_WORDS ||
      opts->dump_n > (uint64_t)LAYOUT_GS_WORDS - opts->dump_w) return 0;
  opts->dump = 1;
  return 1;
}

/* Loads, validates, instantiates and checks the ABI pin of PATH. Returns
 * EXIT_OK, EXIT_USAGE (file unreadable), or EXIT_HALT (bad module or ABI
 * mismatch, setting *ABI_BAD to 1 on an ABI mismatch). */
static int open_replay_mod(const char *path, WasmModule **mod_out, ReplayCtx *ctx,
                           uint32_t *mod_ctrl_out, int *abi_bad) {
  uint32_t mod_ctrl = 0u, pc = 0u, rcount = 0u;
  WasmModule *mod = NULL;
  WasmErr err;
  char eb[128];
  int rc;
  *mod_out = NULL;
  if (abi_bad != NULL) *abi_bad = 0;
  if ((rc = load_mod(path, &mod, EXIT_HALT, eb, sizeof eb)) != EXIT_OK) return rc;
  eb[0] = '\0';
  if ((err = wasm_module_validate_all(mod, &mod_ctrl, eb, sizeof eb)) != WASM_OK) {
    fprintf(stderr, "barterd: validate %s failed: %s (%s)\n", path, wasm_err_str(err), eb);
    wasm_module_free(mod);
    return EXIT_HALT;
  }
  if (mod_ctrl_out != NULL) *mod_ctrl_out = mod_ctrl;
  if ((err = wasm_instance_new(mod, &ctx->inst)) != WASM_OK) {
    fprintf(stderr, "barterd: instance failed: %s\n", wasm_err_str(err));
    wasm_module_free(mod);
    return EXIT_HALT;
  }
  if (!wasm_find_export_func(mod, LAYOUT_ENTRY_NAME, &ctx->fidx, &pc, &rcount) || pc != 0u ||
      rcount != 1u || wasm_mem_bytes(ctx->inst) < (size_t)LAYOUT_SLOT_END_BYTE) {
    fprintf(stderr, "barterd: %s does not have the entry of the ABI pin '%s'\n", path, LAYOUT_ABI_LINE);
    wasm_instance_free(ctx->inst);
    ctx->inst = NULL;
    wasm_module_free(mod);
    if (abi_bad != NULL) *abi_bad = 1;
    return EXIT_HALT;
  }
  *mod_out = mod;
  return EXIT_OK;
}

static int cmd_replay(int argc, char **argv) {
  static const char usage[] = "usage: barterd replay [--json] [--limit N] [--stats] [--dump W:N] MODULE.wasm LOG\n";
  int i = 2, show_stats = 0, json = 0, abi_bad = 0, rc;
  uint32_t mod_ctrl = 0u;
  WasmModule *mod = NULL;
  ReplayCtx ctx;
  ReplayOpts opts;
  ReplayEnd end;
  ReplayRec rec;
  unsigned char *log;
  size_t log_len = 0u;

  memset(&ctx, 0, sizeof ctx);
  memset(&opts, 0, sizeof opts);
  ctx.step_limit = WASM_STEP_LIMIT_DEFAULT;
  while (i < argc && argv[i][0] == '-' && argv[i][1] != '\0') {
    if (strcmp(argv[i], "--stats") == 0) { show_stats = 1; i++; }
    else if (strcmp(argv[i], "--json") == 0) { json = 1; i++; }
    else if (strcmp(argv[i], "--limit") == 0 && i + 1 < argc) {
      if (!parse_u64_tok(argv[i + 1], 0, &ctx.step_limit)) {
        fputs("barterd: bad --limit value\n", stderr);
        return EXIT_USAGE;
      }
      i += 2;
    } else if (strcmp(argv[i], "--dump") == 0 && i + 1 < argc) {
      if (!parse_dump_tok(argv[i + 1], &opts)) {
        fputs("barterd: bad --dump value\n", stderr);
        return EXIT_USAGE;
      }
      i += 2;
    } else {
      fprintf(stderr, "barterd: unknown option '%s'\n", argv[i]);
      return EXIT_USAGE;
    }
  }
  if (json && opts.dump) {
    fputs("barterd: --json cannot be used with --dump\n", stderr);
    return EXIT_USAGE;
  }
  if (i + 2 != argc) { fputs(usage, stderr); return EXIT_USAGE; }
  if ((log = read_file_all(argv[i + 1], &log_len)) == NULL) {
    fprintf(stderr, "barterd: cannot read '%s'\n", argv[i + 1]);
    return EXIT_USAGE;
  }
  rc = open_replay_mod(argv[i], &mod, &ctx, &mod_ctrl, &abi_bad);
  if (rc != EXIT_OK) {
    if (abi_bad) {
      if (!json) {
        puts("halt abi");
        fflush(stdout);
      }
      if (show_stats) {
        fprintf(stderr, "TOTAL calls=%llu steps=%llu call_depth=%u vstack=%u lstack=%u ctrl=%u mod_max_ctrl=%u\n",
                (unsigned long long)ctx.calls, (unsigned long long)ctx.steps, ctx.max_call_depth,
                ctx.max_vstack, ctx.max_lstack, ctx.max_ctrl_depth, mod_ctrl);
      }
    }
    free(log);
    return rc;
  }
  replay_rec_init(&rec);
  if (json) opts.rec = &rec;
  rc = replay_run(log, log_len, replay_wasm_step, &ctx, &opts, stdout, &end);
  if (json) {
    if (!report_write_json(stdout, &end, &rec)) {
      fputs("barterd: cannot write json report\n", stderr);
      rc = EXIT_HALT;
    }
  } else {
    fflush(stdout);
  }
  replay_rec_free(&rec);
  if (show_stats) {
    fprintf(stderr, "TOTAL calls=%llu steps=%llu call_depth=%u vstack=%u lstack=%u ctrl=%u mod_max_ctrl=%u\n",
            (unsigned long long)ctx.calls, (unsigned long long)ctx.steps, ctx.max_call_depth,
            ctx.max_vstack, ctx.max_lstack, ctx.max_ctrl_depth, mod_ctrl);
  }
  wasm_instance_free(ctx.inst);
  wasm_module_free(mod);
  free(log);
  return rc;
}

static int cmd_price(int argc, char **argv) {
  static const char usage[] = "usage: barterd price [--limit N] MODULE.wasm LOG\n";
  int i = 2, rc;
  WasmModule *mod = NULL;
  ReplayCtx ctx;
  PriceState st;
  char line[PRICE_LINE_MAX];

  memset(&ctx, 0, sizeof ctx);
  ctx.step_limit = WASM_STEP_LIMIT_DEFAULT;
  while (i < argc && argv[i][0] == '-' && argv[i][1] != '\0') {
    if (strcmp(argv[i], "--limit") == 0 && i + 1 < argc) {
      if (!parse_u64_tok(argv[i + 1], 0, &ctx.step_limit)) {
        fputs("barterd: bad --limit value\n", stderr);
        return EXIT_USAGE;
      }
      i += 2;
    } else {
      fprintf(stderr, "barterd: unknown option '%s'\n", argv[i]);
      return EXIT_USAGE;
    }
  }
  if (i + 2 != argc) { fputs(usage, stderr); return EXIT_USAGE; }
  rc = open_replay_mod(argv[i], &mod, &ctx, NULL, NULL);
  if (rc != EXIT_OK) {
    fputs(rc == EXIT_USAGE ? "error io\n" : "error module\n", stdout);
    fflush(stdout);
    return rc;
  }
  if (!price_init(&st)) {
    fputs("barterd: out of memory\n", stderr);
    fputs("error memory\n", stdout);
    fflush(stdout);
    wasm_instance_free(ctx.inst);
    wasm_module_free(mod);
    return EXIT_HALT;
  }
  price_poll_file(&st, argv[i + 1], 1, replay_wasm_step, &ctx);
  if (price_answer(&st, line, sizeof line) == 0u) {
    fputs("error memory\n", stdout);
    rc = EXIT_HALT;
  } else {
    fputs(line, stdout);
    rc = price_exit_code(&st);
  }
  fflush(stdout);
  price_free(&st);
  wasm_instance_free(ctx.inst);
  wasm_module_free(mod);
  return rc;
}

static int cmd_serve(int argc, char **argv) {
  static const char usage[] = "usage: barterd serve --port P [--limit N] MODULE.wasm LOG\n";
  int i = 2, have_port = 0, rc;
  uint64_t port = 0u;
  WasmModule *mod = NULL;
  ReplayCtx ctx;
  PriceState st;

  memset(&ctx, 0, sizeof ctx);
  ctx.step_limit = WASM_STEP_LIMIT_DEFAULT;
  while (i < argc && argv[i][0] == '-' && argv[i][1] != '\0') {
    if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
      if (!parse_u64_tok(argv[i + 1], 0, &port) || port < 1u || port > 65535u) {
        fputs("barterd: bad --port value\n", stderr);
        return EXIT_USAGE;
      }
      have_port = 1;
      i += 2;
    } else if (strcmp(argv[i], "--limit") == 0 && i + 1 < argc) {
      if (!parse_u64_tok(argv[i + 1], 0, &ctx.step_limit)) {
        fputs("barterd: bad --limit value\n", stderr);
        return EXIT_USAGE;
      }
      i += 2;
    } else {
      fprintf(stderr, "barterd: unknown option '%s'\n", argv[i]);
      return EXIT_USAGE;
    }
  }
  if (!have_port || i + 2 != argc) { fputs(usage, stderr); return EXIT_USAGE; }
  rc = open_replay_mod(argv[i], &mod, &ctx, NULL, NULL);
  if (rc != EXIT_OK) return rc;
  if (!price_init(&st)) {
    fputs("barterd: out of memory\n", stderr);
    wasm_instance_free(ctx.inst);
    wasm_module_free(mod);
    return EXIT_HALT;
  }
  if (!price_serve(&st, argv[i + 1], (unsigned)port, replay_wasm_step, &ctx)) {
    fprintf(stderr, "barterd: cannot listen on 127.0.0.1 %u\n", (unsigned)port);
    rc = EXIT_USAGE;
  } else {
    rc = EXIT_OK;
  }
  price_free(&st);
  wasm_instance_free(ctx.inst);
  wasm_module_free(mod);
  return rc;
}

int main(int argc, char **argv) {
  if (argc < 2) { fputs("usage: barterd <check|call|replay|price|serve> ...\n", stderr); return EXIT_USAGE; }
  if (strcmp(argv[1], "check") == 0) return cmd_check(argc, argv);
  if (strcmp(argv[1], "call") == 0) return cmd_call(argc, argv);
  if (strcmp(argv[1], "replay") == 0) return cmd_replay(argc, argv);
  if (strcmp(argv[1], "price") == 0) return cmd_price(argc, argv);
  if (strcmp(argv[1], "serve") == 0) return cmd_serve(argc, argv);
  if (!strcmp(argv[1],"member") || !strcmp(argv[1],"verify-t4"))
    return mb_command(argc-1,(const char *const *)(argv+1));
  fprintf(stderr, "barterd: unknown subcommand '%s'\n", argv[1]);
  return EXIT_USAGE;
}
