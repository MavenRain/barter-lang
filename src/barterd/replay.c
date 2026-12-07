/* The replay host (see replay.h and docs/host/README.md, "Replay step
 * protocol"). */
#include "replay.h"

#include <stdlib.h>
#include <string.h>

static const char *const replay_kinds[LAYOUT_TAG_COUNT] = {"fill", "amend", "deposit", "withdraw"};
static const char *const replay_reasons[LAYOUT_REASON_COUNT] = LAYOUT_REASON_NAMES;

const char *replay_halt_str(ReplayHalt halt) {
  switch (halt) {
    case REPLAY_HALT_NONE: return "none";
    case REPLAY_HALT_BOUND: return "bound";
    case REPLAY_HALT_STATUS: return "status";
    case REPLAY_HALT_XCHECK: return "xcheck";
    case REPLAY_HALT_STEP: return "step";
    case REPLAY_HALT_REJECT: return "reject";
    case REPLAY_HALT_LOG: return "log";
    case REPLAY_HALT_MEMORY: return "memory";
  }
  return "unknown";
}

const char *replay_kind_str(uint64_t kind) {
  return kind < (uint64_t)LAYOUT_TAG_COUNT ? replay_kinds[kind] : "unknown";
}

const char *replay_reason_str(uint64_t reason) {
  return reason < (uint64_t)LAYOUT_REASON_COUNT ? replay_reasons[reason] : "unknown";
}

void replay_rec_init(ReplayRec *rec) {
  memset(rec, 0, sizeof *rec);
}

void replay_rec_free(ReplayRec *rec) {
  free(rec->rows);
  memset(rec, 0, sizeof *rec);
}

void replay_genesis(uint64_t *gs, const uint64_t *params) {
  memset(gs, 0, (size_t)LAYOUT_GS_WORDS * sizeof *gs);
  memcpy(gs + LAYOUT_SS_CUR, params, (size_t)LAYOUT_PARAMS_WORDS * sizeof *gs);
  memcpy(gs + LAYOUT_SS_NEXT, params, (size_t)LAYOUT_PARAMS_WORDS * sizeof *gs);
}

uint64_t replay_entry_height(const uint64_t *entry) {
  const uint64_t *p = entry + 1;
  if (entry[0] == (uint64_t)LAYOUT_TAG_FILL) return p[LAYOUT_FILL_H];
  if (entry[0] == (uint64_t)LAYOUT_TAG_AMEND) return p[LAYOUT_AMEND_H];
  if (entry[0] == (uint64_t)LAYOUT_TAG_DEPOSIT) return p[LAYOUT_DEPOSIT_H];
  return p[LAYOUT_WITHDRAW_H];
}

ReplayHalt replay_check(const uint64_t *gs, const uint64_t *entry,
                        const ReplayStep *res) {
  uint64_t want;
  if (res->status == 1u) return REPLAY_HALT_BOUND;
  if (res->status > 2u) return REPLAY_HALT_STATUS;
  if (entry[0] >= (uint64_t)LAYOUT_TAG_COUNT) return REPLAY_HALT_XCHECK;
  if (res->status == 2u) {
    return res->out[0] < (uint64_t)LAYOUT_REASON_COUNT ? REPLAY_HALT_NONE : REPLAY_HALT_XCHECK;
  }
  want = replay_entry_height(entry) > gs[LAYOUT_SS_AT] ? 1u : 0u;
  if (res->out[0] != want) return REPLAY_HALT_XCHECK;
  if (res->out[1] > 1u) return REPLAY_HALT_XCHECK;
  if (res->out[1] == 1u && entry[0] != (uint64_t)LAYOUT_TAG_FILL) return REPLAY_HALT_XCHECK;
  return REPLAY_HALT_NONE;
}

/* Returns 1 if the list with count word GS[AT] can take N more cells. */
static int replay_room(const uint64_t *gs, size_t at, uint64_t n) {
  uint64_t count = gs[at];
  return count <= (uint64_t)LAYOUT_BOOK_CAP && n <= (uint64_t)LAYOUT_BOOK_CAP - count;
}

/* Moves the live cells of the list at GS[AT] up by N cells of WIDTH words
 * and adds N to the count. The caller did the replay_room check. Returns
 * the address of the new head cell. */
static uint64_t *replay_open(uint64_t *gs, size_t at, size_t n, size_t width) {
  uint64_t *cells = gs + at + 1u;
  size_t count = (size_t)gs[at];
  memmove(cells + n * width, cells, count * width * sizeof *cells);
  gs[at] = (uint64_t)(count + n);
  return cells;
}

/* Writes acct K T CREDIT DEBIT to CELL. */
static void replay_acct(uint64_t *cell, const uint64_t *key, uint64_t token,
                        uint64_t credit, uint64_t debit) {
  memcpy(cell + LAYOUT_ACCT_KEY, key, (size_t)LAYOUT_KEY_WORDS * sizeof *cell);
  cell[LAYOUT_ACCT_TOKEN] = token;
  cell[LAYOUT_ACCT_CREDIT] = credit;
  cell[LAYOUT_ACCT_DEBIT] = debit;
}

ReplayHalt replay_apply(uint64_t *gs, const uint64_t *entry, uint64_t paid) {
  const uint64_t *p = entry + 1;
  const uint64_t tag = entry[0];
  const uint64_t h = replay_entry_height(entry);
  const size_t aw = (size_t)LAYOUT_ACCT_WORDS;
  uint64_t *c;
  if (tag == (uint64_t)LAYOUT_TAG_FILL && paid == 1u) {
    if (!replay_room(gs, LAYOUT_ACCTS, 4u) || !replay_room(gs, LAYOUT_SPENT, 1u)) return REPLAY_HALT_BOUND;
  } else if (tag == (uint64_t)LAYOUT_TAG_DEPOSIT || tag == (uint64_t)LAYOUT_TAG_WITHDRAW) {
    if (!replay_room(gs, LAYOUT_ACCTS, 1u)) return REPLAY_HALT_BOUND;
  }
  /* cur' = next when h > at (the old next and the old at), for each tag. */
  if (h > gs[LAYOUT_SS_AT]) {
    memcpy(gs + LAYOUT_SS_CUR, gs + LAYOUT_SS_NEXT, (size_t)LAYOUT_PARAMS_WORDS * sizeof *gs);
  }
  if (tag == (uint64_t)LAYOUT_TAG_FILL) {
    if (paid == 1u) {
      const uint64_t *owner = p + LAYOUT_IT_OWNER, *solver = p + LAYOUT_QT_SOLVER;
      c = replay_open(gs, LAYOUT_ACCTS, 4u, aw);
      replay_acct(c, owner, p[LAYOUT_IT_OUT_TOK], p[LAYOUT_QT_OUT], 0u);
      replay_acct(c + aw, solver, p[LAYOUT_IT_OUT_TOK], 0u, p[LAYOUT_QT_OUT]);
      replay_acct(c + 2u * aw, solver, p[LAYOUT_IT_IN_TOK], p[LAYOUT_IT_AMT_IN], 0u);
      replay_acct(c + 3u * aw, owner, p[LAYOUT_IT_IN_TOK], 0u, p[LAYOUT_IT_AMT_IN]);
      c = replay_open(gs, LAYOUT_SPENT, 1u, 1u);
      c[0] = p[LAYOUT_IT_NF];
    }
  } else if (tag == (uint64_t)LAYOUT_TAG_AMEND) {
    memcpy(gs + LAYOUT_SS_NEXT, p, (size_t)LAYOUT_PARAMS_WORDS * sizeof *gs);
    gs[LAYOUT_SS_AT] = h;
  } else if (tag == (uint64_t)LAYOUT_TAG_DEPOSIT) {
    c = replay_open(gs, LAYOUT_ACCTS, 1u, aw);
    replay_acct(c, p + LAYOUT_MOVE_KEY, p[LAYOUT_MOVE_TOKEN], p[LAYOUT_MOVE_AMOUNT], 0u);
  } else {
    c = replay_open(gs, LAYOUT_ACCTS, 1u, aw);
    replay_acct(c, p + LAYOUT_MOVE_KEY, p[LAYOUT_MOVE_TOKEN], 0u, p[LAYOUT_MOVE_AMOUNT]);
  }
  return REPLAY_HALT_NONE;
}

/* Emits one judged entry: prints the text line when REC is NULL, else appends
 * a ReplayRow to REC. Returns 1 on success, 0 on recorder OOM. */
static int replay_emit_step(FILE *out, ReplayRec *rec, uint64_t k, uint64_t h,
                            uint64_t tag, int accepted, uint64_t next,
                            uint64_t paid, uint64_t reason) {
  if (rec == NULL) {
    if (out != NULL) {
      if (accepted) {
        fprintf(out, "step %llu h %llu %s accept next %llu paid %llu\n",
                (unsigned long long)k, (unsigned long long)h, replay_kinds[tag],
                (unsigned long long)next, (unsigned long long)paid);
      } else {
        fprintf(out, "step %llu h %llu %s reject %s\n",
                (unsigned long long)k, (unsigned long long)h, replay_kinds[tag],
                replay_reason_str(reason));
      }
    }
    return 1;
  }
  if (rec->len == rec->cap) {
    size_t ncap = rec->cap == 0u ? 16u : rec->cap * 2u;
    ReplayRow *nr;
    if (ncap < rec->cap || ncap > SIZE_MAX / sizeof *nr) {
      rec->oom = 1;
      return 0;
    }
    nr = realloc(rec->rows, ncap * sizeof *nr);
    if (nr == NULL) {
      rec->oom = 1;
      return 0;
    }
    rec->rows = nr;
    rec->cap = ncap;
  }
  rec->rows[rec->len].step = k;
  rec->rows[rec->len].height = h;
  rec->rows[rec->len].next = accepted ? next : 0u;
  rec->rows[rec->len].paid = accepted ? paid : 0u;
  rec->rows[rec->len].reason = accepted ? 0u : (uint32_t)reason;
  rec->rows[rec->len].kind = (uint16_t)tag;
  rec->rows[rec->len].accepted = accepted ? 1u : 0u;
  rec->len++;
  return 1;
}

/* Records a halt in E and prints the text halt line when REC is NULL.
 * Returns REPLAY_RC_HALT. */
static int replay_emit_halt(FILE *out, const ReplayRec *rec, ReplayEnd *e,
                            ReplayHalt halt, const char *text,
                            uint64_t k, uint64_t h) {
  e->halt = halt;
  if (halt == REPLAY_HALT_STEP && text != NULL) {
    size_t n = strlen(text);
    if (n >= sizeof e->halt_text) n = sizeof e->halt_text - 1u;
    memcpy(e->halt_text, text, n);
    e->halt_text[n] = '\0';
    e->has_halt_text = 1;
  }
  if (k > 0u) {
    e->stopped_step = k;
    e->stopped_height = h;
  }
  if (rec == NULL && out != NULL) {
    if (halt == REPLAY_HALT_LOG) {
      fprintf(out, "halt log %s line %lu\n", log_err_str(e->log_err), e->log_line);
    } else if (halt == REPLAY_HALT_MEMORY) {
      fputs("halt memory\n", out);
    } else if (e->genesis) {
      if (halt == REPLAY_HALT_STEP) {
        fprintf(out, "halt genesis %s\n", text != NULL ? text : "");
      } else if (halt == REPLAY_HALT_REJECT) {
        fprintf(out, "halt genesis reject %s\n", replay_reason_str(e->reason));
      } else {
        fprintf(out, "halt genesis %s\n", replay_halt_str(halt));
      }
    } else {
      const char *what = halt == REPLAY_HALT_STEP && text != NULL ? text : replay_halt_str(halt);
      fprintf(out, "halt %s step %llu\n", what, (unsigned long long)k);
    }
  }
  return REPLAY_RC_HALT;
}

/* Records the accepted end state in E and prints the text head line when
 * REC is NULL. */
static void replay_emit_head(FILE *out, const ReplayRec *rec,
                             const uint64_t *gs, ReplayEnd *e) {
  size_t i;
  e->at = gs[LAYOUT_SS_AT];
  e->accts = gs[LAYOUT_ACCTS];
  e->spent = gs[LAYOUT_SPENT];
  for (i = 0u; i < (size_t)LAYOUT_PRICE_COUNT; i++) {
    e->cur_prices[i] = gs[(size_t)LAYOUT_SS_CUR + (size_t)LAYOUT_PR_PRICES + i];
    e->next_prices[i] = gs[(size_t)LAYOUT_SS_NEXT + (size_t)LAYOUT_PR_PRICES + i];
  }
  if (rec == NULL && out != NULL) {
    fprintf(out, "head %llu at %llu accts %llu spent %llu\n", (unsigned long long)e->head,
            (unsigned long long)e->at, (unsigned long long)e->accts, (unsigned long long)e->spent);
  }
}

static int replay_log_halt(const LogReader *rd, LogErr err, FILE *out,
                           const ReplayRec *rec, ReplayEnd *e) {
  e->log_err = err;
  e->log_line = rd->line;
  return replay_emit_halt(out, rec, e, REPLAY_HALT_LOG, NULL, 0u, 0u);
}

/* The genesis probe: a deposit of amount 0 at height 0 on the genesis
 * state. The state update is not applied. Returns 1 if the module accepts. */
static int replay_probe(const uint64_t *gs, uint64_t *entry, ReplayStepFn step,
                        void *ctx, FILE *out, const ReplayRec *rec, ReplayEnd *e) {
  ReplayStep res;
  ReplayHalt halt;
  const char *msg;
  memset(entry, 0, (size_t)LAYOUT_ENTRY_WORDS * sizeof *entry);
  entry[0] = (uint64_t)LAYOUT_TAG_DEPOSIT;
  memset(&res, 0, sizeof res);
  e->genesis = 1;
  if ((msg = step(ctx, gs, entry, &res)) != NULL) {
    replay_emit_halt(out, rec, e, REPLAY_HALT_STEP, msg, 0u, 0u);
    return 0;
  }
  if ((halt = replay_check(gs, entry, &res)) != REPLAY_HALT_NONE) {
    replay_emit_halt(out, rec, e, halt, NULL, 0u, 0u);
    return 0;
  }
  if (res.status == 2u) {
    e->reason = res.out[0];
    replay_emit_halt(out, rec, e, REPLAY_HALT_REJECT, NULL, 0u, 0u);
    return 0;
  }
  e->genesis = 0;
  return 1;
}

static int replay_go(LogReader *rd, uint64_t *gs, uint64_t *entry, uint64_t *params,
                     ReplayStepFn step, void *ctx, const ReplayOpts *opts,
                     ReplayRec *rec, FILE *out, ReplayEnd *e) {
  ReplayStep res;
  ReplayHalt halt;
  LogErr lerr;
  const char *msg;
  uint64_t k = 0u, h, i;
  int got = 0;
  if ((lerr = log_read_head(rd, params)) != LOG_OK) return replay_log_halt(rd, lerr, out, rec, e);
  replay_genesis(gs, params);
  if (!replay_probe(gs, entry, step, ctx, out, rec, e)) return REPLAY_RC_HALT;
  for (;;) {
    if ((lerr = log_read_entry(rd, entry, &got)) != LOG_OK) return replay_log_halt(rd, lerr, out, rec, e);
    if (!got) break;
    k++;
    h = replay_entry_height(entry);
    memset(&res, 0, sizeof res);
    if ((msg = step(ctx, gs, entry, &res)) != NULL) {
      return replay_emit_halt(out, rec, e, REPLAY_HALT_STEP, msg, k, h);
    }
    halt = replay_check(gs, entry, &res);
    if (halt == REPLAY_HALT_NONE && res.status == 0u) halt = replay_apply(gs, entry, res.out[1]);
    if (halt != REPLAY_HALT_NONE) {
      return replay_emit_halt(out, rec, e, halt, NULL, k, h);
    }
    if (res.status == 2u) {
      if (!replay_emit_step(out, rec, k, h, entry[0], 0, 0u, 0u, res.out[0])) {
        return replay_emit_halt(out, rec, e, REPLAY_HALT_MEMORY, NULL, 0u, 0u);
      }
      e->reason = res.out[0];
      e->stopped_step = k;
      e->stopped_height = h;
      return REPLAY_RC_REJECT;
    }
    if (!replay_emit_step(out, rec, k, h, entry[0], 1, res.out[0], res.out[1], 0u)) {
      return replay_emit_halt(out, rec, e, REPLAY_HALT_MEMORY, NULL, 0u, 0u);
    }
    e->steps = k;
    e->head = h;
    if (entry[0] == (uint64_t)LAYOUT_TAG_FILL) {
      e->fills++;
      if (res.out[1] == 1u) e->paid++;
    } else if (entry[0] == (uint64_t)LAYOUT_TAG_AMEND) {
      e->amends++;
    } else if (entry[0] == (uint64_t)LAYOUT_TAG_DEPOSIT) {
      e->deposits++;
    } else if (entry[0] == (uint64_t)LAYOUT_TAG_WITHDRAW) {
      e->withdraws++;
    }
  }
  replay_emit_head(out, rec, gs, e);
  if (rec == NULL && out != NULL && opts != NULL && opts->dump &&
      opts->dump_w <= (uint64_t)LAYOUT_GS_WORDS &&
      opts->dump_n <= (uint64_t)LAYOUT_GS_WORDS - opts->dump_w) {
    fprintf(out, "dump %llu:%llu", (unsigned long long)opts->dump_w, (unsigned long long)opts->dump_n);
    for (i = 0u; i < opts->dump_n; i++) {
      fprintf(out, " %llu", (unsigned long long)gs[opts->dump_w + i]);
    }
    fputc('\n', out);
  }
  return REPLAY_RC_ACCEPT;
}

int replay_run(const unsigned char *log, size_t len, ReplayStepFn step,
               void *ctx, const ReplayOpts *opts, FILE *out, ReplayEnd *end) {
  const size_t words = (size_t)LAYOUT_GS_WORDS + (size_t)LAYOUT_ENTRY_WORDS + (size_t)LAYOUT_PARAMS_WORDS;
  uint64_t *buf = malloc(words * sizeof *buf);
  ReplayRec *rec = opts != NULL ? opts->rec : NULL;
  LogReader rd;
  ReplayEnd e;
  int rc;
  memset(&e, 0, sizeof e);
  if (buf == NULL) {
    rc = replay_emit_halt(out, rec, &e, REPLAY_HALT_MEMORY, NULL, 0u, 0u);
  } else {
    log_reader_init(&rd, log, len);
    rc = replay_go(&rd, buf, buf + LAYOUT_GS_WORDS, buf + LAYOUT_GS_WORDS + LAYOUT_ENTRY_WORDS,
                   step, ctx, opts, rec, out, &e);
    free(buf);
  }
  e.rc = rc;
  if (end != NULL) *end = e;
  return rc;
}
