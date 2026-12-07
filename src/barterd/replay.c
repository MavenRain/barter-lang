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

const char *replay_reason_str(uint64_t reason) {
  return reason < (uint64_t)LAYOUT_REASON_COUNT ? replay_reasons[reason] : "unknown";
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

static int replay_log_halt(const LogReader *rd, LogErr err, FILE *out, ReplayEnd *e) {
  fprintf(out, "halt log %s line %lu\n", log_err_str(err), rd->line);
  e->halt = REPLAY_HALT_LOG;
  e->log_err = err;
  e->log_line = rd->line;
  return REPLAY_RC_HALT;
}

/* The genesis probe: a deposit of amount 0 at height 0 on the genesis
 * state. The state update is not applied. Returns 1 if the module accepts. */
static int replay_probe(const uint64_t *gs, uint64_t *entry, ReplayStepFn step,
                        void *ctx, FILE *out, ReplayEnd *e) {
  ReplayStep res;
  ReplayHalt halt;
  const char *msg;
  memset(entry, 0, (size_t)LAYOUT_ENTRY_WORDS * sizeof *entry);
  entry[0] = (uint64_t)LAYOUT_TAG_DEPOSIT;
  memset(&res, 0, sizeof res);
  e->genesis = 1;
  if ((msg = step(ctx, gs, entry, &res)) != NULL) {
    fprintf(out, "halt genesis %s\n", msg);
    e->halt = REPLAY_HALT_STEP;
    return 0;
  }
  if ((halt = replay_check(gs, entry, &res)) != REPLAY_HALT_NONE) {
    fprintf(out, "halt genesis %s\n", replay_halt_str(halt));
    e->halt = halt;
    return 0;
  }
  if (res.status == 2u) {
    fprintf(out, "halt genesis reject %s\n", replay_reason_str(res.out[0]));
    e->halt = REPLAY_HALT_REJECT;
    e->reason = res.out[0];
    return 0;
  }
  e->genesis = 0;
  return 1;
}

static int replay_go(LogReader *rd, uint64_t *gs, uint64_t *entry, uint64_t *params,
                     ReplayStepFn step, void *ctx, const ReplayOpts *opts,
                     FILE *out, ReplayEnd *e) {
  ReplayStep res;
  ReplayHalt halt;
  LogErr lerr;
  const char *msg;
  uint64_t k = 0u, h, i;
  int got = 0;
  if ((lerr = log_read_head(rd, params)) != LOG_OK) return replay_log_halt(rd, lerr, out, e);
  replay_genesis(gs, params);
  if (!replay_probe(gs, entry, step, ctx, out, e)) return REPLAY_RC_HALT;
  for (;;) {
    if ((lerr = log_read_entry(rd, entry, &got)) != LOG_OK) return replay_log_halt(rd, lerr, out, e);
    if (!got) break;
    k++;
    h = replay_entry_height(entry);
    memset(&res, 0, sizeof res);
    if ((msg = step(ctx, gs, entry, &res)) != NULL) {
      fprintf(out, "halt %s step %llu\n", msg, (unsigned long long)k);
      e->halt = REPLAY_HALT_STEP;
      return REPLAY_RC_HALT;
    }
    halt = replay_check(gs, entry, &res);
    if (halt == REPLAY_HALT_NONE && res.status == 0u) halt = replay_apply(gs, entry, res.out[1]);
    if (halt != REPLAY_HALT_NONE) {
      fprintf(out, "halt %s step %llu\n", replay_halt_str(halt), (unsigned long long)k);
      e->halt = halt;
      return REPLAY_RC_HALT;
    }
    if (res.status == 2u) {
      fprintf(out, "step %llu h %llu %s reject %s\n", (unsigned long long)k,
              (unsigned long long)h, replay_kinds[entry[0]], replay_reason_str(res.out[0]));
      e->reason = res.out[0];
      return REPLAY_RC_REJECT;
    }
    fprintf(out, "step %llu h %llu %s accept next %llu paid %llu\n", (unsigned long long)k,
            (unsigned long long)h, replay_kinds[entry[0]], (unsigned long long)res.out[0],
            (unsigned long long)res.out[1]);
    e->steps = k;
    e->head = h;
  }
  e->at = gs[LAYOUT_SS_AT];
  e->accts = gs[LAYOUT_ACCTS];
  e->spent = gs[LAYOUT_SPENT];
  fprintf(out, "head %llu at %llu accts %llu spent %llu\n", (unsigned long long)e->head,
          (unsigned long long)e->at, (unsigned long long)e->accts, (unsigned long long)e->spent);
  if (opts != NULL && opts->dump && opts->dump_w <= (uint64_t)LAYOUT_GS_WORDS &&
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
  LogReader rd;
  ReplayEnd e;
  int rc;
  memset(&e, 0, sizeof e);
  if (buf == NULL) {
    fputs("halt memory\n", out);
    e.halt = REPLAY_HALT_MEMORY;
    rc = REPLAY_RC_HALT;
  } else {
    log_reader_init(&rd, log, len);
    rc = replay_go(&rd, buf, buf + LAYOUT_GS_WORDS, buf + LAYOUT_GS_WORDS + LAYOUT_ENTRY_WORDS,
                   step, ctx, opts, out, &e);
    free(buf);
  }
  if (end != NULL) *end = e;
  return rc;
}
