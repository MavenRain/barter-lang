/* Unit rows for barterd: the module loader on changed copies of a good
 * module, the replay rules with a stub step function, and the log reader
 * on bad logs. Prints one line for each row; exit status 0 if all pass. */
#include "barterd/layout.h"
#include "barterd/log.h"
#include "barterd/replay.h"
#include "barterd/report.h"
#include "barterd/wasm_interp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned n_pass, n_fail;

static void row(const char *name, int ok, const char *note) {
  printf("%s %s%s%s\n", ok ? "ok" : "FAIL", name, note[0] != '\0' ? ": " : "", note);
  if (ok) n_pass++;
  else n_fail++;
}

/* ---- barterd bad module ------------------------------------------------ */

/* A good module: type () -> i64, 1 function, 1 memory page (max = min),
 * 1 mutable i64 global, export "f". Body: 1 i64 local;
 * block; i64.const 7; local.set 0; br 0; end; local.get 0; end. */
static const unsigned char good_mod[] = {
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,       /*  0 magic, version */
  0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7e,             /*  8 type */
  0x03, 0x02, 0x01, 0x00,                               /* 15 function */
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,                   /* 19 memory: min 23, max 24 */
  0x06, 0x06, 0x01, 0x7e, 0x01, 0x42, 0x00, 0x0b,       /* 25 global */
  0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,             /* 33 export */
  0x0a, 0x11, 0x01, 0x0f,                               /* 40 code: sizes 41, 43 */
  0x01, 0x01, 0x7e,                                     /* 44 locals */
  0x02, 0x40,                                           /* 47 block */
  0x42, 0x07,                                           /* 49 i64.const 7 */
  0x21, 0x00,                                           /* 51 local.set 0 */
  0x0c, 0x00,                                           /* 53 br 0 */
  0x0b,                                                 /* 55 end */
  0x20, 0x00,                                           /* 56 local.get 0 */
  0x0b                                                  /* 58 end */
};

enum { MOD_CAP = sizeof good_mod + 16u };

/* Loads and validates BYTES. Returns the first refusal code. */
static WasmErr mod_judge(const unsigned char *bytes, size_t len, char *eb, size_t ec) {
  WasmModule *m = NULL;
  uint32_t mc = 0u;
  WasmErr err;
  eb[0] = '\0';
  err = wasm_module_load(bytes, len, &m, eb, ec);
  if (err == WASM_OK) err = wasm_module_validate_all(m, &mc, eb, ec);
  if (m != NULL) wasm_module_free(m);
  return err;
}

/* Copies good_mod to OUT with DEL bytes at POS replaced by INS[0..N). */
static size_t mod_splice(unsigned char *out, size_t pos, size_t del,
                         const unsigned char *ins, size_t n) {
  memcpy(out, good_mod, pos);
  memcpy(out + pos, ins, n);
  memcpy(out + pos + n, good_mod + pos + del, sizeof good_mod - pos - del);
  return sizeof good_mod - del + n;
}

static void bad_module_row(const char *name, const unsigned char *bytes, size_t len,
                           WasmErr want) {
  char eb[128], note[256];
  WasmErr got = mod_judge(bytes, len, eb, sizeof eb);
  snprintf(note, sizeof note, "%s (%s)", wasm_err_str(got), eb);
  row(name, got == want, note);
}

static void good_module_row(void) {
  WasmModule *m = NULL;
  WasmInstance *inst = NULL;
  WasmStats st;
  uint32_t fidx = 0u, pc = 9u, rc = 9u, mc = 0u;
  uint64_t none = 0u, ret = 0u;
  char eb[128];
  int ok;
  memset(&st, 0, sizeof st);
  eb[0] = '\0';
  ok = wasm_module_load(good_mod, sizeof good_mod, &m, eb, sizeof eb) == WASM_OK &&
       wasm_module_validate_all(m, &mc, eb, sizeof eb) == WASM_OK &&
       wasm_instance_new(m, &inst) == WASM_OK &&
       wasm_find_export_func(m, "f", &fidx, &pc, &rc) && pc == 0u && rc == 1u &&
       wasm_call(inst, fidx, &none, 0u, 1000u, &ret, &st, eb, sizeof eb) == WASM_OK &&
       ret == 7u;
  if (inst != NULL) wasm_instance_free(inst);
  if (m != NULL) wasm_module_free(m);
  row("good-module", ok, eb);
}

static void bad_module_rows(void) {
  static const unsigned char import_sec[] = {0x02, 0x01, 0x00};
  static const unsigned char long_leb[] = {0x80, 0x80, 0x80, 0x80, 0x80, 0x00};
  static const unsigned char two_sets[] = {0x21, 0x00};
  unsigned char b[MOD_CAP];
  size_t n;
  good_module_row();
  bad_module_row("bad-truncated", good_mod, sizeof good_mod - 5u, WASM_ERR_TRUNCATED);
  n = mod_splice(b, 15u, 0u, import_sec, sizeof import_sec);
  bad_module_row("bad-import", b, n, WASM_ERR_IMPORT_REFUSED);
  n = mod_splice(b, 0u, 0u, good_mod, 0u);
  b[49] = 0x00;
  bad_module_row("bad-opcode", b, n, WASM_ERR_OPCODE);
  n = mod_splice(b, 0u, 0u, good_mod, 0u);
  b[24] = 0x02;
  bad_module_row("bad-maxmin", b, n, WASM_ERR_MEMORY_LIMIT);
  n = mod_splice(b, 57u, 1u, long_leb, sizeof long_leb);
  b[41] = (unsigned char)(b[41] + 5u);
  b[43] = (unsigned char)(b[43] + 5u);
  bad_module_row("bad-leb", b, n, WASM_ERR_LEB);
  n = mod_splice(b, 0u, 0u, good_mod, 0u);
  b[54] = 0x05;
  bad_module_row("bad-label", b, n, WASM_ERR_VALIDATE);
  n = mod_splice(b, 0u, 0u, good_mod, 0u);
  b[57] = 0x09;
  bad_module_row("bad-local", b, n, WASM_ERR_VALIDATE);
  n = mod_splice(b, 49u, 2u, two_sets, sizeof two_sets);
  bad_module_row("bad-underflow", b, n, WASM_ERR_VALIDATE);
}

/* ---- log text ----------------------------------------------------------- */

#define LOG_HEAD "barter-log 1 " LAYOUT_ABI_LINE "\n"

static char logbuf[LOG_LINE_MAX + 4096u];
static size_t logn;

static void lg_reset(void) { logn = 0u; }

static void lg_bytes(const char *s, size_t n) {
  if (n <= sizeof logbuf - logn) {
    memcpy(logbuf + logn, s, n);
    logn += n;
  }
}

static void lg(const char *s) { lg_bytes(s, strlen(s)); }

/* ---- stub step ---------------------------------------------------------- */

typedef enum {
  STUB_HONEST = 0,
  STUB_NEXT_WRONG,
  STUB_PAID_TWO,
  STUB_PAID_ONE, /* soPaid 1 for each tag */
  STUB_STATUS1,
  STUB_STATUS2,
  STUB_STATUS7,
  STUB_HALT_TEXT,
  STUB_REASON_RANGE,
  STUB_GENESIS_REJECT
} StubMode;

typedef struct {
  StubMode mode;
  uint64_t calls;
} Stub;

/* Call 1 is the genesis probe. The honest answer pays each fill. */
static const char *stub_step(void *ctx, const uint64_t *gs, const uint64_t *entry,
                             ReplayStep *res) {
  Stub *s = ctx;
  s->calls++;
  res->status = 0u;
  res->out[0] = replay_entry_height(entry) > gs[LAYOUT_SS_AT] ? 1u : 0u;
  res->out[1] = entry[0] == (uint64_t)LAYOUT_TAG_FILL ? 1u : 0u;
  if (s->calls == 1u) {
    if (s->mode == STUB_GENESIS_REJECT) { res->status = 2u; res->out[0] = 1u; }
    return NULL;
  }
  switch (s->mode) {
    case STUB_HONEST: case STUB_GENESIS_REJECT: break;
    case STUB_NEXT_WRONG: res->out[0] ^= 1u; break;
    case STUB_PAID_TWO: res->out[1] = 2u; break;
    case STUB_PAID_ONE: res->out[1] = 1u; break;
    case STUB_STATUS1: res->status = 1u; break;
    case STUB_STATUS2: res->status = 2u; res->out[0] = 2u; break;
    case STUB_STATUS7: res->status = 7u; break;
    case STUB_HALT_TEXT: return "limit steps";
    case STUB_REASON_RANGE: res->status = 2u; res->out[0] = (uint64_t)LAYOUT_REASON_COUNT; break;
  }
  return NULL;
}

static FILE *sink;

static int run_log(StubMode mode, ReplayEnd *end) {
  Stub s;
  s.mode = mode;
  s.calls = 0u;
  return replay_run((const unsigned char *)logbuf, logn, stub_step, &s, NULL, sink, end);
}

/* ---- barterd rules ------------------------------------------------------ */

static void rule_row(const char *name, StubMode mode, const char *entry_line, int want_rc,
                     ReplayHalt want_halt, int want_genesis, uint64_t want_steps) {
  ReplayEnd e;
  char note[128];
  int rc;
  lg_reset();
  lg(LOG_HEAD "genesis\ndeposit 17:5 18:0\n");
  lg(entry_line);
  rc = run_log(mode, &e);
  snprintf(note, sizeof note, "rc %d halt %s steps %llu reason %s", rc, replay_halt_str(e.halt),
           (unsigned long long)e.steps, replay_reason_str(e.reason));
  row(name, rc == want_rc && e.halt == want_halt && e.genesis == want_genesis &&
            e.steps == want_steps, note);
}

enum { GS_GUARD = 8 };
static const uint64_t guard_word = 0xa5a5a5a5a5a5a5a5u;

static uint64_t *gs_new(void) {
  uint64_t *gs = calloc((size_t)LAYOUT_GS_WORDS + (size_t)GS_GUARD, sizeof *gs);
  size_t i;
  if (gs == NULL) { fputs("barterdtool: out of memory\n", stderr); exit(2); }
  for (i = 0u; i < (size_t)GS_GUARD; i++) gs[(size_t)LAYOUT_GS_WORDS + i] = guard_word;
  return gs;
}

static int gs_guard_ok(const uint64_t *gs) {
  size_t i;
  for (i = 0u; i < (size_t)GS_GUARD; i++) {
    if (gs[(size_t)LAYOUT_GS_WORDS + i] != guard_word) return 0;
  }
  return 1;
}

/* Returns 1 if the Accts cell I of GS is acct KEY0 TOKEN CREDIT DEBIT with
 * key words 1 to 15 equal to 0. */
static int cell_is(const uint64_t *gs, size_t i, uint64_t key0, uint64_t token,
                   uint64_t credit, uint64_t debit) {
  const uint64_t *c = gs + LAYOUT_ACCTS + 1u + i * (size_t)LAYOUT_ACCT_WORDS;
  size_t j;
  for (j = 1u; j < (size_t)LAYOUT_KEY_WORDS; j++) {
    if (c[LAYOUT_ACCT_KEY + j] != 0u) return 0;
  }
  return c[LAYOUT_ACCT_KEY] == key0 && c[LAYOUT_ACCT_TOKEN] == token &&
         c[LAYOUT_ACCT_CREDIT] == credit && c[LAYOUT_ACCT_DEBIT] == debit;
}

/* The state update on a 4 entry history, word by word. */
static void apply_rows(void) {
  uint64_t *gs = gs_new();
  uint64_t *params = calloc((size_t)LAYOUT_PARAMS_WORDS, sizeof *params);
  uint64_t *e = calloc((size_t)LAYOUT_ENTRY_WORDS, sizeof *e);
  uint64_t *p;
  int ok;
  if (params == NULL || e == NULL) { fputs("barterdtool: out of memory\n", stderr); exit(2); }
  p = e + 1;
  params[0] = 7u;
  params[LAYOUT_PARAMS_WORDS - 1] = 3u;
  replay_genesis(gs, params);
  ok = gs[LAYOUT_SS_CUR] == 7u && gs[LAYOUT_SS_NEXT] == 7u && gs[LAYOUT_SS_AT] == 0u &&
       gs[LAYOUT_SS_NEXT + LAYOUT_PARAMS_WORDS - 1] == 3u && gs[LAYOUT_ACCTS] == 0u &&
       gs[LAYOUT_SPENT] == 0u;
  row("apply-genesis", ok, "");

  e[0] = (uint64_t)LAYOUT_TAG_DEPOSIT; /* deposit k 11 t 5 x 100 h 1 */
  p[LAYOUT_MOVE_KEY] = 11u; p[LAYOUT_MOVE_TOKEN] = 5u; p[LAYOUT_MOVE_AMOUNT] = 100u; p[LAYOUT_DEPOSIT_H] = 1u;
  ok = replay_entry_height(e) == 1u && replay_apply(gs, e, 0u) == REPLAY_HALT_NONE &&
       gs[LAYOUT_ACCTS] == 1u && cell_is(gs, 0u, 11u, 5u, 100u, 0u) && gs[LAYOUT_SS_CUR] == 7u;
  row("apply-deposit", ok, "");

  memset(e, 0, (size_t)LAYOUT_ENTRY_WORDS * sizeof *e);
  e[0] = (uint64_t)LAYOUT_TAG_AMEND; /* amend to word 0 = 9, last word 6, h 5 */
  p[0] = 9u; p[LAYOUT_PARAMS_WORDS - 1] = 6u; p[LAYOUT_PARAMS_WORDS] = 99u; p[LAYOUT_AMEND_H] = 5u;
  ok = replay_apply(gs, e, 0u) == REPLAY_HALT_NONE && gs[LAYOUT_SS_CUR] == 7u &&
       gs[LAYOUT_SS_NEXT] == 9u && gs[LAYOUT_SS_NEXT + LAYOUT_PARAMS_WORDS - 1] == 6u &&
       gs[LAYOUT_SS_AT] == 5u && gs[LAYOUT_ACCTS] == 1u;
  row("apply-amend", ok, "");

  memset(e, 0, (size_t)LAYOUT_ENTRY_WORDS * sizeof *e);
  e[0] = (uint64_t)LAYOUT_TAG_WITHDRAW; /* withdraw k 11 t 5 x 40 at h 5 = at: no switch */
  p[LAYOUT_MOVE_KEY] = 11u; p[LAYOUT_MOVE_TOKEN] = 5u; p[LAYOUT_MOVE_AMOUNT] = 40u; p[LAYOUT_WITHDRAW_H] = 5u;
  ok = replay_apply(gs, e, 0u) == REPLAY_HALT_NONE && gs[LAYOUT_SS_CUR] == 7u &&
       gs[LAYOUT_ACCTS] == 2u && cell_is(gs, 0u, 11u, 5u, 0u, 40u) && cell_is(gs, 1u, 11u, 5u, 100u, 0u);
  row("apply-withdraw-same-height", ok, "");

  memset(e, 0, (size_t)LAYOUT_ENTRY_WORDS * sizeof *e);
  e[0] = (uint64_t)LAYOUT_TAG_FILL; /* fill at h 6 > at: switch; not paid */
  p[LAYOUT_IT_IN_TOK] = 1u; p[LAYOUT_IT_OUT_TOK] = 2u; p[LAYOUT_IT_AMT_IN] = 30u; p[LAYOUT_IT_NF] = 77u;
  p[LAYOUT_IT_OWNER] = 21u; p[LAYOUT_QT_OUT] = 60u; p[LAYOUT_QT_SOLVER] = 22u; p[LAYOUT_FILL_H] = 6u;
  ok = replay_apply(gs, e, 0u) == REPLAY_HALT_NONE && gs[LAYOUT_SS_CUR] == 9u &&
       gs[LAYOUT_SS_CUR + LAYOUT_PARAMS_WORDS - 1] == 6u && gs[LAYOUT_ACCTS] == 2u &&
       gs[LAYOUT_SPENT] == 0u;
  row("apply-fill-unpaid", ok, "");

  ok = replay_apply(gs, e, 1u) == REPLAY_HALT_NONE && gs[LAYOUT_ACCTS] == 6u &&
       cell_is(gs, 0u, 21u, 2u, 60u, 0u) && cell_is(gs, 1u, 22u, 2u, 0u, 60u) &&
       cell_is(gs, 2u, 22u, 1u, 30u, 0u) && cell_is(gs, 3u, 21u, 1u, 0u, 30u) &&
       cell_is(gs, 4u, 11u, 5u, 0u, 40u) && cell_is(gs, 5u, 11u, 5u, 100u, 0u) &&
       gs[LAYOUT_SPENT] == 1u && gs[LAYOUT_SPENT + 1] == 77u && gs[LAYOUT_SS_AT] == 5u;
  row("apply-fill-paid", ok, "");

  /* Bound: no write when a list is full. */
  gs[LAYOUT_ACCTS] = (uint64_t)LAYOUT_BOOK_CAP - 3u;
  ok = replay_apply(gs, e, 1u) == REPLAY_HALT_BOUND &&
       gs[LAYOUT_ACCTS] == (uint64_t)LAYOUT_BOOK_CAP - 3u && gs[LAYOUT_SPENT] == 1u &&
       cell_is(gs, 0u, 21u, 2u, 60u, 0u) && gs_guard_ok(gs);
  row("bound-accts-fill", ok, "");
  gs[LAYOUT_ACCTS] = 6u;
  gs[LAYOUT_SPENT] = (uint64_t)LAYOUT_BOOK_CAP;
  ok = replay_apply(gs, e, 1u) == REPLAY_HALT_BOUND && gs[LAYOUT_ACCTS] == 6u &&
       gs[LAYOUT_SPENT] == (uint64_t)LAYOUT_BOOK_CAP && gs[LAYOUT_SPENT + 1] == 77u && gs_guard_ok(gs);
  row("bound-spent", ok, "");
  gs[LAYOUT_SPENT] = (uint64_t)LAYOUT_BOOK_CAP - 1u;
  gs[LAYOUT_ACCTS] = (uint64_t)LAYOUT_BOOK_CAP - 4u;
  ok = replay_apply(gs, e, 1u) == REPLAY_HALT_NONE && gs[LAYOUT_ACCTS] == (uint64_t)LAYOUT_BOOK_CAP &&
       gs[LAYOUT_SPENT] == (uint64_t)LAYOUT_BOOK_CAP && gs_guard_ok(gs);
  row("bound-full-ok", ok, "");
  e[0] = (uint64_t)LAYOUT_TAG_DEPOSIT;
  ok = replay_apply(gs, e, 0u) == REPLAY_HALT_BOUND && gs[LAYOUT_ACCTS] == (uint64_t)LAYOUT_BOOK_CAP &&
       gs_guard_ok(gs);
  row("bound-accts-deposit", ok, "");
  gs[LAYOUT_ACCTS] = UINT64_MAX;
  ok = replay_apply(gs, e, 0u) == REPLAY_HALT_BOUND && gs_guard_ok(gs);
  row("bound-accts-count-max", ok, "");
  free(e);
  free(params);
  free(gs);
}

static void rule_rows(void) {
  ReplayEnd e;
  char note[128];
  size_t i;
  int rc;
  rule_row("accept", STUB_HONEST, "amend 2973:4\n", REPLAY_RC_ACCEPT, REPLAY_HALT_NONE, 0, 2u);
  rule_row("xcheck-next", STUB_NEXT_WRONG, "", REPLAY_RC_HALT, REPLAY_HALT_XCHECK, 0, 0u);
  rule_row("xcheck-paid-two", STUB_PAID_TWO, "", REPLAY_RC_HALT, REPLAY_HALT_XCHECK, 0, 0u);
  rule_row("xcheck-paid-deposit", STUB_PAID_ONE, "", REPLAY_RC_HALT, REPLAY_HALT_XCHECK, 0, 0u);
  rule_row("status-1", STUB_STATUS1, "", REPLAY_RC_HALT, REPLAY_HALT_BOUND, 0, 0u);
  rule_row("status-2", STUB_STATUS2, "", REPLAY_RC_REJECT, REPLAY_HALT_NONE, 0, 0u);
  rule_row("status-7", STUB_STATUS7, "", REPLAY_RC_HALT, REPLAY_HALT_STATUS, 0, 0u);
  rule_row("step-halt", STUB_HALT_TEXT, "", REPLAY_RC_HALT, REPLAY_HALT_STEP, 0, 0u);
  rule_row("reason-range", STUB_REASON_RANGE, "", REPLAY_RC_HALT, REPLAY_HALT_XCHECK, 0, 0u);
  rule_row("genesis-reject", STUB_GENESIS_REJECT, "", REPLAY_RC_HALT, REPLAY_HALT_REJECT, 1, 0u);

  lg_reset();
  lg(LOG_HEAD "genesis\n");
  for (i = 0u; i < (size_t)LAYOUT_BOOK_CAP + 1u; i++) lg("deposit 17:1\n");
  rc = run_log(STUB_HONEST, &e);
  snprintf(note, sizeof note, "rc %d halt %s steps %llu", rc, replay_halt_str(e.halt),
           (unsigned long long)e.steps);
  row("bound-accts", rc == REPLAY_RC_HALT && e.halt == REPLAY_HALT_BOUND &&
                     e.steps == (uint64_t)LAYOUT_BOOK_CAP, note);

  lg_reset();
  lg(LOG_HEAD "genesis\n");
  for (i = 0u; i < (size_t)LAYOUT_BOOK_CAP / 4u; i++) lg("fill 9:3\n");
  rc = run_log(STUB_HONEST, &e);
  snprintf(note, sizeof note, "rc %d accts %llu spent %llu", rc, (unsigned long long)e.accts,
           (unsigned long long)e.spent);
  row("fill-book-full", rc == REPLAY_RC_ACCEPT && e.accts == (uint64_t)LAYOUT_BOOK_CAP &&
                        e.spent == (uint64_t)LAYOUT_BOOK_CAP / 4u, note);
  apply_rows();
}

/* ---- barterd log -------------------------------------------------------- */

static void log_row(const char *name, LogErr want, unsigned long want_line) {
  ReplayEnd e;
  char note[128];
  int rc = run_log(STUB_HONEST, &e);
  snprintf(note, sizeof note, "rc %d %s line %lu", rc, log_err_str(e.log_err), e.log_line);
  row(name, rc == REPLAY_RC_HALT && e.halt == REPLAY_HALT_LOG && e.log_err == want &&
            e.log_line == want_line, note);
}

static void log_text_row(const char *name, const char *text, LogErr want, unsigned long want_line) {
  lg_reset();
  lg(text);
  log_row(name, want, want_line);
}

static void log_rows(void) {
  ReplayEnd e;
  size_t i;
  int rc;
  lg_reset();
  lg(LOG_HEAD "genesis 0:1,0x2 2310:3\ndeposit 0:0x10,17 16:5 17:18446744073709551615 18:0xffffffffffffffff\nfill\n");
  rc = run_log(STUB_HONEST, &e);
  row("log-good", rc == REPLAY_RC_ACCEPT && e.steps == 2u && e.head == 0u && e.accts == 5u, "");

  log_text_row("log-empty", "", LOG_ERR_HEADER, 0ul);
  log_text_row("log-no-header", "genesis\n", LOG_ERR_HEADER, 1ul);
  log_text_row("log-bad-version", "barter-log 2 " LAYOUT_ABI_LINE "\ngenesis\n", LOG_ERR_HEADER, 1ul);
  log_text_row("log-bad-abi", "barter-log 1 " LAYOUT_ABI_LINE "0\ngenesis\n", LOG_ERR_ABI, 1ul);
  log_text_row("log-no-genesis", LOG_HEAD "deposit\n", LOG_ERR_NO_GENESIS, 2ul);
  log_text_row("log-header-only", LOG_HEAD, LOG_ERR_NO_GENESIS, 1ul);
  log_text_row("log-two-genesis", LOG_HEAD "genesis\ngenesis\n", LOG_ERR_GENESIS_DUP, 3ul);
  log_text_row("log-unknown-record", LOG_HEAD "genesis\nburn 0:1\n", LOG_ERR_RECORD, 3ul);
  log_text_row("log-empty-line", LOG_HEAD "genesis\n\n", LOG_ERR_RECORD, 3ul);
  log_text_row("log-overlap", LOG_HEAD "genesis\ndeposit 0:1,2 1:3\n", LOG_ERR_OVERLAP, 3ul);
  log_text_row("log-offset-range", LOG_HEAD "genesis\ndeposit 6452:1\n", LOG_ERR_RANGE, 3ul);
  log_text_row("log-run-range", LOG_HEAD "genesis\ndeposit 6451:1,2\n", LOG_ERR_RANGE, 3ul);
  log_text_row("log-genesis-range", LOG_HEAD "genesis 2311:1\n", LOG_ERR_RANGE, 2ul);
  log_text_row("log-no-last-lf", LOG_HEAD "genesis\ndeposit 17:1", LOG_ERR_NO_LF, 3ul);
  log_text_row("log-cr", LOG_HEAD "genesis\r\n", LOG_ERR_CR, 2ul);
  log_text_row("log-bad-word", LOG_HEAD "genesis\ndeposit 0:1,x\n", LOG_ERR_WORD, 3ul);
  log_text_row("log-word-above-u64", LOG_HEAD "genesis\ndeposit 0:18446744073709551616\n", LOG_ERR_WORD, 3ul);
  log_text_row("log-empty-word", LOG_HEAD "genesis\ndeposit 0:1,\n", LOG_ERR_WORD, 3ul);
  log_text_row("log-no-colon", LOG_HEAD "genesis\ndeposit 17\n", LOG_ERR_GROUP, 3ul);
  log_text_row("log-last-space", LOG_HEAD "genesis\ndeposit 17:1 \n", LOG_ERR_GROUP, 3ul);
  log_text_row("log-two-spaces", LOG_HEAD "genesis\ndeposit  17:1\n", LOG_ERR_GROUP, 3ul);

  lg_reset();
  lg(LOG_HEAD "genesis\ndeposit 0:1");
  lg_bytes("\0", 1u);
  lg("\n");
  log_row("log-nul", LOG_ERR_NUL, 3ul);

  lg_reset();
  lg(LOG_HEAD "genesis\ndeposit 0:");
  for (i = 0u; i < (size_t)LOG_LINE_MAX; i++) lg("0");
  lg("\n");
  log_row("log-long-line", LOG_ERR_LINE_LONG, 3ul);
}

/* ---- barterd json report ------------------------------------------------ */

#define J_HEAD "{\"schema\":\"barter-t5-replay-v1\",\"abi\":\"" LAYOUT_ABI_LINE "\","
#define J_LIVE ",\"liveness\":{\"guaranteed_output\":false,\"aborted_run\":\"liveness_loss\",\"safety\":\"kept\",\"item\":\"OI-12\"},"

typedef struct {
  uint64_t calls;
  uint64_t reject_call;
  uint64_t reject_reason;
  uint64_t halt_call;
  const char *halt_msg;
  uint64_t bound_call;
  uint64_t xcheck_call;
  uint64_t unpaid_call;
} JsonStub;

static const char *json_stub_step(void *ctx, const uint64_t *gs, const uint64_t *entry,
                                  ReplayStep *res) {
  JsonStub *s = ctx;
  s->calls++;
  res->status = 0u;
  res->out[0] = replay_entry_height(entry) > gs[LAYOUT_SS_AT] ? 1u : 0u;
  res->out[1] = entry[0] == (uint64_t)LAYOUT_TAG_FILL ? 1u : 0u;
  if (s->unpaid_call == s->calls) res->out[1] = 0u;
  if (s->halt_call == s->calls) return s->halt_msg;
  if (s->bound_call == s->calls) { res->status = 1u; return NULL; }
  if (s->xcheck_call == s->calls) { res->out[0] ^= 1u; return NULL; }
  if (s->reject_call == s->calls) {
    res->status = 2u;
    res->out[0] = s->reject_reason;
    return NULL;
  }
  return NULL;
}

static int read_stream_all(FILE *f, char *buf, size_t cap, size_t *n_out) {
  size_t n;
  if (fflush(f) != 0 || fseek(f, 0L, SEEK_SET) != 0) return 0;
  n = fread(buf, 1u, cap - 1u, f);
  if (ferror(f) || fgetc(f) != EOF) return 0;
  buf[n] = '\0';
  *n_out = n;
  return 1;
}

static void json_row(const char *name, const char *log_text, const JsonStub *cfg,
                     int want_rc, const char *want_json) {
  FILE *f = tmpfile();
  ReplayOpts opts;
  ReplayRec rec;
  ReplayEnd end;
  JsonStub st = *cfg;
  char got[4096], note[256];
  size_t got_len = 0u, want_len = strlen(want_json);
  int rc, w_ok, r_ok, ok;
  if (f == NULL) { row(name, 0, "tmpfile failed"); return; }
  memset(&opts, 0, sizeof opts);
  replay_rec_init(&rec);
  opts.rec = &rec;
  rc = replay_run((const unsigned char *)log_text, strlen(log_text), json_stub_step, &st, &opts, f, &end);
  w_ok = report_write_json(f, &end, &rec);
  replay_rec_free(&rec);
  r_ok = w_ok && read_stream_all(f, got, sizeof got, &got_len);
  fclose(f);
  ok = r_ok && rc == want_rc && got_len == want_len && memcmp(got, want_json, want_len) == 0;
  if (!ok) {
    size_t pos = 0u;
    while (pos < got_len && pos < want_len && got[pos] == want_json[pos]) pos++;
    snprintf(note, sizeof note, "rc %d/%d w %d r %d len %lu/%lu diff@%lu",
             rc, want_rc, w_ok, r_ok, (unsigned long)got_len, (unsigned long)want_len,
             (unsigned long)pos);
  } else {
    note[0] = '\0';
  }
  row(name, ok, note);
}

static int text_match(const char *log_text, const JsonStub *cfg, int want_rc, const char *want_text) {
  FILE *f = tmpfile();
  JsonStub st = *cfg;
  char got[1024];
  size_t got_len = 0u, want_len = strlen(want_text);
  int rc, r_ok;
  if (f == NULL) return 0;
  rc = replay_run((const unsigned char *)log_text, strlen(log_text), json_stub_step, &st, NULL, f, NULL);
  r_ok = read_stream_all(f, got, sizeof got, &got_len);
  fclose(f);
  return r_ok && rc == want_rc && got_len == want_len && memcmp(got, want_text, want_len) == 0;
}

static void json_rows(void) {
  JsonStub cfg;

  memset(&cfg, 0, sizeof cfg);
  json_row("json_accept",
           LOG_HEAD "genesis 2308:1,5,20\ndeposit 18:0\nwithdraw 679:1\namend 2308:1,5,20 2973:3\n",
           &cfg, REPLAY_RC_ACCEPT,
           J_HEAD "\"verdict\":\"accept\",\"exit\":0,\"reason\":null,\"halt\":null,"
           "\"stopped_stage\":null,\"stopped_step\":null,\"stopped_height\":null,"
           "\"entries_processed\":3,\"head\":\"3\","
           "\"swap\":{\"fills\":0,\"paid\":0,\"deposits\":1,\"withdraws\":1,\"accts\":\"2\",\"spent\":\"0\"},"
           "\"governance\":{\"amends\":1,\"at\":\"3\",\"cur\":[\"1\",\"5\",\"20\"],\"next\":[\"1\",\"5\",\"20\"]}"
           J_LIVE "\"verdicts\":["
           "{\"step\":1,\"height\":\"0\",\"kind\":\"deposit\",\"verdict\":\"accept\",\"next\":\"0\",\"paid\":\"0\",\"reason\":null},"
           "{\"step\":2,\"height\":\"1\",\"kind\":\"withdraw\",\"verdict\":\"accept\",\"next\":\"1\",\"paid\":\"0\",\"reason\":null},"
           "{\"step\":3,\"height\":\"3\",\"kind\":\"amend\",\"verdict\":\"accept\",\"next\":\"1\",\"paid\":\"0\",\"reason\":null}]}\n");

  memset(&cfg, 0, sizeof cfg);
  json_row("json_accept_fill",
           LOG_HEAD "genesis 2308:1,1,1\ndeposit 18:0\ndeposit 18:0\nfill 728:2\n",
           &cfg, REPLAY_RC_ACCEPT,
           J_HEAD "\"verdict\":\"accept\",\"exit\":0,\"reason\":null,\"halt\":null,"
           "\"stopped_stage\":null,\"stopped_step\":null,\"stopped_height\":null,"
           "\"entries_processed\":3,\"head\":\"2\","
           "\"swap\":{\"fills\":1,\"paid\":1,\"deposits\":2,\"withdraws\":0,\"accts\":\"6\",\"spent\":\"1\"},"
           "\"governance\":{\"amends\":0,\"at\":\"0\",\"cur\":[\"1\",\"1\",\"1\"],\"next\":[\"1\",\"1\",\"1\"]}"
           J_LIVE "\"verdicts\":["
           "{\"step\":1,\"height\":\"0\",\"kind\":\"deposit\",\"verdict\":\"accept\",\"next\":\"0\",\"paid\":\"0\",\"reason\":null},"
           "{\"step\":2,\"height\":\"0\",\"kind\":\"deposit\",\"verdict\":\"accept\",\"next\":\"0\",\"paid\":\"0\",\"reason\":null},"
           "{\"step\":3,\"height\":\"2\",\"kind\":\"fill\",\"verdict\":\"accept\",\"next\":\"1\",\"paid\":\"1\",\"reason\":null}]}\n");

  memset(&cfg, 0, sizeof cfg);
  cfg.reject_call = 4u;
  cfg.reject_reason = 6u;
  json_row("json_reject",
           LOG_HEAD "genesis 2308:1,5,20\ndeposit 18:0\namend 2308:1,5,20 2973:3\nwithdraw 679:4\n",
           &cfg, REPLAY_RC_REJECT,
           J_HEAD "\"verdict\":\"reject\",\"exit\":1,\"reason\":\"badCert\",\"halt\":null,"
           "\"stopped_stage\":\"entry\",\"stopped_step\":3,\"stopped_height\":\"4\","
           "\"entries_processed\":2,\"head\":null,"
           "\"swap\":{\"fills\":0,\"paid\":0,\"deposits\":1,\"withdraws\":0,\"accts\":null,\"spent\":null},"
           "\"governance\":{\"amends\":1,\"at\":null,\"cur\":null,\"next\":null}"
           J_LIVE "\"verdicts\":["
           "{\"step\":1,\"height\":\"0\",\"kind\":\"deposit\",\"verdict\":\"accept\",\"next\":\"0\",\"paid\":\"0\",\"reason\":null},"
           "{\"step\":2,\"height\":\"3\",\"kind\":\"amend\",\"verdict\":\"accept\",\"next\":\"1\",\"paid\":\"0\",\"reason\":null},"
           "{\"step\":3,\"height\":\"4\",\"kind\":\"withdraw\",\"verdict\":\"reject\",\"next\":null,\"paid\":null,\"reason\":\"badCert\"}]}\n");

  memset(&cfg, 0, sizeof cfg);
  cfg.reject_call = 5u;
  cfg.reject_reason = 3u;
  json_row("json_reject_state_null",
           LOG_HEAD "genesis 2308:1,1,1\ndeposit 18:0\ndeposit 18:0\nfill 728:2\nfill 728:2\n",
           &cfg, REPLAY_RC_REJECT,
           J_HEAD "\"verdict\":\"reject\",\"exit\":1,\"reason\":\"reused\",\"halt\":null,"
           "\"stopped_stage\":\"entry\",\"stopped_step\":4,\"stopped_height\":\"2\","
           "\"entries_processed\":3,\"head\":null,"
           "\"swap\":{\"fills\":1,\"paid\":1,\"deposits\":2,\"withdraws\":0,\"accts\":null,\"spent\":null},"
           "\"governance\":{\"amends\":0,\"at\":null,\"cur\":null,\"next\":null}"
           J_LIVE "\"verdicts\":["
           "{\"step\":1,\"height\":\"0\",\"kind\":\"deposit\",\"verdict\":\"accept\",\"next\":\"0\",\"paid\":\"0\",\"reason\":null},"
           "{\"step\":2,\"height\":\"0\",\"kind\":\"deposit\",\"verdict\":\"accept\",\"next\":\"0\",\"paid\":\"0\",\"reason\":null},"
           "{\"step\":3,\"height\":\"2\",\"kind\":\"fill\",\"verdict\":\"accept\",\"next\":\"1\",\"paid\":\"1\",\"reason\":null},"
           "{\"step\":4,\"height\":\"2\",\"kind\":\"fill\",\"verdict\":\"reject\",\"next\":null,\"paid\":null,\"reason\":\"reused\"}]}\n");

  memset(&cfg, 0, sizeof cfg);
  cfg.unpaid_call = 2u;
  json_row("json_fill_unpaid",
           LOG_HEAD "genesis 2308:1,2,3\nfill 728:1\nfill 728:2\n",
           &cfg, REPLAY_RC_ACCEPT,
           J_HEAD "\"verdict\":\"accept\",\"exit\":0,\"reason\":null,\"halt\":null,"
           "\"stopped_stage\":null,\"stopped_step\":null,\"stopped_height\":null,"
           "\"entries_processed\":2,\"head\":\"2\","
           "\"swap\":{\"fills\":2,\"paid\":1,\"deposits\":0,\"withdraws\":0,\"accts\":\"4\",\"spent\":\"1\"},"
           "\"governance\":{\"amends\":0,\"at\":\"0\",\"cur\":[\"1\",\"2\",\"3\"],\"next\":[\"1\",\"2\",\"3\"]}"
           J_LIVE "\"verdicts\":["
           "{\"step\":1,\"height\":\"1\",\"kind\":\"fill\",\"verdict\":\"accept\",\"next\":\"1\",\"paid\":\"0\",\"reason\":null},"
           "{\"step\":2,\"height\":\"2\",\"kind\":\"fill\",\"verdict\":\"accept\",\"next\":\"1\",\"paid\":\"1\",\"reason\":null}]}\n");

  memset(&cfg, 0, sizeof cfg);
  json_row("json_prices_next",
           LOG_HEAD "genesis 2308:1,2,3\namend 2308:10,20,30 2973:5\n",
           &cfg, REPLAY_RC_ACCEPT,
           J_HEAD "\"verdict\":\"accept\",\"exit\":0,\"reason\":null,\"halt\":null,"
           "\"stopped_stage\":null,\"stopped_step\":null,\"stopped_height\":null,"
           "\"entries_processed\":1,\"head\":\"5\","
           "\"swap\":{\"fills\":0,\"paid\":0,\"deposits\":0,\"withdraws\":0,\"accts\":\"0\",\"spent\":\"0\"},"
           "\"governance\":{\"amends\":1,\"at\":\"5\",\"cur\":[\"1\",\"2\",\"3\"],\"next\":[\"10\",\"20\",\"30\"]}"
           J_LIVE "\"verdicts\":["
           "{\"step\":1,\"height\":\"5\",\"kind\":\"amend\",\"verdict\":\"accept\",\"next\":\"1\",\"paid\":\"0\",\"reason\":null}]}\n");

  memset(&cfg, 0, sizeof cfg);
  json_row("json_u64_max",
           LOG_HEAD "genesis 2308:18446744073709551615,18446744073709551614,9007199254740993\n"
           "deposit 18:18446744073709551615\n",
           &cfg, REPLAY_RC_ACCEPT,
           J_HEAD "\"verdict\":\"accept\",\"exit\":0,\"reason\":null,\"halt\":null,"
           "\"stopped_stage\":null,\"stopped_step\":null,\"stopped_height\":null,"
           "\"entries_processed\":1,\"head\":\"18446744073709551615\","
           "\"swap\":{\"fills\":0,\"paid\":0,\"deposits\":1,\"withdraws\":0,\"accts\":\"1\",\"spent\":\"0\"},"
           "\"governance\":{\"amends\":0,\"at\":\"0\","
           "\"cur\":[\"18446744073709551615\",\"18446744073709551614\",\"9007199254740993\"],"
           "\"next\":[\"18446744073709551615\",\"18446744073709551614\",\"9007199254740993\"]}"
           J_LIVE "\"verdicts\":["
           "{\"step\":1,\"height\":\"18446744073709551615\",\"kind\":\"deposit\",\"verdict\":\"accept\","
           "\"next\":\"1\",\"paid\":\"0\",\"reason\":null}]}\n");

  memset(&cfg, 0, sizeof cfg);
  cfg.xcheck_call = 3u;
  json_row("json_halt_xcheck",
           LOG_HEAD "genesis\ndeposit 18:0\ndeposit 18:1\n",
           &cfg, REPLAY_RC_HALT,
           J_HEAD "\"verdict\":\"halt\",\"exit\":3,\"reason\":null,"
           "\"halt\":{\"cause\":\"xcheck\",\"text\":null,\"log_error\":null,\"log_line\":null},"
           "\"stopped_stage\":\"entry\",\"stopped_step\":2,\"stopped_height\":\"1\","
           "\"entries_processed\":1,\"head\":null,"
           "\"swap\":{\"fills\":0,\"paid\":0,\"deposits\":1,\"withdraws\":0,\"accts\":null,\"spent\":null},"
           "\"governance\":{\"amends\":0,\"at\":null,\"cur\":null,\"next\":null}"
           J_LIVE "\"verdicts\":["
           "{\"step\":1,\"height\":\"0\",\"kind\":\"deposit\",\"verdict\":\"accept\",\"next\":\"0\",\"paid\":\"0\",\"reason\":null}]}\n");

  memset(&cfg, 0, sizeof cfg);
  cfg.bound_call = 2u;
  json_row("json_halt_bound",
           LOG_HEAD "genesis\ndeposit 18:7\n",
           &cfg, REPLAY_RC_HALT,
           J_HEAD "\"verdict\":\"halt\",\"exit\":3,\"reason\":null,"
           "\"halt\":{\"cause\":\"bound\",\"text\":null,\"log_error\":null,\"log_line\":null},"
           "\"stopped_stage\":\"entry\",\"stopped_step\":1,\"stopped_height\":\"7\","
           "\"entries_processed\":0,\"head\":null,"
           "\"swap\":{\"fills\":0,\"paid\":0,\"deposits\":0,\"withdraws\":0,\"accts\":null,\"spent\":null},"
           "\"governance\":{\"amends\":0,\"at\":null,\"cur\":null,\"next\":null}"
           J_LIVE "\"verdicts\":[]}\n");

  memset(&cfg, 0, sizeof cfg);
  cfg.halt_call = 1u;
  cfg.halt_msg = "limit steps";
  json_row("json_halt_step",
           LOG_HEAD "genesis 2308:1,5,20\ndeposit 18:0\n",
           &cfg, REPLAY_RC_HALT,
           J_HEAD "\"verdict\":\"halt\",\"exit\":3,\"reason\":null,"
           "\"halt\":{\"cause\":\"step\",\"text\":\"limit steps\",\"log_error\":null,\"log_line\":null},"
           "\"stopped_stage\":\"genesis\",\"stopped_step\":null,\"stopped_height\":null,"
           "\"entries_processed\":0,\"head\":null,"
           "\"swap\":{\"fills\":0,\"paid\":0,\"deposits\":0,\"withdraws\":0,\"accts\":null,\"spent\":null},"
           "\"governance\":{\"amends\":0,\"at\":null,\"cur\":null,\"next\":null}"
           J_LIVE "\"verdicts\":[]}\n");

  memset(&cfg, 0, sizeof cfg);
  cfg.halt_call = 2u;
  cfg.halt_msg = "limit steps";
  json_row("json_halt_exit",
           LOG_HEAD "genesis\ndeposit 18:2\n",
           &cfg, REPLAY_RC_HALT,
           J_HEAD "\"verdict\":\"halt\",\"exit\":3,\"reason\":null,"
           "\"halt\":{\"cause\":\"step\",\"text\":\"limit steps\",\"log_error\":null,\"log_line\":null},"
           "\"stopped_stage\":\"entry\",\"stopped_step\":1,\"stopped_height\":\"2\","
           "\"entries_processed\":0,\"head\":null,"
           "\"swap\":{\"fills\":0,\"paid\":0,\"deposits\":0,\"withdraws\":0,\"accts\":null,\"spent\":null},"
           "\"governance\":{\"amends\":0,\"at\":null,\"cur\":null,\"next\":null}"
           J_LIVE "\"verdicts\":[]}\n");

  memset(&cfg, 0, sizeof cfg);
  cfg.reject_call = 1u;
  cfg.reject_reason = 1u;
  json_row("json_genesis_reject",
           LOG_HEAD "genesis\ndeposit 18:0\n",
           &cfg, REPLAY_RC_HALT,
           J_HEAD "\"verdict\":\"halt\",\"exit\":3,\"reason\":\"badShare\","
           "\"halt\":{\"cause\":\"reject\",\"text\":null,\"log_error\":null,\"log_line\":null},"
           "\"stopped_stage\":\"genesis\",\"stopped_step\":null,\"stopped_height\":null,"
           "\"entries_processed\":0,\"head\":null,"
           "\"swap\":{\"fills\":0,\"paid\":0,\"deposits\":0,\"withdraws\":0,\"accts\":null,\"spent\":null},"
           "\"governance\":{\"amends\":0,\"at\":null,\"cur\":null,\"next\":null}"
           J_LIVE "\"verdicts\":[]}\n");

  memset(&cfg, 0, sizeof cfg);
  json_row("json_log_halt",
           LOG_HEAD "genesis\ndeposit 18:0\ndeposit 17:1",
           &cfg, REPLAY_RC_HALT,
           J_HEAD "\"verdict\":\"halt\",\"exit\":3,\"reason\":null,"
           "\"halt\":{\"cause\":\"log\",\"text\":null,\"log_error\":\"no_lf\",\"log_line\":4},"
           "\"stopped_stage\":\"log\",\"stopped_step\":null,\"stopped_height\":null,"
           "\"entries_processed\":1,\"head\":null,"
           "\"swap\":{\"fills\":0,\"paid\":0,\"deposits\":1,\"withdraws\":0,\"accts\":null,\"spent\":null},"
           "\"governance\":{\"amends\":0,\"at\":null,\"cur\":null,\"next\":null}"
           J_LIVE "\"verdicts\":["
           "{\"step\":1,\"height\":\"0\",\"kind\":\"deposit\",\"verdict\":\"accept\",\"next\":\"0\",\"paid\":\"0\",\"reason\":null}]}\n");

  memset(&cfg, 0, sizeof cfg);
  cfg.halt_call = 2u;
  cfg.halt_msg = "a\"b\\c\b\f\n\r\t\x01\x1f";
  json_row("json_escape",
           LOG_HEAD "genesis\ndeposit 18:0\n",
           &cfg, REPLAY_RC_HALT,
           J_HEAD "\"verdict\":\"halt\",\"exit\":3,\"reason\":null,"
           "\"halt\":{\"cause\":\"step\",\"text\":\"a\\\"b\\\\c\\b\\f\\n\\r\\t\\u0001\\u001f\","
           "\"log_error\":null,\"log_line\":null},"
           "\"stopped_stage\":\"entry\",\"stopped_step\":1,\"stopped_height\":\"0\","
           "\"entries_processed\":0,\"head\":null,"
           "\"swap\":{\"fills\":0,\"paid\":0,\"deposits\":0,\"withdraws\":0,\"accts\":null,\"spent\":null},"
           "\"governance\":{\"amends\":0,\"at\":null,\"cur\":null,\"next\":null}"
           J_LIVE "\"verdicts\":[]}\n");

  {
    int ok1, ok2, ok3;
    memset(&cfg, 0, sizeof cfg);
    ok1 = text_match(LOG_HEAD "genesis 2308:1,5,20\ndeposit 18:0\nwithdraw 679:1\namend 2308:1,5,20 2973:3\n",
                     &cfg, REPLAY_RC_ACCEPT,
                     "step 1 h 0 deposit accept next 0 paid 0\n"
                     "step 2 h 1 withdraw accept next 1 paid 0\n"
                     "step 3 h 3 amend accept next 1 paid 0\n"
                     "head 3 at 3 accts 2 spent 0\n");
    cfg.reject_call = 3u;
    cfg.reject_reason = 6u;
    ok2 = text_match(LOG_HEAD "genesis\ndeposit 18:0\nwithdraw 679:4\n",
                     &cfg, REPLAY_RC_REJECT,
                     "step 1 h 0 deposit accept next 0 paid 0\n"
                     "step 2 h 4 withdraw reject badCert\n");
    memset(&cfg, 0, sizeof cfg);
    cfg.halt_call = 1u;
    cfg.halt_msg = "limit steps";
    ok3 = text_match(LOG_HEAD "genesis\ndeposit 18:0\n",
                     &cfg, REPLAY_RC_HALT,
                     "halt genesis limit steps\n");
    row("text_unchanged", ok1 && ok2 && ok3, "");
  }
}

int main(void) {
  sink = fopen("/dev/null", "w");
  if (sink == NULL) sink = stderr;
  bad_module_rows();
  rule_rows();
  log_rows();
  json_rows();
  printf("barterdtool: %u pass, %u fail\n", n_pass, n_fail);
  return n_fail == 0u ? 0 : 1;
}
