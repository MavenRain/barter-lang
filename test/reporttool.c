/* Golden, grammar and parity rows for the T5 JSON reports.
 * Mode R (BARTERD MODULE.wasm FIXTURE_DIR): runs `barterd replay --json` for
 * each `row LOG RC` line of FIXTURE_DIR/expect.txt. A golden row compares the
 * exit status and the stdout bytes with FIXTURE_DIR/json/LOG.json. A grammar
 * row reads the record with the strict JSON reader of this file and checks
 * the key sequence and the value types. A parity row makes the text mode
 * lines again from the record and compares them with the text mode stdout.
 * Mode S (LANGC JSON_DIR): runs `langc [--kit] report PROG` for each
 * `PROG MODE STATUS FILE` line of JSON_DIR/report-expect.txt. A golden row
 * compares the exit status and the stdout bytes with JSON_DIR/FILE. A grammar
 * row checks the static record with the strict JSON reader.
 * Prints one line for each row and a summary line; exits 0 when all pass. */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

enum {
  OUT_CAP = 65536,
  J_NODE_CAP = 4096,
  J_TEXT_CAP = 65536,
  J_DEPTH_CAP = 16,
  LOG_CAP = 64,
  NAME_CAP = 128,
  PATH_CAP = 1024
};

static unsigned n_pass, n_fail;

static void row(const char *name, int ok, const char *note) {
  printf("%s %s%s%s\n", ok ? "ok" : "FAIL", name, note[0] != '\0' ? ": " : "", note);
  if (ok) n_pass++;
  else n_fail++;
}

/* A NULL note is a pass. */
static void row_note(const char *name, const char *note) {
  row(name, note == NULL, note == NULL ? "" : note);
}

static unsigned char *read_file_bytes(const char *path, size_t *len_out) {
  FILE *f = fopen(path, "rb");
  unsigned char *buf = NULL;
  size_t len = 0u, cap = 0u, got;
  if (f == NULL) return NULL;
  for (;;) {
    if (len == cap) {
      size_t nc = cap == 0u ? 4096u : cap * 2u;
      unsigned char *nb;
      if (cap > SIZE_MAX / 2u) { free(buf); fclose(f); return NULL; }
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

/* Runs argv with no shell. Captures stdout unless stdout_fd is provided.
 * Returns 0 when the run did not exit or the stdout is too large. */
static int run_capture(char *const argv[], char *out, size_t cap, size_t *len_out,
                       int *rc_out, int stdout_fd) {
  int pfd[2];
  pid_t pid;
  size_t len = 0u;
  int st = 0;
  if (pipe(pfd) != 0) return 0;
  pid = fork();
  if (pid < 0) {
    close(pfd[0]);
    close(pfd[1]);
    return 0;
  }
  if (pid == 0) {
    int dn = open("/dev/null", O_WRONLY);
    if (dup2(stdout_fd >= 0 ? stdout_fd : pfd[1], STDOUT_FILENO) < 0) _exit(127);
    if (dn >= 0) { dup2(dn, STDERR_FILENO); close(dn); }
    close(pfd[0]);
    close(pfd[1]);
    execv(argv[0], argv);
    _exit(127);
  }
  close(pfd[1]);
  while (len < cap) {
    ssize_t r = read(pfd[0], out + len, cap - len);
    if (r < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (r == 0) break;
    len += (size_t)r;
  }
  close(pfd[0]);
  while (waitpid(pid, &st, 0) < 0) {
    if (errno != EINTR) return 0;
  }
  if (!WIFEXITED(st) || len >= cap) return 0;
  *len_out = len;
  *rc_out = WEXITSTATUS(st);
  return 1;
}

/* Runs `barterd replay [--json] [O1] [O2] MODULE LOG`. */
static int run_replay(char *barterd, int json, char *o1, char *o2, char *mod, char *log_path,
                      char *out, size_t cap, size_t *len_out, int *rc_out) {
  char sub[] = "replay", flag[] = "--json";
  char *av[8];
  int k = 0;
  av[k++] = barterd;
  av[k++] = sub;
  if (json) av[k++] = flag;
  if (o1 != NULL) av[k++] = o1;
  if (o2 != NULL) av[k++] = o2;
  av[k++] = mod;
  av[k++] = log_path;
  av[k] = NULL;
  return run_capture(av, out, cap, len_out, rc_out, -1);
}

/* Runs `langc [--kit] report PROG`. */
static int run_report_prog(char *langc, int kit, char *prog, char *out, size_t cap,
                           size_t *len_out, int *rc_out) {
  char c_kit[] = "--kit", c_rep[] = "report";
  char *av[5];
  int k = 0;
  av[k++] = langc;
  if (kit) av[k++] = c_kit;
  av[k++] = c_rep;
  av[k++] = prog;
  av[k] = NULL;
  return run_capture(av, out, cap, len_out, rc_out, -1);
}

static int path_join(char *out, size_t cap, const char *a, const char *b, const char *c,
                     const char *d) {
  int n = snprintf(out, cap, "%s%s%s%s", a, b, c, d);
  return n > 0 && (size_t)n < cap;
}

/* ---- Strict JSON reader (RFC 8259) --------------------------------------
 * The reader skips no white space: a space, a tab, a CR or an LF outside a
 * string is an error. An object with two members of one name is an error. A
 * string holds ASCII only: a \u escape must give a code from 1 to 127. One
 * record is in the pools at a time. */

typedef enum { J_NULL, J_FALSE, J_TRUE, J_NUM, J_STR, J_ARR, J_OBJ } JKind;

typedef struct JNode {
  JKind kind;
  const char *key;      /* The member name in an object, else NULL. */
  const char *text;     /* J_NUM: the number text. J_STR: the decoded bytes. */
  size_t len;           /* The byte count of text. */
  struct JNode *child;  /* The first item of an array or an object. */
  struct JNode *next;   /* The next item of the same parent. */
} JNode;

typedef struct {
  const char *s;
  size_t len, pos;
  const char *err;
  unsigned depth;
  size_t n_nodes, n_text;
} JParse;

static JNode j_nodes[J_NODE_CAP];
static char j_text[J_TEXT_CAP];

static JNode *j_value(JParse *p);

static JNode *j_fail(JParse *p, const char *msg) {
  if (p->err == NULL) p->err = msg;
  return NULL;
}

static JNode *j_new(JParse *p, JKind kind) {
  JNode *n;
  if (p->n_nodes >= (size_t)J_NODE_CAP) return j_fail(p, "too many values");
  n = &j_nodes[p->n_nodes++];
  n->kind = kind;
  n->key = NULL;
  n->text = NULL;
  n->len = 0u;
  n->child = NULL;
  n->next = NULL;
  return n;
}

static int j_peek(const JParse *p) {
  return p->pos < p->len ? (int)(unsigned char)p->s[p->pos] : -1;
}

static int j_digit(int c) { return c >= '0' && c <= '9'; }

static int j_hex(int c) {
  if (j_digit(c)) return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static int j_put(JParse *p, int c) {
  if (p->n_text >= (size_t)J_TEXT_CAP) { j_fail(p, "text too large"); return 0; }
  j_text[p->n_text++] = (char)c;
  return 1;
}

/* Reads the escape after a backslash. Returns the byte, or -1. */
static int j_escape(JParse *p) {
  int e = j_peek(p), k, v = 0;
  p->pos++;
  switch (e) {
    case '"': return '"';
    case '\\': return '\\';
    case '/': return '/';
    case 'b': return '\b';
    case 'f': return '\f';
    case 'n': return '\n';
    case 'r': return '\r';
    case 't': return '\t';
    case 'u':
      for (k = 0; k < 4; k++) {
        int d = j_hex(j_peek(p));
        if (d < 0) return -1;
        v = v * 16 + d;
        p->pos++;
      }
      return v >= 1 && v <= 127 ? v : -1;
    default: return -1;
  }
}

/* Reads a string. The decoded bytes go to the text pool with a NUL. */
static const char *j_string(JParse *p, size_t *len_out) {
  size_t start = p->n_text;
  if (j_peek(p) != '"') { j_fail(p, "string expected"); return NULL; }
  p->pos++;
  for (;;) {
    int c = j_peek(p);
    if (c < 0x20 || c > 0x7f) { j_fail(p, "bad byte in a string"); return NULL; }
    p->pos++;
    if (c == '"') break;
    if (c == '\\') c = j_escape(p);
    if (c < 0) { j_fail(p, "bad escape"); return NULL; }
    if (!j_put(p, c)) return NULL;
  }
  if (!j_put(p, '\0')) return NULL;
  *len_out = p->n_text - 1u - start;
  return j_text + start;
}

static JNode *j_number(JParse *p) {
  size_t start = p->pos, i;
  JNode *n;
  if (j_peek(p) == '-') p->pos++;
  if (!j_digit(j_peek(p))) return j_fail(p, "bad number");
  if (j_peek(p) == '0') p->pos++;
  else while (j_digit(j_peek(p))) p->pos++;
  if (j_peek(p) == '.') {
    p->pos++;
    if (!j_digit(j_peek(p))) return j_fail(p, "bad number");
    while (j_digit(j_peek(p))) p->pos++;
  }
  if (j_peek(p) == 'e' || j_peek(p) == 'E') {
    p->pos++;
    if (j_peek(p) == '+' || j_peek(p) == '-') p->pos++;
    if (!j_digit(j_peek(p))) return j_fail(p, "bad number");
    while (j_digit(j_peek(p))) p->pos++;
  }
  n = j_new(p, J_NUM);
  if (n == NULL) return NULL;
  n->text = j_text + p->n_text;
  n->len = p->pos - start;
  for (i = start; i < p->pos; i++) {
    if (!j_put(p, p->s[i])) return NULL;
  }
  if (!j_put(p, '\0')) return NULL;
  return n;
}

static JNode *j_word(JParse *p, const char *word, JKind kind) {
  size_t n = strlen(word);
  if (p->len - p->pos < n || memcmp(p->s + p->pos, word, n) != 0) return j_fail(p, "bad literal");
  p->pos += n;
  return j_new(p, kind);
}

/* Reads an array or an object. The position is at the open bracket. */
static JNode *j_items(JParse *p, JKind kind) {
  int close_c = kind == J_OBJ ? '}' : ']';
  JNode *box = j_new(p, kind), *last = NULL;
  if (box == NULL) return NULL;
  p->pos++;
  if (j_peek(p) == close_c) { p->pos++; return box; }
  if (++p->depth > (unsigned)J_DEPTH_CAP) return j_fail(p, "too deep");
  for (;;) {
    const char *key = NULL;
    JNode *item, *m;
    if (kind == J_OBJ) {
      size_t klen = 0u;
      key = j_string(p, &klen);
      if (key == NULL) return NULL;
      for (m = box->child; m != NULL; m = m->next) {
        if (strcmp(m->key, key) == 0) return j_fail(p, "duplicate key");
      }
      if (j_peek(p) != ':') return j_fail(p, "colon expected");
      p->pos++;
    }
    item = j_value(p);
    if (item == NULL) return NULL;
    item->key = key;
    if (last == NULL) box->child = item;
    else last->next = item;
    last = item;
    if (j_peek(p) == close_c) break;
    if (j_peek(p) != ',') return j_fail(p, "comma or close bracket expected");
    p->pos++;
  }
  p->pos++;
  p->depth--;
  return box;
}

static JNode *j_text_node(JParse *p) {
  size_t len = 0u;
  const char *s = j_string(p, &len);
  JNode *n;
  if (s == NULL) return NULL;
  n = j_new(p, J_STR);
  if (n == NULL) return NULL;
  n->text = s;
  n->len = len;
  return n;
}

static JNode *j_value(JParse *p) {
  int c = j_peek(p);
  if (c == '{') return j_items(p, J_OBJ);
  if (c == '[') return j_items(p, J_ARR);
  if (c == '"') return j_text_node(p);
  if (c == 't') return j_word(p, "true", J_TRUE);
  if (c == 'f') return j_word(p, "false", J_FALSE);
  if (c == 'n') return j_word(p, "null", J_NULL);
  if (c == '-' || j_digit(c)) return j_number(p);
  if (c == ' ' || c == '\t' || c == '\r' || c == '\n') return j_fail(p, "white space outside a string");
  return j_fail(p, "value expected");
}

/* Reads one record: one JSON value, then one LF, then the end. */
static const JNode *j_parse_line(const char *s, size_t len, const char **err) {
  JParse p;
  const JNode *root;
  p.s = s;
  p.len = len;
  p.pos = 0u;
  p.err = NULL;
  p.depth = 0u;
  p.n_nodes = 0u;
  p.n_text = 0u;
  root = j_value(&p);
  if (root != NULL && !(p.pos + 1u == len && s[p.pos] == '\n')) {
    root = NULL;
    p.err = "one value and one LF at the end expected";
  }
  *err = p.err;
  return root;
}

/* ---- The record of schema barter-t5-replay-v1 --------------------------- */

static const char *const top_keys[15] = {
  "schema", "abi", "verdict", "exit", "reason", "halt", "stopped_stage", "stopped_step",
  "stopped_height", "entries_processed", "head", "swap", "governance", "liveness", "verdicts"
};
static const char *const halt_keys[4] = {"cause", "text", "log_error", "log_line"};
static const char *const swap_keys[6] = {"fills", "paid", "deposits", "withdraws", "accts", "spent"};
static const char *const gov_keys[4] = {"amends", "at", "cur", "next"};
static const char *const live_keys[4] = {"guaranteed_output", "aborted_run", "safety", "item"};
static const char *const row_keys[7] = {"step", "height", "kind", "verdict", "next", "paid", "reason"};
static const char *const kind_names[4] = {"fill", "amend", "deposit", "withdraw"};

/* The item i of an array or an object, or NULL. */
static const JNode *at(const JNode *box, size_t i) {
  const JNode *m = box->child;
  while (m != NULL && i > 0u) {
    m = m->next;
    i--;
  }
  return m;
}

/* The members of obj are the names of keys, in the same sequence. */
static int keys_are(const JNode *obj, const char *const *keys, size_t n) {
  const JNode *m;
  size_t i = 0u;
  if (obj == NULL || obj->kind != J_OBJ) return 0;
  for (m = obj->child; m != NULL; m = m->next) {
    if (i >= n || strcmp(m->key, keys[i]) != 0) return 0;
    i++;
  }
  return i == n;
}

/* A decimal u64: digits only, no sign, no zero at the start of 2 digits. */
static int dec_u64(const char *s, size_t len, uint64_t *out) {
  uint64_t v = 0u;
  size_t i;
  if (len == 0u || len > 20u || (len > 1u && s[0] == '0')) return 0;
  for (i = 0u; i < len; i++) {
    uint64_t d;
    if (s[i] < '0' || s[i] > '9') return 0;
    d = (uint64_t)(s[i] - '0');
    if (v > (UINT64_MAX - d) / 10u) return 0;
    v = v * 10u + d;
  }
  *out = v;
  return 1;
}

static int is_null(const JNode *n) { return n != NULL && n->kind == J_NULL; }

static int is_text(const JNode *n) { return n != NULL && n->kind == J_STR && n->len > 0u; }

static int text_is(const JNode *n, const char *s) {
  return n != NULL && n->kind == J_STR && strcmp(n->text, s) == 0;
}

/* A host count: a JSON number that is a decimal u64. */
static int is_count(const JNode *n, uint64_t *v) {
  return n != NULL && n->kind == J_NUM && dec_u64(n->text, n->len, v);
}

/* A guest word: a JSON string that is a decimal u64. */
static int is_word(const JNode *n) {
  uint64_t v = 0u;
  return n != NULL && n->kind == J_STR && dec_u64(n->text, n->len, &v);
}

static int word_or_null(const JNode *n, int set) { return set ? is_word(n) : is_null(n); }

static int prices_or_null(const JNode *n, int set) {
  if (!set) return is_null(n);
  return n != NULL && n->kind == J_ARR && at(n, 3u) == NULL && is_word(at(n, 0u)) &&
         is_word(at(n, 1u)) && is_word(at(n, 2u));
}

/* Checks the keys, the value types and the agreement of the parts of the
 * record. rc is the exit status of the run. Returns NULL, or the bad part. */
static const char *check_record(const JNode *r, int rc) {
  const JNode *n, *halt, *swap, *gov, *live, *vrow, *last = NULL;
  uint64_t v = 0u, k = 0u, stop_step = 0u, n_ok = 0u, n_paid = 0u;
  uint64_t by_kind[4] = {0u, 0u, 0u, 0u};
  int accept, reject, is_halt, stop, last_reject;
  size_t j;

  if (!keys_are(r, top_keys, 15u)) return "top-level keys";
  if (!text_is(at(r, 0u), "barter-t5-replay-v1")) return "schema";
  if (!is_text(at(r, 1u))) return "abi";
  accept = text_is(at(r, 2u), "accept");
  reject = text_is(at(r, 2u), "reject");
  is_halt = text_is(at(r, 2u), "halt");
  if (!accept && !reject && !is_halt) return "verdict";
  if (!is_count(at(r, 3u), &v) || v != (accept ? 0u : (reject ? 1u : 3u))) return "exit";
  if (rc < 0 || v != (uint64_t)rc) return "exit and the exit status";
  n = at(r, 4u);
  if (accept && !is_null(n)) return "reason";
  if (reject && !is_text(n)) return "reason";
  if (is_halt && !is_null(n) && !is_text(n)) return "reason";

  halt = at(r, 5u);
  if (!is_halt && !is_null(halt)) return "halt";
  if (is_halt && !keys_are(halt, halt_keys, 4u)) return "halt keys";
  if (is_halt && !is_text(at(halt, 0u))) return "halt cause";
  if (is_halt && !is_null(at(halt, 1u)) && !is_text(at(halt, 1u))) return "halt text";
  if (is_halt && is_null(at(halt, 2u)) != is_null(at(halt, 3u))) return "halt log_error and log_line";
  if (is_halt && !is_null(at(halt, 2u)) && !(is_text(at(halt, 2u)) && is_count(at(halt, 3u), &v))) {
    return "halt log_error and log_line";
  }

  n = at(r, 6u);
  stop = !is_null(at(r, 7u));
  if (accept && !is_null(n)) return "stopped_stage";
  if (reject && !text_is(n, "entry")) return "stopped_stage";
  if (is_halt && !text_is(n, "genesis") && !text_is(n, "entry") && !text_is(n, "log") &&
      !text_is(n, "memory")) {
    return "stopped_stage";
  }
  if (stop == is_null(at(r, 8u))) return "stopped_step and stopped_height";
  if (stop && !(text_is(n, "entry") && is_count(at(r, 7u), &stop_step) && is_word(at(r, 8u)))) {
    return "stopped_step and stopped_height";
  }
  if (reject && !stop) return "stopped_step and stopped_height";
  if (!word_or_null(at(r, 10u), accept)) return "head";

  if (at(r, 14u)->kind != J_ARR) return "verdicts";
  for (vrow = at(r, 14u)->child; vrow != NULL; vrow = vrow->next) {
    int ok_row;
    k++;
    if (last != NULL && text_is(at(last, 3u), "reject")) return "a row after a reject row";
    if (!keys_are(vrow, row_keys, 7u)) return "verdicts row keys";
    if (!is_count(at(vrow, 0u), &v) || v != k) return "verdicts step";
    if (!is_word(at(vrow, 1u))) return "verdicts height";
    if (!is_text(at(vrow, 2u))) return "verdicts kind";
    ok_row = text_is(at(vrow, 3u), "accept");
    if (!ok_row && !text_is(at(vrow, 3u), "reject")) return "verdicts verdict";
    if (ok_row && !(is_word(at(vrow, 4u)) && is_word(at(vrow, 5u)) && is_null(at(vrow, 6u)))) {
      return "accept row values";
    }
    if (!ok_row && !(is_null(at(vrow, 4u)) && is_null(at(vrow, 5u)) && is_text(at(vrow, 6u)))) {
      return "reject row values";
    }
    n_ok += ok_row ? 1u : 0u;
    for (j = 0u; j < 4u; j++) {
      by_kind[j] += ok_row && text_is(at(vrow, 2u), kind_names[j]) ? 1u : 0u;
    }
    n_paid += ok_row && text_is(at(vrow, 2u), "fill") && text_is(at(vrow, 5u), "1") ? 1u : 0u;
    last = vrow;
  }
  last_reject = last != NULL && text_is(at(last, 3u), "reject");
  if (reject != last_reject) return "the reject row";
  if (reject && (k != stop_step || strcmp(at(last, 1u)->text, at(r, 8u)->text) != 0 ||
                 strcmp(at(last, 6u)->text, at(r, 4u)->text) != 0)) {
    return "the reject row";
  }
  if (!is_count(at(r, 9u), &v) || v != n_ok) return "entries_processed";

  swap = at(r, 11u);
  if (!keys_are(swap, swap_keys, 6u)) return "swap keys";
  if (!is_count(at(swap, 0u), &v) || v != by_kind[0]) return "swap fills";
  if (!is_count(at(swap, 1u), &v) || v != n_paid) return "swap paid";
  if (!is_count(at(swap, 2u), &v) || v != by_kind[2]) return "swap deposits";
  if (!is_count(at(swap, 3u), &v) || v != by_kind[3]) return "swap withdraws";
  if (!word_or_null(at(swap, 4u), accept) || !word_or_null(at(swap, 5u), accept)) {
    return "swap image facts";
  }
  gov = at(r, 12u);
  if (!keys_are(gov, gov_keys, 4u)) return "governance keys";
  if (!is_count(at(gov, 0u), &v) || v != by_kind[1]) return "governance amends";
  if (!word_or_null(at(gov, 1u), accept)) return "governance at";
  if (!prices_or_null(at(gov, 2u), accept) || !prices_or_null(at(gov, 3u), accept)) {
    return "governance prices";
  }
  live = at(r, 13u);
  if (!keys_are(live, live_keys, 4u)) return "liveness keys";
  if (at(live, 0u)->kind != J_FALSE || !text_is(at(live, 1u), "liveness_loss") ||
      !text_is(at(live, 2u), "kept") || !text_is(at(live, 3u), "OI-12")) {
    return "liveness values";
  }
  return NULL;
}

/* Makes the text mode lines again from a checked record: one `step` line for
 * each row and the `head` line on an accept. Returns the byte count. Returns
 * 0 for a halt record (no text form here) and for a text that is too large. */
static size_t record_text(const JNode *r, char *out, size_t cap) {
  const JNode *vrow, *swap = at(r, 11u), *gov = at(r, 12u);
  size_t len = 0u;
  int n;
  if (text_is(at(r, 2u), "halt")) return 0u;
  for (vrow = at(r, 14u)->child; vrow != NULL; vrow = vrow->next) {
    if (text_is(at(vrow, 3u), "accept")) {
      n = snprintf(out + len, cap - len, "step %s h %s %s accept next %s paid %s\n",
                   at(vrow, 0u)->text, at(vrow, 1u)->text, at(vrow, 2u)->text,
                   at(vrow, 4u)->text, at(vrow, 5u)->text);
    } else {
      n = snprintf(out + len, cap - len, "step %s h %s %s reject %s\n", at(vrow, 0u)->text,
                   at(vrow, 1u)->text, at(vrow, 2u)->text, at(vrow, 6u)->text);
    }
    if (n < 0 || (size_t)n >= cap - len) return 0u;
    len += (size_t)n;
  }
  if (text_is(at(r, 2u), "accept")) {
    n = snprintf(out + len, cap - len, "head %s at %s accts %s spent %s\n", at(r, 10u)->text,
                 at(gov, 1u)->text, at(swap, 4u)->text, at(swap, 5u)->text);
    if (n < 0 || (size_t)n >= cap - len) return 0u;
    len += (size_t)n;
  }
  return len;
}

/* ---- Mode R -------------------------------------------------------------- */

static const char *golden_note(int ran, int rc, int want_rc, const char *got, size_t got_len,
                               const char *gold_path, char *note, size_t cap) {
  size_t gold_len = 0u, i = 0u;
  unsigned char *gold;
  if (!ran) return "fork/exec failed";
  gold = read_file_bytes(gold_path, &gold_len);
  if (gold == NULL) return "no golden file";
  while (i < got_len && i < gold_len && (unsigned char)got[i] == gold[i]) i++;
  free(gold);
  if (rc == want_rc && got_len == gold_len && i == got_len) return NULL;
  snprintf(note, cap, "exit %d want %d, %lu bytes want %lu, first bad byte %lu", rc, want_rc,
           (unsigned long)got_len, (unsigned long)gold_len, (unsigned long)i);
  return note;
}

/* Runs `barterd replay --json [O1 O2] MODULE LOG` and gives the golden row
 * and the grammar row of NAME. Returns the checked record, or NULL. */
static const JNode *json_rows(const char *name, char *barterd, char *o1, char *o2, char *mod,
                              char *log_path, const char *gold_path, int want_rc, char *got,
                              size_t cap) {
  char rname[NAME_CAP + 16], note[160];
  size_t got_len = 0u;
  int rc = -1;
  const char *why = "fork/exec failed";
  const JNode *rec = NULL;
  int ran = run_replay(barterd, 1, o1, o2, mod, log_path, got, cap, &got_len, &rc);
  snprintf(rname, sizeof rname, "golden %s", name);
  row_note(rname, golden_note(ran, rc, want_rc, got, got_len, gold_path, note, sizeof note));
  if (ran) rec = j_parse_line(got, got_len, &why);
  if (rec != NULL) why = check_record(rec, rc);
  snprintf(rname, sizeof rname, "grammar %s", name);
  row_note(rname, why);
  return why == NULL ? rec : NULL;
}

static const char *parity_note(const JNode *rec, char *barterd, char *mod, char *log_path,
                               int want_rc) {
  static char text[OUT_CAP], made[OUT_CAP];
  size_t text_len = 0u, made_len;
  int rc = -1;
  if (rec == NULL) return "no checked record";
  made_len = record_text(rec, made, sizeof made);
  if (made_len == 0u) return "the record has no text form";
  if (!run_replay(barterd, 0, NULL, NULL, mod, log_path, text, sizeof text, &text_len, &rc)) {
    return "fork/exec failed";
  }
  if (rc != want_rc) return "the exit status of the text mode is not the expected status";
  if (text_len != made_len || memcmp(text, made, made_len) != 0) return "the text lines differ";
  return NULL;
}

/* A usage or IO error with --json: exit 2 and an empty stdout. */
static void empty_row(const char *name, char *barterd, char *o1, char *o2, char *mod,
                      char *log_path, char *got, size_t cap) {
  char note[96];
  size_t len = 0u;
  int rc = -1, ok;
  if (!run_replay(barterd, 1, o1, o2, mod, log_path, got, cap, &len, &rc)) {
    row(name, 0, "fork/exec failed");
    return;
  }
  ok = rc == 2 && len == 0u;
  snprintf(note, sizeof note, "exit %d want 2, %lu stdout bytes want 0", rc, (unsigned long)len);
  row(name, ok, ok ? "" : note);
}

/* Reads the `row LOG RC` lines of DIR/expect.txt. Returns the row count. */
static int read_rows(const char *dir, char logs[][NAME_CAP], int *want_rc) {
  char path[PATH_CAP], line[512];
  FILE *f;
  int n = 0;
  if (!path_join(path, sizeof path, dir, "/expect.txt", "", "")) return -1;
  f = fopen(path, "r");
  if (f == NULL) return -1;
  while (fgets(line, sizeof line, f) != NULL) {
    if (strncmp(line, "row ", 4u) != 0) continue;
    if (n >= LOG_CAP || sscanf(line, "row %127s %d", logs[n], &want_rc[n]) != 2) {
      fclose(f);
      return -1;
    }
    n++;
  }
  fclose(f);
  return n;
}

static void replay_write_error(char *barterd, char *mod, char *log_path) {
  char replay[] = "replay", flag[] = "--json";
  char *av[] = {barterd, replay, flag, mod, log_path, NULL};
  char out[1], note[48];
  size_t len = 0u;
  int rc = -1;
  int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
  int ran = fd >= 0 && run_capture(av, out, sizeof out, &len, &rc, fd);
  if (fd >= 0) close(fd);
  if (!ran) {
    row("io_unwritable_stdout", 0, "cannot run with read-only stdout");
    return;
  }
  snprintf(note, sizeof note, "exit %d want 3", rc);
  row("io_unwritable_stdout", rc == 3, rc == 3 ? "" : note);
}

static void run_mode_r(char *barterd, char *mod, const char *dir) {
  static char logs[LOG_CAP][NAME_CAP];
  static char got[OUT_CAP];
  int want_rc[LOG_CAP];
  char log_path[PATH_CAP], gold_path[PATH_CAP], rname[NAME_CAP + 16];
  char o_limit[] = "--limit", o_steps[] = "1000", o_dump[] = "--dump", o_range[] = "0:1";
  int n = read_rows(dir, logs, want_rc), i;
  if (n <= 0) {
    row("expect rows", 0, "cannot read the rows of expect.txt");
    return;
  }
  for (i = 0; i < n; i++) {
    const JNode *rec;
    if (!path_join(log_path, sizeof log_path, dir, "/", logs[i], "") ||
        !path_join(gold_path, sizeof gold_path, dir, "/json/", logs[i], ".json")) {
      row(logs[i], 0, "path too long");
      continue;
    }
    rec = json_rows(logs[i], barterd, NULL, NULL, mod, log_path, gold_path, want_rc[i], got,
                    sizeof got);
    snprintf(rname, sizeof rname, "parity %s", logs[i]);
    row_note(rname, parity_note(rec, barterd, mod, log_path, want_rc[i]));
  }
  /* 1000 steps do not complete the genesis step: a halt record, exit 3. */
  if (!path_join(log_path, sizeof log_path, dir, "/replayRow.log", "", "") ||
      !path_join(gold_path, sizeof gold_path, dir, "/json/limit.json", "", "")) {
    row("limit", 0, "path too long");
    return;
  }
  json_rows("limit", barterd, o_limit, o_steps, mod, log_path, gold_path, 3, got, sizeof got);
  empty_row("usage_json_dump", barterd, o_dump, o_range, mod, log_path, got, sizeof got);
  replay_write_error(barterd, mod, log_path);
  if (!path_join(log_path, sizeof log_path, dir, "/no-such-file.log", "", "")) {
    row("io_missing_log", 0, "path too long");
    return;
  }
  empty_row("io_missing_log", barterd, NULL, NULL, mod, log_path, got, sizeof got);
}

/* ---- The record of schema barter-t5-static-v1 --------------------------- */

static const char *const s_top_keys[10] = {
  "schema", "mode", "ok", "diagnostics", "progress", "laws", "swap", "governance", "liveness",
  "entries"
};
static const char *const s_diag_keys[8] = {
  "code", "kernel", "file", "line", "col", "def", "message", "hint"
};
static const char *const s_prog_keys[4] = {"parsed", "typed", "laws_discharged", "laws_total"};
static const char *const s_laws_keys[6] = {
  "domain_law_defs", "groups", "unclassified", "buckets", "program_discharged", "program_total"
};
static const char *const s_group_keys[5] = {"enc", "verdict", "swap", "nullifier", "governance"};
static const char *const s_bucket_keys[4] = {"discharged", "assumed", "at_target", "external"};
static const char *const s_swap_keys[4] = {"reasons", "entry_kinds", "book_cap", "program_defs"};
static const char *const s_gov_keys[2] = {"price_count", "program_defs"};
static const char *const s_live_keys[5] = {
  "guaranteed_output", "aborted_run", "safety", "item", "protocol"
};

static const char *check_static_diag(const JNode *d) {
  uint64_t v = 0u;
  if (!keys_are(d, s_diag_keys, 8u)) return "diagnostic keys";
  if (!is_text(at(d, 0u))) return "diagnostic code";
  if (!is_null(at(d, 1u)) && !is_text(at(d, 1u))) return "diagnostic kernel";
  if (!is_text(at(d, 2u))) return "diagnostic file";
  if (!is_null(at(d, 3u)) && (!is_count(at(d, 3u), &v) || v == 0u)) return "diagnostic line";
  if (!is_null(at(d, 4u)) && (!is_count(at(d, 4u), &v) || v == 0u)) return "diagnostic col";
  if (!is_null(at(d, 5u)) && !is_text(at(d, 5u))) return "diagnostic def";
  if (!is_text(at(d, 6u))) return "diagnostic message";
  if (!is_null(at(d, 7u)) && !is_text(at(d, 7u))) return "diagnostic hint";
  return NULL;
}

static const char *check_static_record(const JNode *r, int rc, const char *want_mode) {
  const JNode *n, *diags, *prog, *laws, *grp, *bkt, *swap, *gov, *live, *ents, *item;
  uint64_t parsed = 0u, typed = 0u, p_dis = 0u, p_tot = 0u;
  uint64_t dom_defs = 0u, g_sum = 0u, unclass = 0u, l_dis = 0u, l_tot = 0u;
  uint64_t b0 = 0u, b1 = 0u, b2 = 0u, b3 = 0u;
  uint64_t bcap = 0u, s_defs = 0u, pcnt = 0u, g_defs = 0u;
  size_t r_cnt = 0u, k_cnt = 0u, i;

  if (!keys_are(r, s_top_keys, 10u)) return "top-level keys";
  if (!text_is(at(r, 0u), "barter-t5-static-v1")) return "schema";
  if (!text_is(at(r, 1u), want_mode)) return "mode";
  n = at(r, 2u);
  if (rc == 0) {
    if (n->kind != J_TRUE) return "ok";
  } else if (rc == 1) {
    if (n->kind != J_FALSE) return "ok";
  } else {
    return "exit";
  }

  diags = at(r, 3u);
  if (diags->kind != J_ARR) return "diagnostics";
  if (rc == 0 && diags->child != NULL) return "diagnostics non-empty";
  if (rc == 1 && diags->child == NULL) return "diagnostics empty";
  for (item = diags->child; item != NULL; item = item->next) {
    const char *why = check_static_diag(item);
    if (why != NULL) return why;
  }

  prog = at(r, 4u);
  if (!keys_are(prog, s_prog_keys, 4u)) return "progress keys";
  if (!is_count(at(prog, 0u), &parsed) || !is_count(at(prog, 1u), &typed) ||
      !is_count(at(prog, 2u), &p_dis) || !is_count(at(prog, 3u), &p_tot)) {
    return "progress counts";
  }
  if (typed > parsed || p_dis > p_tot) return "progress order";
  if (rc == 0 && (typed != parsed || p_dis != p_tot)) return "progress ok";

  laws = at(r, 5u);
  if (!keys_are(laws, s_laws_keys, 6u)) return "laws keys";
  if (!is_count(at(laws, 0u), &dom_defs)) return "domain_law_defs";
  grp = at(laws, 1u);
  if (!keys_are(grp, s_group_keys, 5u)) return "laws groups keys";
  for (i = 0u; i < 5u; i++) {
    uint64_t gv = 0u;
    if (!is_count(at(grp, i), &gv)) return "laws groups counts";
    g_sum += gv;
  }
  if (!is_count(at(laws, 2u), &unclass)) return "laws unclassified";
  if (g_sum + unclass != dom_defs) return "laws sum";
  bkt = at(laws, 3u);
  if (!keys_are(bkt, s_bucket_keys, 4u)) return "laws buckets keys";
  if (!is_count(at(bkt, 0u), &b0) || !is_count(at(bkt, 1u), &b1) ||
      !is_count(at(bkt, 2u), &b2) || !is_count(at(bkt, 3u), &b3)) {
    return "laws buckets counts";
  }
  if (b0 != 8u || b1 != 7u || b2 != 1u || b3 != 2u) return "laws buckets values";
  if (!is_count(at(laws, 4u), &l_dis) || !is_count(at(laws, 5u), &l_tot) ||
      l_dis != p_dis || l_tot != p_tot) {
    return "laws program counts";
  }

  swap = at(r, 6u);
  if (!keys_are(swap, s_swap_keys, 4u)) return "swap keys";
  n = at(swap, 0u);
  if (n->kind != J_ARR) return "swap reasons";
  for (item = n->child; item != NULL; item = item->next) {
    if (!is_text(item)) return "swap reasons";
    r_cnt++;
  }
  if (dom_defs > 0u && r_cnt != 10u) return "swap reasons";
  n = at(swap, 1u);
  if (n->kind != J_ARR) return "swap entry_kinds";
  for (item = n->child; item != NULL; item = item->next) {
    if (!is_text(item)) return "swap entry_kinds";
    k_cnt++;
  }
  if (dom_defs > 0u && k_cnt != 4u) return "swap entry_kinds";
  if (!is_count(at(swap, 2u), &bcap) || (dom_defs > 0u && bcap == 0u)) return "swap book_cap";
  if (!is_count(at(swap, 3u), &s_defs)) return "swap program_defs";

  gov = at(r, 7u);
  if (!keys_are(gov, s_gov_keys, 2u)) return "governance keys";
  if (!is_count(at(gov, 0u), &pcnt) || (dom_defs > 0u && pcnt != 3u)) {
    return "governance price_count";
  }
  if (!is_count(at(gov, 1u), &g_defs)) return "governance program_defs";
  if (s_defs + g_defs > typed) return "program_defs sum";

  live = at(r, 8u);
  if (!keys_are(live, s_live_keys, 5u)) return "liveness keys";
  if (at(live, 0u)->kind != J_FALSE || !text_is(at(live, 1u), "liveness_loss") ||
      !text_is(at(live, 2u), "kept") || !text_is(at(live, 3u), "OI-12") ||
      !text_is(at(live, 4u), "WRK")) {
    return "liveness values";
  }

  ents = at(r, 9u);
  if (ents->kind != J_ARR) return "entries";
  if (rc == 1 && ents->child != NULL) return "entries on refusal";
  for (item = ents->child; item != NULL; item = item->next) {
    if (!is_text(item)) return "entries";
  }
  return NULL;
}

/* ---- Mode S -------------------------------------------------------------- */

/* Reads `PROG MODE STATUS FILE` lines of DIR/report-expect.txt. */
static int read_static_rows(const char *dir, char progs[][PATH_CAP], char modes[][16],
                            int *want_rc, char files[][NAME_CAP]) {
  char path[PATH_CAP], line[1024];
  FILE *f;
  int n = 0;
  if (!path_join(path, sizeof path, dir, "/report-expect.txt", "", "")) return -1;
  f = fopen(path, "r");
  if (f == NULL) return -1;
  while (fgets(line, sizeof line, f) != NULL) {
    if (line[0] == '\n' || line[0] == '\0' || line[0] == '#') continue;
    if (n >= LOG_CAP ||
        sscanf(line, "%1023s %15s %d %127s", progs[n], modes[n], &want_rc[n], files[n]) != 4) {
      fclose(f);
      return -1;
    }
    if ((strcmp(modes[n], "guest") != 0 && strcmp(modes[n], "kit") != 0) ||
        (want_rc[n] != 0 && want_rc[n] != 1)) {
      fclose(f);
      return -1;
    }
    n++;
  }
  fclose(f);
  return n;
}

static void run_mode_s(char *langc, const char *dir) {
  static char progs[LOG_CAP][PATH_CAP];
  static char modes[LOG_CAP][16];
  static char files[LOG_CAP][NAME_CAP];
  static char got[OUT_CAP];
  int want_rc[LOG_CAP];
  char gold_path[PATH_CAP], miss_path[PATH_CAP], rname[NAME_CAP + 16], note[160];
  int n = read_static_rows(dir, progs, modes, want_rc, files), i;
  if (n <= 0) {
    row("report-expect rows", 0, "cannot read the rows of report-expect.txt");
    return;
  }
  for (i = 0; i < n; i++) {
    size_t got_len = 0u;
    int rc = -1, kit = strcmp(modes[i], "kit") == 0, ran;
    const char *why = "fork/exec failed";
    const JNode *rec = NULL;
    if (!path_join(gold_path, sizeof gold_path, dir, "/", files[i], "")) {
      row(files[i], 0, "path too long");
      continue;
    }
    ran = run_report_prog(langc, kit, progs[i], got, sizeof got, &got_len, &rc);
    snprintf(rname, sizeof rname, "golden %s", files[i]);
    row_note(rname, golden_note(ran, rc, want_rc[i], got, got_len, gold_path, note, sizeof note));
    if (ran) rec = j_parse_line(got, got_len, &why);
    if (rec != NULL) why = check_static_record(rec, rc, modes[i]);
    snprintf(rname, sizeof rname, "grammar %s", files[i]);
    row_note(rname, why);
  }
  if (!path_join(miss_path, sizeof miss_path, dir, "/no-such-file.lang", "", "")) {
    row("static_missing_file", 0, "path too long");
    return;
  }
  {
    size_t len = 0u;
    int rc = -1, ok;
    if (!run_report_prog(langc, 0, miss_path, got, sizeof got, &len, &rc)) {
      row("static_missing_file", 0, "fork/exec failed");
      return;
    }
    ok = rc == 2 && len == 0u;
    snprintf(note, sizeof note, "exit %d want 2, %lu stdout bytes want 0", rc, (unsigned long)len);
    row("static_missing_file", ok, ok ? "" : note);
  }
}

int main(int argc, char **argv) {
  if (argc == 4) {
    run_mode_r(argv[1], argv[2], argv[3]);
  } else if (argc == 3) {
    run_mode_s(argv[1], argv[2]);
  } else {
    fputs("usage: reporttool BARTERD MODULE.wasm FIXTURE_DIR\n"
          "       reporttool LANGC JSON_DIR\n", stderr);
    return 2;
  }
  printf("reporttool: %u pass, %u fail\n", n_pass, n_fail);
  return n_fail == 0u ? 0 : 1;
}
