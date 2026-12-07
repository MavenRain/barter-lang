/* Unit and integration rows for barterd price and serve.
 * Mode A (no arguments): tests price.{h,c} with a stub step function in memory
 * and on temporary files.
 * Mode B (BARTERD MODULE.wasm FIXTURE_DIR): tests `barterd price` and live
 * loopback `barterd serve` against a real module and fixture logs.
 * Prints one line for each row and a summary line; exits 0 when all pass. */
#define _POSIX_C_SOURCE 200809L

#include "barterd/layout.h"
#include "barterd/log.h"
#include "barterd/price.h"
#include "barterd/replay.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum {
  TOOL_LOOPBACK = 0x7f000001u,
  MARKER_LIMIT = 9001u,
  MARKER_TRAP = 9002u,
  MARKER_BOUND = 9003u,
  MARKER_STATUS = 9004u,
  MARKER_XCHECK = 9005u
};

static unsigned n_pass, n_fail;

static void row(const char *name, int ok, const char *note) {
  printf("%s %s%s%s\n", ok ? "ok" : "FAIL", name, note[0] != '\0' ? ": " : "", note);
  if (ok) n_pass++;
  else n_fail++;
}

static const char *tmp_dir(void) {
  const char *d = getenv("TMPDIR");
  return (d != NULL && d[0] != '\0') ? d : "/tmp";
}

static int make_temp_file(const char *tag, char *path, size_t cap) {
  int n = snprintf(path, cap, "%s/barter-price-%s-XXXXXX", tmp_dir(), tag);
  if (n <= 0 || (size_t)n >= cap) return -1;
  return mkstemp(path);
}

static int write_all_fd(int fd, const void *buf, size_t len) {
  const unsigned char *p = buf;
  size_t off = 0u;
  while (off < len) {
    ssize_t w = write(fd, p + off, len - off);
    if (w < 0) {
      if (errno == EINTR) continue;
      return 0;
    }
    off += (size_t)w;
  }
  return 1;
}

static int write_file_bytes(const char *path, const void *buf, size_t len, int append) {
  int flags = O_WRONLY | O_CREAT | (append ? O_APPEND : O_TRUNC);
  int fd = open(path, flags, 0600);
  int ok;
  if (fd < 0) return 0;
  ok = write_all_fd(fd, buf, len);
  if (close(fd) != 0) ok = 0;
  return ok;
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

/* ---- Mode A: stub step and in-memory / file checks --------------------- */

typedef struct {
  int reject_genesis;
} StubCtx;

static const char *stub_step(void *ctx, const uint64_t *gs, const uint64_t *entry,
                             ReplayStep *res) {
  StubCtx *c = ctx;
  uint64_t tag = entry[0];
  uint64_t h = replay_entry_height(entry);
  uint64_t at = gs[LAYOUT_SS_AT];
  res->status = 0u;
  res->out[0] = h > at ? 1u : 0u;
  res->out[1] = 0u;
  if (c != NULL && c->reject_genesis) {
    res->status = 2u;
    res->out[0] = 0u;
    return NULL;
  }
  if (tag == LAYOUT_TAG_AMEND) {
    uint64_t pc_low = entry[1 + LAYOUT_PR_PRICES + 0];
    uint64_t pc_exp = entry[1 + LAYOUT_PR_PRICES + 2];
    if (pc_exp > 20u || pc_low == 0u) {
      res->status = 2u;
      res->out[0] = 8u;
      return NULL;
    }
  } else if (tag == LAYOUT_TAG_DEPOSIT) {
    uint64_t amt = entry[1 + LAYOUT_MOVE_AMOUNT];
    if (amt == MARKER_LIMIT) return "limit steps";
    if (amt == MARKER_TRAP) return "unreachable";
    if (amt == MARKER_BOUND) { res->status = 1u; return NULL; }
    if (amt == MARKER_STATUS) { res->status = 7u; return NULL; }
    if (amt == MARKER_XCHECK) { res->out[0] = h > at ? 0u : 1u; return NULL; }
  }
  return NULL;
}

static void check_answer(const char *name, const PriceState *st,
                         const char *want_line, int want_rc) {
  char line[PRICE_LINE_MAX];
  char note[256];
  size_t len = price_answer(st, line, sizeof line);
  int rc = price_exit_code(st);
  int ok = len > 0u && strcmp(line, want_line) == 0 && rc == want_rc;
  if (ok) {
    row(name, 1, "");
  } else {
    snprintf(note, sizeof note, "got rc=%d len=%lu line='%s'", rc,
             (unsigned long)len, len > 0u ? line : "");
    row(name, 0, note);
  }
}

static void feed_str(PriceState *st, const char *s, int final, StubCtx *sc) {
  price_feed(st, (const unsigned char *)s, strlen(s), final, stub_step, sc);
}

static void run_single_halt(const char *name, const char *extra_line,
                            int reject_gen, const char *want_line, int want_rc) {
  PriceState st;
  StubCtx sc;
  char buf[512];
  sc.reject_genesis = reject_gen;
  if (!price_init(&st)) { row(name, 0, "price_init failed"); return; }
  snprintf(buf, sizeof buf, "barter-log 1 %s\ngenesis 2308:1,5,20\n%s",
           LAYOUT_ABI_LINE, extra_line);
  feed_str(&st, buf, 1, &sc);
  check_answer(name, &st, want_line, want_rc);
  price_free(&st);
}

static void run_mode_a(void) {
  PriceState st;
  StubCtx sc;
  char hdr[128], buf[1024], line[PRICE_LINE_MAX], small[16], note[256];
  size_t used, want_used;
  uint64_t frozen_steps, frozen_pos;

  snprintf(hdr, sizeof hdr, "barter-log 1 %s\n", LAYOUT_ABI_LINE);
  sc.reject_genesis = 0;

  /* genesis -> amend -> active sequence */
  if (!price_init(&st)) { row("mem_init", 0, "price_init failed"); return; }
  snprintf(buf, sizeof buf, "%sgenesis 2308:1,5,20\n", hdr);
  feed_str(&st, buf, 0, &sc);
  check_answer("mem_genesis", &st, "price 0 0 1 5 20 1 5 20\n", 0);

  feed_str(&st, "deposit 16:1,5\namend 2308:2,7,19 2973:3\n", 0, &sc);
  check_answer("mem_amend", &st, "price 3 3 1 5 20 2 7 19\n", 0);

  feed_str(&st, "deposit 16:1,5,4\n", 0, &sc);
  check_answer("mem_active", &st, "price 4 3 2 7 19 2 7 19\n", 0);
  price_free(&st);

  /* badPrice (pcExport > 20) latches and freezes steps and pos */
  if (price_init(&st)) {
    snprintf(buf, sizeof buf,
             "%sgenesis 2308:1,5,20\ndeposit 16:1,5\namend 2308:1,5,21 2973:3\n", hdr);
    feed_str(&st, buf, 0, &sc);
    check_answer("mem_badPrice_high", &st, "error badPrice\n", 1);
    frozen_steps = st.steps;
    frozen_pos = st.pos;
    feed_str(&st, "deposit 16:1,5,4\n", 0, &sc);
    {
      size_t alen = price_answer(&st, line, sizeof line);
      int ok = alen > 0u && strcmp(line, "error badPrice\n") == 0 &&
               price_exit_code(&st) == 1 &&
               st.steps == frozen_steps && st.pos == frozen_pos;
      snprintf(note, sizeof note, "steps=%llu/%llu pos=%llu/%llu",
               (unsigned long long)st.steps, (unsigned long long)frozen_steps,
               (unsigned long long)st.pos, (unsigned long long)frozen_pos);
      row("mem_badPrice_latch", ok, ok ? "" : note);
    }
    price_free(&st);
  }

  /* badPrice (pcLow == 0) */
  run_single_halt("mem_badPrice_low", "deposit 16:1,5\namend 2308:0,5,20 2973:3\n",
                  0, "error badPrice\n", 1);

  /* Halt codes: limit, trap, bound, status, xcheck, genesis, log */
  run_single_halt("mem_halt_limit", "deposit 16:1,9001\n", 0, "error limit\n", 3);
  run_single_halt("mem_halt_trap", "deposit 16:1,9002\n", 0, "error trap\n", 3);
  run_single_halt("mem_halt_bound", "deposit 16:1,9003\n", 0, "error bound\n", 3);
  run_single_halt("mem_halt_status", "deposit 16:1,9004\n", 0, "error status\n", 3);
  run_single_halt("mem_halt_xcheck", "deposit 16:1,9005\n", 0, "error xcheck\n", 3);
  run_single_halt("mem_halt_genesis", "", 1, "error genesis\n", 3);
  run_single_halt("mem_halt_log_group", "deposit badgroup\n", 0, "error log\n", 3);

  /* Header only -> error empty (does not latch), then genesis -> price */
  if (price_init(&st)) {
    used = price_feed(&st, (const unsigned char *)hdr, strlen(hdr), 0, stub_step, &sc);
    check_answer("mem_header_only_empty", &st, "error empty\n", 3);
    snprintf(buf, sizeof buf, "%sgenesis 2308:1,5,20\n", hdr);
    if (used == 0u && st.pos == 0u) {
      feed_str(&st, buf, 0, &sc);
      check_answer("mem_empty_then_genesis", &st, "price 0 0 1 5 20 1 5 20\n", 0);
    } else {
      row("mem_empty_then_genesis", 0, "header-only feed moved pos");
    }
    price_free(&st);
  }

  /* Partial line not used when final == 0, then completed */
  if (price_init(&st)) {
    const char *gen = "genesis 2308:1,5,20\n";
    const char *part = "deposit 16:1,";
    const char *full_dep = "deposit 16:1,5,4\n";
    snprintf(buf, sizeof buf, "%s%s%s", hdr, gen, part);
    want_used = strlen(hdr) + strlen(gen);
    used = price_feed(&st, (const unsigned char *)buf, strlen(buf), 0, stub_step, &sc);
    {
      size_t alen = price_answer(&st, line, sizeof line);
      int ok = used == want_used && st.pos == (uint64_t)want_used &&
               alen > 0u && strcmp(line, "price 0 0 1 5 20 1 5 20\n") == 0;
      snprintf(note, sizeof note, "used=%lu want=%lu",
               (unsigned long)used, (unsigned long)want_used);
      row("mem_partial_unconsumed", ok, ok ? "" : note);
    }
    used = price_feed(&st, (const unsigned char *)full_dep, strlen(full_dep), 0, stub_step, &sc);
    {
      size_t alen = price_answer(&st, line, sizeof line);
      int ok = used == strlen(full_dep) && alen > 0u &&
               strcmp(line, "price 4 0 1 5 20 1 5 20\n") == 0;
      row("mem_partial_completed", ok, ok ? "" : line);
    }
    price_free(&st);
  }

  /* final == 1 with no trailing LF -> error log */
  run_single_halt("mem_final_no_lf", "deposit 16:1,5", 0, "error log\n", 3);

  /* unknown record, second genesis, bad ABI */
  run_single_halt("mem_unknown_record", "bogus 0:1\n", 0, "error log\n", 3);
  run_single_halt("mem_second_genesis", "genesis 2308:1,5,20\n", 0, "error log\n", 3);
  if (price_init(&st)) {
    feed_str(&st, "barter-log 1 govStepT1 slot 1 out 2 err 1\ngenesis 2308:1,5,20\n", 1, &sc);
    check_answer("mem_bad_abi", &st, "error log\n", 3);
    price_free(&st);
  }

  /* Partial tail >= LOG_LINE_MAX -> error log */
  if (price_init(&st)) {
    unsigned char *big = malloc(LOG_LINE_MAX);
    if (big == NULL) {
      row("mem_partial_tail_long", 0, "malloc failed");
    } else {
      snprintf(buf, sizeof buf, "%sgenesis 2308:1,5,20\n", hdr);
      feed_str(&st, buf, 0, &sc);
      memset(big, 'a', LOG_LINE_MAX);
      price_feed(&st, big, LOG_LINE_MAX, 0, stub_step, &sc);
      check_answer("mem_partial_tail_long", &st, "error log\n", 3);
      free(big);
    }
    price_free(&st);
  }

  /* A complete rejection before a long partial tail is the first failure. */
  if (price_init(&st)) {
    const char reject[] = "amend 2308:1,5,21 2973:3\n";
    const size_t reject_len = sizeof reject - 1u;
    unsigned char *big = malloc(reject_len + LOG_LINE_MAX);
    if (big == NULL) {
      row("mem_reject_before_long_tail", 0, "malloc failed");
    } else {
      snprintf(buf, sizeof buf, "%sgenesis 2308:1,5,20\n", hdr);
      feed_str(&st, buf, 0, &sc);
      memcpy(big, reject, reject_len);
      memset(big + reject_len, 'a', LOG_LINE_MAX);
      price_feed(&st, big, reject_len + LOG_LINE_MAX, 0, stub_step, &sc);
      check_answer("mem_reject_before_long_tail", &st, "error badPrice\n", 1);
      free(big);
    }
    price_free(&st);
  } else {
    row("mem_reject_before_long_tail", 0, "price_init failed");
  }

  /* u64 max price prints cleanly; cap too small returns 0 */
  if (price_init(&st)) {
    const char *want_max =
        "price 18446744073709551615 0 "
        "18446744073709551615 18446744073709551615 18446744073709551615 "
        "18446744073709551615 18446744073709551615 18446744073709551615\n";
    size_t alen;
    snprintf(buf, sizeof buf,
             "%sgenesis 2308:18446744073709551615,18446744073709551615,18446744073709551615\n"
             "deposit 16:1,5,18446744073709551615\n", hdr);
    feed_str(&st, buf, 1, &sc);
    check_answer("mem_u64_max_price", &st, want_max, 0);
    alen = price_answer(&st, line, sizeof line);
    row("mem_answer_cap_small",
        price_answer(&st, small, sizeof small) == 0u &&
        price_answer(&st, line, alen) == 0u,
        "");
    price_free(&st);
  }

  /* Explicit price_exit_code checks for 0, 1, 2, 3 */
  if (price_init(&st)) {
    int rc0, rc1, rc2, rc3;
    snprintf(buf, sizeof buf, "%sgenesis 2308:1,5,20\n", hdr);
    feed_str(&st, buf, 0, &sc);
    rc0 = price_exit_code(&st);
    st.fail = PRICE_FAIL_REJECT; st.code = "badPrice";
    rc1 = price_exit_code(&st);
    st.fail = PRICE_FAIL_IO; st.code = "io";
    rc2 = price_exit_code(&st);
    st.fail = PRICE_FAIL_HALT; st.code = "limit";
    rc3 = price_exit_code(&st);
    row("mem_exit_codes_0123", rc0 == 0 && rc1 == 1 && rc2 == 2 && rc3 == 3, "");
    price_free(&st);
  }

  /* File rows on mkstemp files */
  {
    char fpath[512];
    int fd = make_temp_file("file", fpath, sizeof fpath);
    if (fd < 0) {
      row("file_setup", 0, "mkstemp failed");
    } else {
      close(fd);
      snprintf(buf, sizeof buf, "%sgenesis 2308:1,5,20\n", hdr);
      write_file_bytes(fpath, buf, strlen(buf), 0);

      /* Append gives new price */
      if (price_init(&st)) {
        price_poll_file(&st, fpath, 0, stub_step, &sc);
        check_answer("file_genesis", &st, "price 0 0 1 5 20 1 5 20\n", 0);
        write_file_bytes(fpath, "deposit 16:1,5\namend 2308:2,7,19 2973:3\n",
                         strlen("deposit 16:1,5\namend 2308:2,7,19 2973:3\n"), 1);
        price_poll_file(&st, fpath, 0, stub_step, &sc);
        check_answer("file_append", &st, "price 3 3 1 5 20 2 7 19\n", 0);

        /* Shorter file -> error io */
        if (truncate(fpath, 10) != 0) {
          row("file_shorter", 0, "truncate failed");
        } else {
          price_poll_file(&st, fpath, 0, stub_step, &sc);
          check_answer("file_shorter", &st, "error io\n", 2);
        }
        price_free(&st);
      }

      /* Unlink + new file at same path (hold fd so inode cannot be reused) */
      write_file_bytes(fpath, buf, strlen(buf), 0);
      if (price_init(&st)) {
        int hold_fd = open(fpath, O_RDONLY);
        price_poll_file(&st, fpath, 0, stub_step, &sc);
        if (hold_fd < 0 || unlink(fpath) != 0) {
          row("file_replaced", 0, "open/unlink failed");
        } else {
          snprintf(buf, sizeof buf, "%sgenesis 2308:1,5,20\ndeposit 16:1,5,4\n", hdr);
          write_file_bytes(fpath, buf, strlen(buf), 0);
          price_poll_file(&st, fpath, 0, stub_step, &sc);
          check_answer("file_replaced", &st, "error io\n", 2);
        }
        if (hold_fd >= 0) close(hold_fd);
        price_free(&st);
      }

      /* Missing file -> error io */
      unlink(fpath);
      if (price_init(&st)) {
        price_poll_file(&st, fpath, 1, stub_step, &sc);
        check_answer("file_missing", &st, "error io\n", 2);
        price_free(&st);
      }
    }
  }
}

/* ---- Mode B: subprocess CLI and loopback serve checks ------------------ */

static const unsigned char *get_line_1based(const unsigned char *buf, size_t len,
                                            unsigned target, size_t *out_len) {
  unsigned cur = 1u;
  size_t i = 0u, start = 0u;
  while (i < len) {
    if (buf[i] == '\n') {
      if (cur == target) {
        *out_len = (i - start) + 1u;
        return buf + start;
      }
      cur++;
      start = i + 1u;
    }
    i++;
  }
  *out_len = 0u;
  return NULL;
}

static int run_cmd_capture(char *const argv[], char *out, size_t out_cap, int *rc_out) {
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
    dup2(pfd[1], STDOUT_FILENO);
    if (dn >= 0) { dup2(dn, STDERR_FILENO); close(dn); }
    close(pfd[0]);
    close(pfd[1]);
    execv(argv[0], argv);
    _exit(127);
  }
  close(pfd[1]);
  while (len + 1u < out_cap) {
    ssize_t r = read(pfd[0], out + len, out_cap - 1u - len);
    if (r < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (r == 0) break;
    len += (size_t)r;
  }
  out[len] = '\0';
  close(pfd[0]);
  while (waitpid(pid, &st, 0) < 0) {
    if (errno != EINTR) return 0;
  }
  if (!WIFEXITED(st)) return 0;
  *rc_out = WEXITSTATUS(st);
  return 1;
}

static void check_cli_price(const char *name, char *barterd, char *opt1, char *opt2,
                            char *mod, char *log_path, const char *want_out, int want_rc) {
  char sub[] = "price";
  char *av[8];
  int k = 0, rc = -1;
  char out[512], note[256];
  av[k++] = barterd;
  av[k++] = sub;
  if (opt1 != NULL) av[k++] = opt1;
  if (opt2 != NULL) av[k++] = opt2;
  if (mod != NULL) av[k++] = mod;
  if (log_path != NULL) av[k++] = log_path;
  av[k] = NULL;
  if (!run_cmd_capture(av, out, sizeof out, &rc)) {
    row(name, 0, "fork/exec failed");
    return;
  }
  if (rc == want_rc && (want_out == NULL || strcmp(out, want_out) == 0)) {
    row(name, 1, "");
  } else {
    snprintf(note, sizeof note, "rc=%d want=%d out='%s'", rc, want_rc, out);
    row(name, 0, note);
  }
}

static unsigned pick_free_port(void) {
  int s = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr;
  socklen_t alen = (socklen_t)sizeof addr;
  unsigned port = 0u;
  if (s < 0) return 0u;
  memset(&addr, 0, sizeof addr);
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(TOOL_LOOPBACK);
  addr.sin_port = htons(0u);
  if (bind(s, (struct sockaddr *)&addr, sizeof addr) == 0 &&
      getsockname(s, (struct sockaddr *)&addr, &alen) == 0) {
    port = (unsigned)ntohs(addr.sin_port);
  }
  close(s);
  return port;
}

static double mono_now(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0.0;
  return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void sleep_ms(unsigned ms) {
  struct timespec ts;
  ts.tv_sec = (time_t)(ms / 1000u);
  ts.tv_nsec = (long)((ms % 1000u) * 1000000u);
  nanosleep(&ts, NULL);
}

static int connect_loopback(unsigned port, int timeout_s) {
  int s = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr;
  struct timeval tv;
  if (s < 0) return -1;
  tv.tv_sec = timeout_s;
  tv.tv_usec = 0;
  setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, (socklen_t)sizeof tv);
  setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, (socklen_t)sizeof tv);
  memset(&addr, 0, sizeof addr);
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(TOOL_LOOPBACK);
  addr.sin_port = htons((uint16_t)port);
  if (connect(s, (struct sockaddr *)&addr, (socklen_t)sizeof addr) != 0) {
    close(s);
    return -1;
  }
  return s;
}

static int tcp_exchange(unsigned port, pid_t child, int retry_10s,
                        const void *req, size_t req_len,
                        char *out, size_t out_cap, size_t *out_len,
                        double *elapsed_out) {
  int s = -1;
  double t0 = mono_now(), t1;
  size_t off = 0u, got = 0u;
  if (retry_10s) {
    while (mono_now() - t0 < 10.0) {
      int st = 0;
      if (child > 0 && waitpid(child, &st, WNOHANG) == child) return 0;
      s = connect_loopback(port, 10);
      if (s >= 0) break;
      sleep_ms(50u);
    }
  } else {
    s = connect_loopback(port, 10);
  }
  if (s < 0) return 0;
  t0 = mono_now();
  while (off < req_len) {
    ssize_t w = send(s, (const unsigned char *)req + off, req_len - off, 0);
    if (w < 0) {
      if (errno == EINTR) continue;
      if (errno == EPIPE || errno == ECONNRESET) break;
      close(s);
      return 0;
    }
    off += (size_t)w;
  }
  while (got + 1u < out_cap) {
    ssize_t r = recv(s, out + got, out_cap - 1u - got, 0);
    if (r < 0) {
      if (errno == EINTR) continue;
      if (errno == ECONNRESET) break;
      close(s);
      return 0;
    }
    if (r == 0) break;
    got += (size_t)r;
  }
  t1 = mono_now();
  close(s);
  out[got] = '\0';
  if (out_len != NULL) *out_len = got;
  if (elapsed_out != NULL) *elapsed_out = t1 - t0;
  return 1;
}

static pid_t spawn_serve(char *barterd, unsigned port, char *mod, char *log_path,
                         const char *err_path) {
  pid_t pid = fork();
  if (pid < 0) return -1;
  if (pid == 0) {
    char sub[] = "serve";
    char flag[] = "--port";
    char pbuf[16];
    char *av[8];
    int dn = open("/dev/null", O_WRONLY);
    int ef = open(err_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    snprintf(pbuf, sizeof pbuf, "%u", port);
    if (dn >= 0) { dup2(dn, STDOUT_FILENO); close(dn); }
    if (ef >= 0) { dup2(ef, STDERR_FILENO); close(ef); }
    av[0] = barterd;
    av[1] = sub;
    av[2] = flag;
    av[3] = pbuf;
    av[4] = mod;
    av[5] = log_path;
    av[6] = NULL;
    execv(barterd, av);
    _exit(127);
  }
  return pid;
}

static int stop_serve(pid_t pid, int *rc_out) {
  int st = 0;
  double t0 = mono_now();
  if (pid <= 0) return 0;
  kill(pid, SIGTERM);
  while (mono_now() - t0 < 5.0) {
    pid_t w = waitpid(pid, &st, WNOHANG);
    if (w == pid) {
      if (!WIFEXITED(st)) return 0;
      *rc_out = WEXITSTATUS(st);
      return 1;
    }
    sleep_ms(20u);
  }
  kill(pid, SIGKILL);
  waitpid(pid, &st, 0);
  return 0;
}

static void check_serve_query(const char *name, unsigned port, pid_t child,
                              int retry_10s, const char *want) {
  char out[512], note[256];
  size_t olen = 0u;
  int ok = tcp_exchange(port, child, retry_10s, "price\n", 6u, out, sizeof out, &olen, NULL);
  if (ok && strcmp(out, want) == 0) {
    row(name, 1, "");
  } else {
    snprintf(note, sizeof note, "ok=%d got='%s'", ok, ok ? out : "");
    row(name, 0, note);
  }
}

static void run_mode_b(char *barterd, char *mod, char *fdir) {
  char p_gen[512], p_amd[512], p_act[512], p_bad[512], p_low[512], p_miss[512];
  char opt_lim[] = "--limit", opt_1000[] = "1000";
  unsigned char *b_gen = NULL, *b_amd = NULL, *b_act = NULL, *b_bad = NULL;
  size_t l_gen = 0u, l_amd = 0u, l_act = 0u, l_bad = 0u;
  const unsigned char *amd_l3, *amd_l4, *act_l5, *bad_l4;
  size_t amd_l3_n = 0u, amd_l4_n = 0u, act_l5_n = 0u, bad_l4_n = 0u;

  signal(SIGPIPE, SIG_IGN);

  snprintf(p_gen, sizeof p_gen, "%s/priceGenesis.log", fdir);
  snprintf(p_amd, sizeof p_amd, "%s/priceAmend.log", fdir);
  snprintf(p_act, sizeof p_act, "%s/priceActive.log", fdir);
  snprintf(p_bad, sizeof p_bad, "%s/priceBad.log", fdir);
  snprintf(p_low, sizeof p_low, "%s/priceBadLow.log", fdir);
  snprintf(p_miss, sizeof p_miss, "%s/noSuchPrice.log", fdir);

  /* One-shot barterd price rows */
  check_cli_price("cli_priceGenesis", barterd, NULL, NULL, mod, p_gen,
                  "price 0 0 1 5 20 1 5 20\n", 0);
  check_cli_price("cli_priceAmend", barterd, NULL, NULL, mod, p_amd,
                  "price 3 3 1 5 20 2 7 19\n", 0);
  check_cli_price("cli_priceActive", barterd, NULL, NULL, mod, p_act,
                  "price 4 3 2 7 19 2 7 19\n", 0);
  check_cli_price("cli_priceBad", barterd, NULL, NULL, mod, p_bad,
                  "error badPrice\n", 1);
  check_cli_price("cli_priceBadLow", barterd, NULL, NULL, mod, p_low,
                  "error badPrice\n", 1);
  check_cli_price("cli_limit_1000", barterd, opt_lim, opt_1000, mod, p_gen,
                  "error limit\n", 3);
  check_cli_price("cli_missing_log", barterd, NULL, NULL, mod, p_miss,
                  "error io\n", 2);
  check_cli_price("cli_no_args", barterd, NULL, NULL, NULL, NULL, NULL, 2);
  check_cli_price("cli_bad_module", barterd, NULL, NULL, p_gen, p_gen,
                  "error module\n", 3);

  /* Load fixture bytes for live serve tests */
  b_gen = read_file_bytes(p_gen, &l_gen);
  b_amd = read_file_bytes(p_amd, &l_amd);
  b_act = read_file_bytes(p_act, &l_act);
  b_bad = read_file_bytes(p_bad, &l_bad);
  if (b_gen == NULL || b_amd == NULL || b_act == NULL || b_bad == NULL) {
    row("serve_fixtures", 0, "cannot read fixture logs");
    free(b_gen); free(b_amd); free(b_act); free(b_bad);
    return;
  }
  amd_l3 = get_line_1based(b_amd, l_amd, 3u, &amd_l3_n);
  amd_l4 = get_line_1based(b_amd, l_amd, 4u, &amd_l4_n);
  act_l5 = get_line_1based(b_act, l_act, 5u, &act_l5_n);
  bad_l4 = get_line_1based(b_bad, l_bad, 4u, &bad_l4_n);
  if (amd_l3 == NULL || amd_l4 == NULL || act_l5 == NULL || bad_l4 == NULL) {
    row("serve_fixture_lines", 0, "missing fixture line");
    free(b_gen); free(b_amd); free(b_act); free(b_bad);
    return;
  }

  /* Live serve instance 1 */
  {
    char tlog[512], terr[512], out[256], note[256], banner[128];
    unsigned port = pick_free_port();
    int fd_log = make_temp_file("srv1-log", tlog, sizeof tlog);
    int fd_err = make_temp_file("srv1-err", terr, sizeof terr);
    pid_t pid = -1;
    int rc = -1;
    size_t olen = 0u, half = act_l5_n / 2u;
    double elapsed = 0.0;
    char x100[100];

    if (port == 0u || fd_log < 0 || fd_err < 0) {
      row("serve1_setup", 0, "port or mkstemp failed");
      if (fd_log >= 0) { close(fd_log); unlink(tlog); }
      if (fd_err >= 0) { close(fd_err); unlink(terr); }
    } else {
      close(fd_log);
      close(fd_err);
      write_file_bytes(tlog, b_gen, l_gen, 0);
      pid = spawn_serve(barterd, port, mod, tlog, terr);
      if (pid < 0) {
        row("serve1_spawn", 0, "fork failed");
      } else {
        check_serve_query("serve_genesis", port, pid, 1, "price 0 0 1 5 20 1 5 20\n");

        write_file_bytes(tlog, amd_l3, amd_l3_n, 1);
        write_file_bytes(tlog, amd_l4, amd_l4_n, 1);
        check_serve_query("serve_amend", port, pid, 0, "price 3 3 1 5 20 2 7 19\n");

        write_file_bytes(tlog, act_l5, half, 1);
        check_serve_query("serve_partial", port, pid, 0, "price 3 3 1 5 20 2 7 19\n");

        write_file_bytes(tlog, act_l5 + half, act_l5_n - half, 1);
        check_serve_query("serve_active", port, pid, 0, "price 4 3 2 7 19 2 7 19\n");

        write_file_bytes(tlog, bad_l4, bad_l4_n, 1);
        check_serve_query("serve_badPrice", port, pid, 0, "error badPrice\n");
        check_serve_query("serve_badPrice_repeat", port, pid, 0, "error badPrice\n");

        write_file_bytes(tlog, act_l5, act_l5_n, 1);
        check_serve_query("serve_badPrice_after_valid", port, pid, 0, "error badPrice\n");

        memset(x100, 'x', sizeof x100);
        {
          int ok = tcp_exchange(port, pid, 0, x100, sizeof x100, out, sizeof out, &olen, NULL);
          snprintf(note, sizeof note, "ok=%d olen=%lu", ok, (unsigned long)olen);
          row("serve_bad_100_nolf", ok && olen == 0u, (ok && olen == 0u) ? "" : note);
        }
        memcpy(x100, "price\n", 6u);
        {
          int ok = tcp_exchange(port, pid, 0, x100, sizeof x100, out, sizeof out, &olen, NULL);
          snprintf(note, sizeof note, "ok=%d olen=%lu", ok, (unsigned long)olen);
          row("serve_bad_100_with_prefix", ok && olen == 0u, (ok && olen == 0u) ? "" : note);
        }
        {
          int ok = tcp_exchange(port, pid, 0, "prices\n", 7u, out, sizeof out, &olen, NULL);
          snprintf(note, sizeof note, "ok=%d olen=%lu", ok, (unsigned long)olen);
          row("serve_bad_prices", ok && olen == 0u, (ok && olen == 0u) ? "" : note);
        }
        {
          int ok = tcp_exchange(port, pid, 0, "PRICE\n", 6u, out, sizeof out, &olen, NULL);
          snprintf(note, sizeof note, "ok=%d olen=%lu", ok, (unsigned long)olen);
          row("serve_bad_upper", ok && olen == 0u, (ok && olen == 0u) ? "" : note);
        }
        {
          int ok = tcp_exchange(port, pid, 0, "", 0u, out, sizeof out, &olen, &elapsed);
          int pass = ok && olen == 0u && elapsed >= 1.5 && elapsed <= 4.0;
          snprintf(note, sizeof note, "ok=%d olen=%lu elapsed=%.2fs", ok,
                   (unsigned long)olen, elapsed);
          row("serve_idle_timeout", pass, pass ? "" : note);
        }

        check_serve_query("serve_still_alive", port, pid, 0, "error badPrice\n");

        if (stop_serve(pid, &rc) && rc == 0) {
          row("serve_sigterm", 1, "");
        } else {
          snprintf(note, sizeof note, "rc=%d", rc);
          row("serve_sigterm", 0, note);
        }

        {
          size_t elen = 0u;
          unsigned char *ebuf = read_file_bytes(terr, &elen);
          snprintf(banner, sizeof banner, "barterd: serve 127.0.0.1 %u\n", port);
          row("serve_banner",
              ebuf != NULL && elen == strlen(banner) && memcmp(ebuf, banner, elen) == 0,
              "");
          free(ebuf);
        }
      }
      unlink(tlog);
      unlink(terr);
    }
  }

  /* Live serve instance 2: truncate -> error io, restore -> still error io */
  {
    char tlog[512], terr[512], note[256];
    unsigned port = pick_free_port();
    int fd_log = make_temp_file("srv2-log", tlog, sizeof tlog);
    int fd_err = make_temp_file("srv2-err", terr, sizeof terr);
    pid_t pid = -1;
    int rc = -1;

    if (port == 0u || fd_log < 0 || fd_err < 0) {
      row("serve2_setup", 0, "port or mkstemp failed");
      if (fd_log >= 0) { close(fd_log); unlink(tlog); }
      if (fd_err >= 0) { close(fd_err); unlink(terr); }
    } else {
      close(fd_log);
      close(fd_err);
      write_file_bytes(tlog, b_amd, l_amd, 0);
      pid = spawn_serve(barterd, port, mod, tlog, terr);
      if (pid < 0) {
        row("serve2_spawn", 0, "fork failed");
      } else {
        check_serve_query("serve2_amend", port, pid, 1, "price 3 3 1 5 20 2 7 19\n");

        if (truncate(tlog, (off_t)l_gen) != 0) {
          row("serve2_truncate", 0, "truncate failed");
        } else {
          check_serve_query("serve2_truncate", port, pid, 0, "error io\n");
        }

        write_file_bytes(tlog, b_amd, l_amd, 0);
        check_serve_query("serve2_restore_latched", port, pid, 0, "error io\n");

        if (stop_serve(pid, &rc) && rc == 0) {
          row("serve2_sigterm", 1, "");
        } else {
          snprintf(note, sizeof note, "rc=%d", rc);
          row("serve2_sigterm", 0, note);
        }
      }
      unlink(tlog);
      unlink(terr);
    }
  }

  free(b_gen);
  free(b_amd);
  free(b_act);
  free(b_bad);
}

int main(int argc, char **argv) {
  if (argc == 1) {
    run_mode_a();
  } else if (argc == 4) {
    run_mode_b(argv[1], argv[2], argv[3]);
  } else {
    fputs("usage: pricetool [BARTERD MODULE.wasm FIXTURE_DIR]\n", stderr);
    return 2;
  }
  printf("pricetool: %u pass, %u fail\n", n_pass, n_fail);
  return n_fail == 0u ? 0 : 1;
}
