/* The price answer of barterd (see price.h). */
#define _POSIX_C_SOURCE 200809L

#include "price.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

int price_init(PriceState *st) {
  const size_t words = (size_t)LAYOUT_GS_WORDS + (size_t)LAYOUT_ENTRY_WORDS + (size_t)LAYOUT_PARAMS_WORDS;
  memset(st, 0, sizeof *st);
  st->gs = calloc(words, sizeof *st->gs);
  if (st->gs == NULL) return 0;
  st->entry = st->gs + LAYOUT_GS_WORDS;
  st->params = st->entry + LAYOUT_ENTRY_WORDS;
  return 1;
}

void price_free(PriceState *st) {
  free(st->gs);
  memset(st, 0, sizeof *st);
}

/* Sets the failure of the state. The first failure stays. Returns 0. */
static int price_latch(PriceState *st, PriceFail fail, const char *code) {
  if (st->fail == PRICE_FAIL_NONE) {
    st->fail = fail;
    st->code = code;
  }
  return 0;
}

/* One call of the entry on st->entry, with the host rules. PROBE 1 is the
 * genesis probe: a deposit of amount 0 at height 0 that the state does not
 * apply. Returns 1 if the module accepts. */
static int price_step(PriceState *st, int probe, ReplayStepFn step, void *ctx) {
  ReplayStep res;
  ReplayHalt halt;
  const char *msg;
  if (probe) {
    memset(st->entry, 0, (size_t)LAYOUT_ENTRY_WORDS * sizeof *st->entry);
    st->entry[0] = (uint64_t)LAYOUT_TAG_DEPOSIT;
  }
  memset(&res, 0, sizeof res);
  if ((msg = step(ctx, st->gs, st->entry, &res)) != NULL) {
    if (strcmp(msg, "limit steps") == 0) return price_latch(st, PRICE_FAIL_HALT, "limit");
    if (strcmp(msg, "memory") == 0) return price_latch(st, PRICE_FAIL_HALT, "memory");
    return price_latch(st, PRICE_FAIL_HALT, "trap");
  }
  halt = replay_check(st->gs, st->entry, &res);
  if (halt == REPLAY_HALT_NONE && res.status == 0u && !probe) {
    halt = replay_apply(st->gs, st->entry, res.out[1]);
  }
  if (halt != REPLAY_HALT_NONE) return price_latch(st, PRICE_FAIL_HALT, replay_halt_str(halt));
  if (res.status == 2u) {
    if (probe) return price_latch(st, PRICE_FAIL_HALT, "genesis");
    return price_latch(st, PRICE_FAIL_REJECT, replay_reason_str(res.out[0]));
  }
  if (!probe) {
    st->head = replay_entry_height(st->entry);
    st->steps++;
  }
  return 1;
}

size_t price_feed(PriceState *st, const unsigned char *buf, size_t len, int final,
                  ReplayStepFn step, void *ctx) {
  LogReader rd;
  size_t full = len, lines = 0u, i;
  int got = 0, long_tail = 0;
  if (st->fail != PRICE_FAIL_NONE) return 0u;
  if (!final) {
    while (full > 0u && buf[full - 1u] != '\n') full--;
    long_tail = len - full >= LOG_LINE_MAX;
    if (!st->started) {
      for (i = 0u; i < full && lines < 2u; i++) {
        if (buf[i] == '\n') lines++;
      }
      if (lines < 2u) {
        if (long_tail) price_latch(st, PRICE_FAIL_HALT, "log");
        return 0u;
      }
    }
  }
  log_reader_init(&rd, buf, full);
  if (!st->started) {
    if (log_read_head(&rd, st->params) != LOG_OK) {
      price_latch(st, PRICE_FAIL_HALT, "log");
      return rd.pos;
    }
    replay_genesis(st->gs, st->params);
    if (!price_step(st, 1, step, ctx)) return rd.pos;
    st->started = 1;
  }
  for (;;) {
    if (log_read_entry(&rd, st->entry, &got) != LOG_OK) {
      price_latch(st, PRICE_FAIL_HALT, "log");
      break;
    }
    if (!got) break;
    if (!price_step(st, 0, step, ctx)) break;
  }
  /* A complete record can fail before the unfinished line. */
  if (long_tail) price_latch(st, PRICE_FAIL_HALT, "log");
  st->pos += (uint64_t)rd.pos;
  return rd.pos;
}

void price_poll_file(PriceState *st, const char *path, int final,
                     ReplayStepFn step, void *ctx) {
  FILE *f;
  struct stat sb;
  unsigned char *buf;
  size_t want;
  if (st->fail != PRICE_FAIL_NONE) return;
  if ((f = fopen(path, "rb")) == NULL) {
    price_latch(st, PRICE_FAIL_IO, "io");
    return;
  }
  if (fstat(fileno(f), &sb) != 0 || !S_ISREG(sb.st_mode) || sb.st_size < 0 ||
      (uint64_t)sb.st_size < st->pos ||
      (st->have_id && ((uint64_t)sb.st_dev != st->file_dev || (uint64_t)sb.st_ino != st->file_ino))) {
    fclose(f);
    price_latch(st, PRICE_FAIL_IO, "io");
    return;
  }
  st->have_id = 1;
  st->file_dev = (uint64_t)sb.st_dev;
  st->file_ino = (uint64_t)sb.st_ino;
  want = (size_t)((uint64_t)sb.st_size - st->pos);
  if (want == 0u && !final) {
    fclose(f);
    return;
  }
  if ((buf = malloc(want + 1u)) == NULL) {
    fclose(f);
    price_latch(st, PRICE_FAIL_HALT, "memory");
    return;
  }
  if (fseeko(f, (off_t)st->pos, SEEK_SET) != 0 || fread(buf, 1u, want, f) != want) {
    price_latch(st, PRICE_FAIL_IO, "io");
  } else {
    price_feed(st, buf, want, final, step, ctx);
  }
  fclose(f);
  free(buf);
}

size_t price_answer(const PriceState *st, char *buf, size_t cap) {
  int n;
  if (st->fail != PRICE_FAIL_NONE) {
    n = snprintf(buf, cap, "error %s\n", st->code);
  } else if (!st->started) {
    n = snprintf(buf, cap, "error empty\n");
  } else {
    const uint64_t *c = st->gs + LAYOUT_SS_CUR + LAYOUT_PR_PRICES;
    const uint64_t *x = st->gs + LAYOUT_SS_NEXT + LAYOUT_PR_PRICES;
    n = snprintf(buf, cap, "price %llu %llu %llu %llu %llu %llu %llu %llu\n",
                 (unsigned long long)st->head, (unsigned long long)st->gs[LAYOUT_SS_AT],
                 (unsigned long long)c[0], (unsigned long long)c[1], (unsigned long long)c[2],
                 (unsigned long long)x[0], (unsigned long long)x[1], (unsigned long long)x[2]);
  }
  return n > 0 && (size_t)n < cap ? (size_t)n : 0u;
}

int price_exit_code(const PriceState *st) {
  if (st->fail == PRICE_FAIL_REJECT) return 1;
  if (st->fail == PRICE_FAIL_IO) return 2;
  if (st->fail == PRICE_FAIL_HALT || !st->started) return 3;
  return 0;
}

/* The address 127.0.0.1. The link has no other address. */
#define PRICE_LOOPBACK 0x7f000001u

static volatile sig_atomic_t price_stop = 0;

static void price_on_signal(int sig) {
  (void)sig;
  price_stop = 1;
}

/* One link: reads the request, then sends the answer line. Each return
 * with no send closes the link with no answer. */
static void price_conn(int fd, PriceState *st, const char *path, ReplayStepFn step, void *ctx) {
  static const char want[] = "price\n";
  const size_t want_n = sizeof want - 1u;
  const time_t start = time(NULL);
  char req[PRICE_REQ_MAX + 1], line[PRICE_LINE_MAX];
  size_t n = 0u, len, sent = 0u;
  struct timeval tv;
  tv.tv_sec = PRICE_TIMEOUT_S;
  tv.tv_usec = 0;
  if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) != 0) return;
  if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) != 0) return;
  while (n < want_n) {
    ssize_t r = recv(fd, req + n, sizeof req - n, 0);
    if (r <= 0) return;
    n += (size_t)r;
    if (n > want_n || memcmp(req, want, n) != 0) return;
    if (n < want_n && time(NULL) - start > (time_t)PRICE_TIMEOUT_S) return;
  }
  price_poll_file(st, path, 0, step, ctx);
  len = price_answer(st, line, sizeof line);
  while (sent < len) {
    ssize_t w = send(fd, line + sent, len - sent, 0);
    if (w <= 0) return;
    sent += (size_t)w;
  }
}

int price_serve(PriceState *st, const char *path, unsigned port,
                ReplayStepFn step, void *ctx) {
  struct sockaddr_in addr;
  struct sigaction sa;
  int ls, one = 1;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = price_on_signal;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGINT, &sa, NULL);
  sigaction(SIGTERM, &sa, NULL);
  signal(SIGPIPE, SIG_IGN);
  if ((ls = socket(AF_INET, SOCK_STREAM, 0)) < 0) return 0;
  memset(&addr, 0, sizeof addr);
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(PRICE_LOOPBACK);
  addr.sin_port = htons((uint16_t)port);
  if (setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) != 0 ||
      bind(ls, (struct sockaddr *)&addr, sizeof addr) != 0 || listen(ls, 16) != 0) {
    close(ls);
    return 0;
  }
  fprintf(stderr, "barterd: serve 127.0.0.1 %u\n", port);
  fflush(stderr);
  while (!price_stop) {
    fd_set rs;
    struct timeval tv;
    int fd;
    memset(&rs, 0, sizeof rs);
    FD_SET(ls, &rs);
    tv.tv_sec = 0;
    tv.tv_usec = 250000;
    if (select(ls + 1, &rs, NULL, NULL, &tv) <= 0) continue;
    if ((fd = accept(ls, NULL, NULL)) < 0) continue;
    price_conn(fd, st, path, step, ctx);
    close(fd);
  }
  close(ls);
  return 1;
}
