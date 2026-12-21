/* Join the existing signed fill and amendment, then check the complete
 * replay dump against the guest fold. This client only handles fixtures. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "barterd/log.h"

static void require(int ok, const char *what) {
  if (!ok) {
    fprintf(stderr, "demo failed at %s\n", what);
    exit(1);
  }
}

static unsigned char data[LOG_LINE_MAX];

static const char *read_file(const char *path, size_t *len) {
  FILE *f = fopen(path, "rb");
  size_t n;
  require(f != NULL, path);
  n = fread(data, 1, sizeof data, f);
  require(n && n < sizeof data && feof(f) && !ferror(f) && fclose(f) == 0, path);
  require(!memchr(data, 0, n) && data[n - 1] == '\n', path);
  data[n] = 0;
  if (len) *len = n;
  return (const char *)data;
}

static void load(LogReader *r, const char *path, uint64_t *params) {
  size_t n;
  read_file(path, &n);
  log_reader_init(r, data, n);
  require(log_read_head(r, params) == LOG_OK, path);
}

static void entry(LogReader *r, unsigned tag, int emit) {
  uint64_t words[LAYOUT_ENTRY_WORDS];
  int got;
  size_t start = r->pos;
  require(log_read_entry(r, words, &got) == LOG_OK && got && words[0] == tag, "entry");
  if (emit)
    require(fwrite(data + start, 1, r->pos - start, stdout) == r->pos - start, "copy entry");
}

static void make_log(void) {
  LogReader r;
  uint64_t p[LAYOUT_PARAMS_WORDS], fill[LAYOUT_PARAMS_WORDS];
  unsigned i;
  load(&r, "test/barterd/replayRow.log", p);
  load(&r, "test/barterd/stepFresh.log", fill);
  require(p[0] == 3 && fill[0] == 2 &&
          !memcmp(p + 1 + 2 * LAYOUT_KEY_WORDS, fill + 1, LAYOUT_KEY_WORDS * sizeof *p),
          "shared third member");
  /* Genesis members 1, 2, 3 plus member 4 from the fill fixture. */
  p[0] = 4;
  memcpy(p + 1 + 3 * LAYOUT_KEY_WORDS, fill + 1 + LAYOUT_KEY_WORDS,
         LAYOUT_KEY_WORDS * sizeof *p);
  puts("barter-log 1 " LAYOUT_ABI_LINE);
  printf("genesis");
  for (i = 0; i < LAYOUT_PARAMS_WORDS; i++)
    if (p[i]) printf(" %u:%llu", i, (unsigned long long)p[i]);
  putchar('\n');
  entry(&r, LAYOUT_TAG_DEPOSIT, 1);
  entry(&r, LAYOUT_TAG_DEPOSIT, 1);
  entry(&r, LAYOUT_TAG_FILL, 1);
  require(r.pos == r.len, "end of fill fixture");
  load(&r, "test/barterd/replayRow.log", p);
  entry(&r, LAYOUT_TAG_DEPOSIT, 0);
  entry(&r, LAYOUT_TAG_WITHDRAW, 0);
  entry(&r, LAYOUT_TAG_AMEND, 1);
  require(r.pos == r.len, "end of amendment fixture");
}

static void take(const char **s, const char *want) {
  size_t i = 0, n = strlen(want);
  while (i < n && (*s)[i] == want[i]) ++i;
  if (i != n) {
    fprintf(stderr, "demo mismatch at field byte %zu, expected %.48s, saw %.48s\n",
            i, want + i, *s + i);
    exit(1);
  }
  *s += n;
}

/* Check the exact pinned representation of the three keys, ordered pair,
 * threshold, quorum, prices and both proof fields. The replay ABI erases
 * proofs and pads unused cells with zero. */
static void compare(const uint64_t *p) {
  const char *s;
  char word[64];
  unsigned i, j;
  for (i = 1 + 3 * LAYOUT_KEY_WORDS; i < LAYOUT_PR_T; i++)
    require(!p[i], "unused member cells");
  for (i = LAYOUT_PR_PAIRS + 3; i < LAYOUT_PR_PRICES; i++)
    require(!p[i], "unused pair cells");
  s = read_file("build/demo.quotes", NULL);
  take(&s, "pair (inr unit) (inl unit)\n");
  require(!*s, "T3 quote count");
  s = read_file("build/demo.eval", NULL);
  take(&s, "pair (inr unit) (inr unit)\n");
  take(&s, "pair (inr unit) (inl unit)\n");
  take(&s, "reject Outcome expired\n");
  take(&s, "accept (Prod Height (Sum Unit Unit)) (pair (htSucc (htSucc htZero)) (inr unit))\n");
  take(&s, "accept (Prod Height (Sum Unit Unit)) (pair (htSucc (htSucc (htSucc htZero))) (inl unit))\n");
  take(&s, "accept (Prod Height (Sum Unit Unit)) (pair (htSucc (htSucc (htSucc htZero))) (inr unit))\n");
  take(&s, "accept Params (params");
  for (i = 0; i < 3; i++) {
    take(&s, " (mbCons (key (pt1");
    for (j = 0; j < LAYOUT_KEY_WORDS; j++) {
      if (j % 8 == 0) take(&s, " (fe");
      snprintf(word, sizeof word, " 0x%08llxw",
               (unsigned long long)p[1 + i * LAYOUT_KEY_WORDS + j]);
      take(&s, word);
      if (j % 8 == 7) take(&s, ")");
    }
    take(&s, "))");
  }
  take(&s, " mbNil))) (htSucc (htSucc (htSucc htZero))) (htSucc (htSucc htZero))");
  take(&s, " (paCons (tradePair (token 1) (token 2)) paNil) (prices");
  for (i = 0; i < LAYOUT_PRICE_COUNT; i++) {
    uint64_t price = p[LAYOUT_PR_PRICES + i];
    for (j = 0; j < price; j++) take(&s, " (amSucc");
    take(&s, " amZero");
    for (j = 0; j < price; j++) take(&s, ")");
  }
  take(&s, ") (fun _ => inr unit) (fun _ => inr unit))\n");
  require(!*s, "end of guest fold");

  s = read_file("build/demo.replay", NULL);
  take(&s, "step 1 h 0 deposit accept next 0 paid 0\n"
           "step 2 h 0 deposit accept next 0 paid 0\n"
           "step 3 h 2 fill accept next 1 paid 1\n"
           "step 4 h 3 amend accept next 1 paid 0\n"
           "head 3 at 3 accts 6 spent 1\n"
           "dump 2311:2311");
  for (i = 0; i < LAYOUT_PARAMS_WORDS; i++) {
    snprintf(word, sizeof word, " %llu", (unsigned long long)p[i]);
    take(&s, word);
  }
  require(!strcmp(s, "\n"), "end of replay dump");
}

int main(int argc, char **argv) {
  if (argc == 2 && !strcmp(argv[1], "log")) {
    make_log();
  } else if (argc == 2 && !strcmp(argv[1], "check")) {
    LogReader r;
    uint64_t p[LAYOUT_PARAMS_WORDS];
    load(&r, "test/barterd/replayRow.log", p);
    require(p[0] == 3 && p[LAYOUT_PR_T] == 2 && p[LAYOUT_PR_QUORUM] == 2 &&
            p[LAYOUT_PR_PAIRS] == 1 && p[LAYOUT_PR_PAIRS + 1] == 1 &&
            p[LAYOUT_PR_PAIRS + 2] == 2 && p[LAYOUT_PR_PRICES] == 1 &&
            p[LAYOUT_PR_PRICES + 1] == 5 && p[LAYOUT_PR_PRICES + 2] == 20,
            "reference committee, pair and prices");
    p[LAYOUT_PR_T] = 3;
    compare(p);
    puts("Both owner signatures verified for pair 1 to 2.");
    puts("At height 2, quote 3 crosses and quote 2 misses in the guest and T3 simulation.");
    puts("Replay paid one fixture fill. The other intent expired at height 3.");
    puts("At height 3, the amendment passed with threshold 2 still active.");
    puts("At height 4, two signatures fail and three certify the next fill statement.");
    puts("Replay and amendFold agree on all 2311 Params words.");
  } else {
    fputs("usage: demotool log | check\n", stderr);
    return 2;
  }
  return fflush(stdout) || ferror(stdout) ? 1 : 0;
}
