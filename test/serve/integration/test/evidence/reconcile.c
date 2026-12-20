/* Read sealed synthetic test evidence only. Never load the server, peer,
   guest interpreter, response decoder or count implementation here. */
#define _DARWIN_C_SOURCE
#include "../service/checks.h"
#include "../service/observe.h"
#include "../fixtures/disposable.h"
#include "../paid/examples.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct { unsigned char *p; size_t n; } Span;
typedef enum {
  GOOD, FRAME, ORDER, CASE, CHANNEL, REQUEST, ANSWER_BYTES, PRICE, WATCH,
  WORKER, REAP, COUNTS, FILE_BYTES, PEER, TOTAL, BODY, MARKER, SESSION,
  DIAGNOSTIC_BYTES
} Verdict;
#define NEED(x,why) do { if (!(x)) return (why); } while (0)
#define READ(x) do { Verdict verdict_ = (x); if (verdict_ != GOOD) return verdict_; } while (0)

typedef struct {
  const char *label, *tool, *marker, *event;
  ExampleTool subject;
} Spec;
static const Spec cases[] = {
  {"stamp","check","sealedFeeStamp","complete",EXAMPLE_CHECK},
  {"refuse","check","exposeCutoff","guest-refused",EXAMPLE_CHECK},
  {"reformat","fmt","quotedFee","complete",EXAMPLE_FMT},
  {"canonical","fmt","paidAt","complete",EXAMPLE_FMT},
  {"unfinished","fmt","nextCharge","guest-refused",EXAMPLE_FMT},
  {"hint","explain","REFUSE_OPEN","complete",EXAMPLE_EXPLAIN},
  {"no-hint","explain","STAMP_MISSING_16","miss",EXAMPLE_EXPLAIN},
  {"catalog","list-base",NULL,"complete",EXAMPLE_LIST},
  {"definition","show-law","openSeal","complete",EXAMPLE_LAW},
  {"obligation","show-law","\"name\":\"S2\"","complete",EXAMPLE_LAW},
  {"no-law","show-law","sealedFeeStamp","miss",EXAMPLE_LAW}
};
static const char *const carriers[] = {"direct","modern","legacy"};
static const char *const heads[] = {
  "price 3 3 1 5 20 2 7 19\n",
  "price 6 5 1 8 19 1 8 19\n",
  "price 9 8 1 8 17 1 8 17\n"
};

typedef struct {
  unsigned rows, prices, verifies, workers, submits, consumes, paid, cents;
} Totals;
typedef struct {
  Span price, post, count, worker, child, stub, session;
} Targets;
typedef struct {
  Span rest, book, session, exchange;
  const Spec *spec;
  Hop hop;
  int paid;
  unsigned ordinal, watch, port, peer, source, worker, child;
  unsigned phase;
  Ticket ticket;
  Totals totals;
  Targets sites;
} Reader;

static unsigned char journal[4194304], logbytes[65536];

static uint32_t read_be(const unsigned char *p) {
  return (uint32_t)p[0]<<24 | (uint32_t)p[1]<<16 | (uint32_t)p[2]<<8 | p[3];
}

static int same(Span a, Span b) {
  return a.n == b.n && (!a.n || !memcmp(a.p,b.p,a.n));
}

static int literal(Span a, const char *s) {
  return a.n == strlen(s) && !memcmp(a.p,s,a.n);
}

static int begins(Span a, const char *s) {
  size_t n = strlen(s);
  return a.n >= n && !memcmp(a.p,s,n);
}

static size_t offset_of(Span a, const void *s, size_t n) {
  if (n && n <= a.n)
    for (size_t i = 0; i <= a.n-n; ++i)
      if (!memcmp(a.p+i,s,n)) return i;
  return a.n;
}

static int has(Span a, const char *s) {
  return offset_of(a,s,strlen(s)) < a.n;
}

static int has_session(Reader *r, Span a) {
  return offset_of(a,r->session.p,r->session.n) < a.n;
}

static int has_argument(Reader *r, Span a) {
  return (r->spec->marker && has(a,r->spec->marker)) ||
         has(a,"\"arguments\"") || has(a,"\"source\"") ||
         has(a,"source-sentinel") || has(a,"exposeCutoff");
}

static Verdict diagnostics(Reader *r, Span a) {
  NEED(!has_argument(r,a) && !has_session(r,a),DIAGNOSTIC_BYTES);
  return a.n ? CHANNEL : GOOD;
}

static Verdict take(Reader *r, Observation want, Span *out) {
  Span f = r->rest;
  NEED(f.n >= 12 && read_be(f.p+8) <= f.n-12,FRAME);
  NEED(read_be(f.p) == ++r->ordinal,ORDER);
  out->p = f.p+12;
  out->n = read_be(f.p+8);
  if (read_be(f.p+4) == JOURNAL_CHILD_STREAM) {
    READ(diagnostics(r,*out));
    return CHANNEL;
  }
  NEED(read_be(f.p+4) == (uint32_t)want,ORDER);
  r->rest.p += 12+out->n;
  r->rest.n -= 12+out->n;
  return GOOD;
}

static Verdict gate(Reader *r, const char *s) {
  Span f;
  READ(take(r,JOURNAL_GATE,&f));
  NEED(literal(f,s),CHANNEL);
  return GOOD;
}

#include "application.inc"
#include "calls.inc"
#include "peer.inc"
#include "counts.inc"
#include "sequence.inc"
#include "sensitivity.inc"
#include "load.inc"
