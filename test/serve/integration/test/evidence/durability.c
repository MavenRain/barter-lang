/* Compare independent copies of the test client journal, peer exchanges
   and final on-disk count file. Keep confirmation and delivery distinct. */
#define main example_reader_entry
#include "reconcile.c"
#undef main
#include <signal.h>
#include <sys/wait.h>

typedef enum {
  CANCEL_PENDING, SHUT_PENDING, SUBMIT_FULL, CONFIRM_FULL, TOO_LATE,
  FITS, NO_ROOM, OWNER_GONE, DRAINED, STALLED
} Condition;
typedef struct {
  const char *name;
  Condition effect;
  PaidExample example;
  unsigned rows;
} Scenario;
static const Scenario scenarios[] = {
  {"cancel",CANCEL_PENDING,ALL_BASE,21},
  {"shutdown",SHUT_PENDING,ALL_BASE,15},
  {"no-marker",SUBMIT_FULL,ALL_BASE,12},
  {"lost-final",CONFIRM_FULL,ALL_BASE,13},
  {"expiry",TOO_LATE,ALL_BASE,17},
  {"exact",FITS,HINT,18},
  {"short",NO_ROOM,HINT,16},
  {"lost",OWNER_GONE,UNFINISHED,13},
  {"consume",DRAINED,UNFINISHED,21},
  {"stall",STALLED,UNFINISHED,21}
};

typedef struct {
  Reader r;
  Spec fixture;
  const Scenario *s;
  char book[4096];
  size_t len;
  unsigned saved, confirmations, sent, incomplete, restarts, failed;
  Span last, boundary, submitted, diagnostic, second, work, image, release, verified;
  Span settlement, receipt, disposition, consumer, control;
  Span payload, repeated;
} Audit;

static int delivery_case(Condition c) {
  return c == DRAINED || c == STALLED;
}

static int submitted_case(Condition c) {
  return c == CANCEL_PENDING || c == SHUT_PENDING || c == CONFIRM_FULL ||
         c == FITS || delivery_case(c);
}

static int blocked_case(Condition c) {
  return c == CONFIRM_FULL || c == SUBMIT_FULL || c == OWNER_GONE;
}

static int eligible(Hop h, Condition c) {
  if (delivery_case(c)) return h == DIRECT;
  if (c == CANCEL_PENDING) return h == LEGACY;
  return 1;
}

#include "durability_book.inc"
#include "durability_peer.inc"
#include "durability_object.inc"
#include "durability_worker.inc"
#include "durability_submit.inc"
#include "durability_response.inc"
#include "durability_exit.inc"
#include "durability_trace.inc"
#include "durability_controls.inc"
#include "durability_files.inc"
