/* Compare the ordered private evidence of an offer and one unsuccessful
   paid attempt against an independent zero-submission model. */
#define main example_reader_entry
#include "reconcile.c"
#undef main

typedef enum {
  FIRST_CHANGE, LAST_CHANGE, FIRST_MISSING, LAST_MISSING, DENIED, UNUSABLE
} Outcome;
typedef struct {
  const char *key;
  Outcome outcome;
  ReplyMode fault;
  unsigned decreasing;
} Scenario;
static const Scenario scenarios[] = {
  {"first-up",FIRST_CHANGE,PLAIN,0},
  {"first-down",FIRST_CHANGE,PLAIN,1},
  {"last-up",LAST_CHANGE,PLAIN,0},
  {"last-down",LAST_CHANGE,PLAIN,1},
  {"offline",FIRST_MISSING,DISCONNECT_BEFORE,0},
  {"malformed",FIRST_MISSING,BAD_JSON,0},
  {"offline-final",LAST_MISSING,DISCONNECT_BEFORE,0},
  {"malformed-final",LAST_MISSING,BAD_JSON,0},
  {"verify-denied",DENIED,REJECT,0},
  {"verify-private",DENIED,UPSTREAM_SECRET,0},
  {"verify-lost",UNUSABLE,DROP,0},
  {"verify-timeout",UNUSABLE,UNTIL_EOF,0},
  {"verify-invalid",UNUSABLE,BAD_JSON,0},
  {"verify-contradiction",UNUSABLE,CONTRADICT,0},
  {"verify-wrong-payer",UNUSABLE,WRONG_PAYER,0},
  {"verify-status",UNUSABLE,MISLEADING_STATUS,0},
  {"verify-redirect",UNUSABLE,REDIRECT,0},
  {"verify-duplicate",UNUSABLE,REPEATED_MEMBER,0},
  {"verify-media",UNUSABLE,WRONG_MEDIA,0}
};

typedef struct { const char *wire, *terms, *amount; } Feed;
static const Feed initial[] = {
  {"price 3 3 1 5 20 2 7 19\n","3 1","10000"},
  {"price 3 3 2 7 19 1 5 20\n","3 2","20000"}
};
static const Feed revised[] = {
  {"price 4 3 2 7 19 2 7 19\n","4 2","20000"},
  {"price 4 3 1 5 20 1 5 20\n","4 1","10000"}
};
static const Feed renewed = {"price 5 4 2 7 19 2 7 19\n","5 2","20000"};
static const Feed broken = {"price 4 3 2 7 19 2 7 21\n",NULL,NULL};
static const char secret_text[] = "upstream-private-sentinel";
typedef struct {
  Reader r;
  const Scenario *s;
  const Feed *before, *replacement;
  Entry expected[18];
  unsigned n, offline;
  Span reply, decision, barrier, last, post_image, raw_price;
} Inspection;

static int works(const Scenario *s) {
  return s->outcome == LAST_MISSING || s->outcome == LAST_CHANGE;
}

static int verifies(const Scenario *s) {
  return s->outcome != FIRST_MISSING && s->outcome != FIRST_CHANGE;
}

static int disconnected(const Scenario *s) {
  return s->fault == DISCONNECT_BEFORE;
}

static ReplyMode planned(const Scenario *s) {
  return works(s) ? HOLD_BODY : verifies(s) ? s->fault : PLAIN;
}

#include "pretransfer_counts.inc"
#include "pretransfer_peer.inc"
#include "pretransfer_head.inc"
#include "pretransfer_flow.inc"
#include "pretransfer_controls.inc"
#include "pretransfer_files.inc"
