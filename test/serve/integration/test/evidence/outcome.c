/* Standalone, offline C reader for trials evidence. Import only the
   example reader's observation types, framing, controls and file checks. */
#define main examples_reader_entry
#include "reconcile.c"
#undef main

typedef enum { LOST_DECISION, REFUSED_TRANSFER, PAID_UNDELIVERED } Resolution;
typedef struct {
  const char *name;
  ReplyMode mode;
  Resolution end;
} Incident;
static const Incident incidents[] = {
  {"settle-declined",REJECT,REFUSED_TRANSFER},
  {"settle-private",UPSTREAM_SECRET,REFUSED_TRANSFER},
  {"lost",DROP,LOST_DECISION},
  {"before-decision",DISCONNECT_BEFORE,LOST_DECISION},
  {"pending",PENDING,LOST_DECISION},
  {"invalid",BAD_JSON,LOST_DECISION},
  {"timeout",UNTIL_EOF,LOST_DECISION},
  {"contradiction",CONTRADICT,LOST_DECISION},
  {"payer",WRONG_PAYER,LOST_DECISION},
  {"amount",WRONG_AMOUNT,LOST_DECISION},
  {"network",WRONG_NETWORK,LOST_DECISION},
  {"transaction",MISSING_TRANSACTION,LOST_DECISION},
  {"status",MISLEADING_STATUS,LOST_DECISION},
  {"redirect",REDIRECT,LOST_DECISION},
  {"truncated",TRUNCATE,LOST_DECISION},
  {"duplicate",REPEATED_MEMBER,LOST_DECISION},
  {"trailing",TRAILING_JSON,LOST_DECISION},
  {"media",WRONG_MEDIA,LOST_DECISION},
  {"caller-gone",HOLD_BODY,PAID_UNDELIVERED}
};
static const char leakage[] = "upstream-private-sentinel";
static const char *const observations[] = {
  "price 3 3 1 5 20 2 7 19\n",
  "price 3 3 1 5 20 2 7 19\n",
  "price 4 3 1 5 20 1 5 20\n",
  "price 5 4 2 7 19 2 7 19\n"
};

typedef struct {
  Reader stream;
  const Incident *incident;
  unsigned decisions, unclear, refused, failed, stops;
  Span request, disposition, diagnose, result, durable, barrier;
} Examination;

static int no_reply(ReplyMode m) {
  return m == DISCONNECT_BEFORE || m == DROP || m == UNTIL_EOF;
}

#include "incident_count.inc"
#include "incident_peer.inc"
#include "incident_exit.inc"
#include "incident_flow.inc"
#include "incident_bytes.inc"
#include "incident_frames.inc"
#include "incident_check.inc"
