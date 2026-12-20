/* Two independently encoded synthetic selections meet at the same
   in-memory reservation table. No worker, service or network operation. */
#include "serve/routing.h"
#include "serve/sequence.h"
#include "../observer/stub.h"
#include "../http/payment.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int model_check(void);
static McpScratch scratch;
static ServeReservations reservations;
static ServeConfig cfg;
static const ServeMoment now = {1000,5000};
static Ticket ticket;
static Stub peer;
static unsigned pairs, gated, retained, settled, missed, unsupported;
static unsigned verifications, evaluations, submissions, consumptions, confirmed;

static void need(int ok, int line) {
  if (ok) return;
  fprintf(stderr,"cross-carrier pair %u gate %u at line %d\n",pairs,gated,line);
  exit(1);
}
#define CHECK(x) need(!!(x),__LINE__)
#define LIT(s) ((McpSpan){s,sizeof(s)-1})
#define ITEM(x) (sizeof(x)/sizeof((x)[0]))

#include "input.inc"
#include "series.inc"
#include "limits.inc"

static void crossing(CountTransport from, CountTransport to, ReplyMode mode) {
  ServeRouter router = {0};
  ServeFlow first = {0};
  ServeMessage original, retry;
  ServeExposure expected;
  ++pairs;
  memset(&reservations,0,sizeof reservations);
  memset(&peer,0,sizeof peer);
  new_ticket(from);
  CHECK(stub_enroll(&peer,&ticket,1000,1));
  initialize(&router);
  select_call(&router,from,0,&original);
  begin(&first,&original);
  record(&first,COUNT_VERIFY,FLOW_VERIFY);
  CHECK(first.reserved && !first.submitted && !first.confirmed);
  CHECK(reservations.issued == 1 && reservations.entries[0].state == RES_WORK);
  select_call(&router,to,1,NULL);
  intersect(to,RES_WORK);
  approve_and_evaluate(&first);
  CHECK(first.submitted && !first.confirmed && reservations.entries[0].state == RES_SENT);
  select_call(&router,to,1,NULL);
  intersect(to,RES_SENT);
  expected = settle(&first,mode);
  CHECK(serve_retire(&router,original.job,now.monotonic_ms));
  select_call(&router,to,1,&retry);
  CHECK(retry.job != original.job && retry.transport != original.transport);
  CHECK(retry.payment.original.len != original.payment.original.len ||
        memcmp(retry.payment.original.bytes,original.payment.original.bytes,
               retry.payment.original.len));
  blocked(&retry,expected);
  CHECK(serve_retire(&router,retry.job,now.monotonic_ms));
  CHECK(reservations.issued == 1 && reservations.entries[0].state ==
        (mode == PLAIN ? RES_ACCEPTED : RES_UNKNOWN));
  CHECK(peer.spent && peer.totals.consumed == 1 && peer.totals.verifies == 1 &&
        peer.totals.submissions == 1 && peer.totals.accepted == 2 &&
        !peer.totals.invalid && !peer.totals.different && !peer.totals.denied);
  ++consumptions;
}

int main(void) {
  static const CountTransport types[] = {COUNT_DIRECT,COUNT_MODERN,COUNT_LEGACY};
  static const ReplyMode modes[] = {PLAIN,DROP,PENDING};
  CHECK(model_check());
  for (unsigned i = 0; i < ITEM(types); ++i)
    for (unsigned j = 0; j < ITEM(types); ++j)
      if (i != j)
        for (unsigned k = 0; k < ITEM(modes); ++k) crossing(types[i],types[j],modes[k]);
  CHECK(pairs == 18 && gated == 36 && retained == 36 && settled == 6 &&
        missed == 6 && unsupported == 6 && confirmed == 6 &&
        verifications == 18 && evaluations == 18 && submissions == 18 && consumptions == 18);
  capacity_and_expiry();
  puts("peer extra 3 pairs 18 busy 36 in-flight 36 replay 18 consumed 18 confirmed 6 slots 512");
  return fflush(stdout) ? 1 : 0;
}
