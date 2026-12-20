#include "edges.h"
#include <stdio.h>
#include <string.h>

static const ExpectedPrice fresh = {"price 5 4 2 7 19 2 7 19\n","5","20000"};

void denial_result(Attempt *a, int final) {
  static const char declined[] =
    "{\"success\":false,\"transaction\":\"\",\"network\":\"eip155:84532\","
    "\"errorReason\":\"invalid_exact_evm_payload_signature\"}";
  Ticket next = a->ticket;
  const char *proof = local.facilitator.proof;
  const char *secret = "upstream-private-sentinel";
  REQUIRE((strstr(proof,secret) != NULL) == (a->trial->mode == UPSTREAM_SECRET));
  if (final) {
    REQUIRE(!strncmp(proof,declined,sizeof declined-2));
    count_line(a->via,a->example.tool,"declined",a->last);
  } else {
    REQUIRE(!strncmp(proof,"{\"isValid\":false,",sizeof "{\"isValid\":false,"-1));
    count_line(a->via,a->example.tool,"verify-denied",a->paid);
  }
  next.height = 5;
  next.cents = 2;
  read_price(&fresh);
  read_response(a->fd);
  want_decline(a->via,&next,final ? declined : NULL);
  count_line(a->via,a->example.tool,"challenge",&fresh);
  success_written(a,&fresh);
}

void verify_phase(Attempt *a) {
  const Trial *t = a->trial;
  Facilitator *p = &local.facilitator;
  const char *name = a->example.tool;
  char payer[43], expected[96];
  uint64_t sent, elapsed;
  int n;
  count_line(a->via,name,"verify",a->paid);
  watch(WATCH_VERIFY,p->child.port,NULL);
  sent = test_ms();
  on_request(p);
  if (t->boundary != BREAK_VERIFY) {
    before_body(p);
    REQUIRE(p->totals.verifies == 1 && p->totals.accepted == 1 &&
            !p->totals.submissions && !p->totals.consumed);
    want_silence(a->fd);
    if (t->boundary == NO_LAST && t->mode == DISCONNECT_BEFORE) price_offline();
    continue_post(p);
  }
  finish_post(p,local.api.session);
  elapsed = test_ms()-sent;
  REQUIRE(p->totals.verifies == 1 && !p->totals.submissions && !p->totals.consumed);
  if (t->boundary == BREAK_VERIFY) {
    if (t->mode == REJECT || t->mode == UPSTREAM_SECRET) {
      REQUIRE(p->totals.denied == 1 && !p->totals.accepted);
      denial_result(a,0);
      return;
    }
    REQUIRE(!p->totals.denied && p->totals.accepted == 1);
    read_response(a->fd);
    if (t->mode == UNTIL_EOF) {
      REQUIRE(p->totals.dropped == 1 && elapsed >= 2900 && elapsed < 3500);
      want_error(a->via,"504 Gateway Timeout",
                 "{\"error\":{\"kind\":\"timeout\",\"message\":\"Operation timed out\"}}",NULL);
    } else if (t->mode == DROP) {
      REQUIRE(p->totals.dropped == 1);
      unavailable(a->via);
    } else want_bad_price(a->via);
    count_line(a->via,name,"unavailable",a->paid);
    success_written(a,a->paid);
    return;
  }
  REQUIRE(fixture_address(a->ticket.payer,20,payer,sizeof payer));
  n = snprintf(expected,sizeof expected,"{\"isValid\":true,\"payer\":\"%s\"}",payer);
  REQUIRE(n > 0 && (size_t)n < sizeof expected && !strcmp(expected,p->proof));
  author_events();
  ++a->started;
  count_line(a->via,name,t->boundary == CHANGE_LAST ? "guest-refused" : "complete",a->paid);
}
