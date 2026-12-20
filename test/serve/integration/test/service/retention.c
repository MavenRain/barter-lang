/* One controlled C14 pair per owner. No timing race determines which
   exchange has the tool slot or whether the peer has consumed. */
#include "stack.h"
#include <stdio.h>
#include <string.h>

static const ExpectedPrice start = {"price 3 3 1 5 20 2 7 19\n","3","10000"};
static const ExpectedPrice paid = {"price 6 5 1 8 19 1 8 19\n","6","10000"};
static const ExpectedPrice active = {"price 9 8 1 8 17 1 8 17\n","9","10000"};
static const char *const names[] = {"direct","modern","legacy"};
typedef struct {
  Hop first, other;
  Ticket selected, repeat;
  PaidExpected example;
  PaymentText alternate, original;
  int caller;
} Pair;

static void price_step(const ExpectedPrice *p) {
  price_reply(p);
  watch(WATCH_PRICE,local.prices,p->answer);
}

static void sent(void) {
  watch(WATCH_FIRST_WRITE,1,NULL);
  watch(WATCH_FINISH,1,NULL);
}

static int second(Pair *pair, const PaymentText *bytes) {
  return call_tool(&local.api,pair->other,pair->example.tool,pair->example.arguments,bytes);
}

static void busy_lines(Pair *p) {
  count_line(p->other,p->example.tool,"received",NULL);
  count_line(p->other,p->example.tool,"unavailable",NULL);
  count_line(p->other,p->example.tool,"delivered",NULL);
}

static void held(Pair *p, int submitted) {
  int fd;
  record_line(JOURNAL_GATE,submitted ? "held-after-consumption" : "held-after-verify");
  want_silence(p->caller);
  check_book(1);
  fd = second(p,&p->alternate);
  read_response(fd);
  want_busy(p->other);
  sent();
  if (!submitted) busy_lines(p);
  check_book(1);
  want_silence(p->caller);
  price_quiet();
}

static void select_pair(Pair *p) {
  static const char label[] = "\"signature\":\"0x";
  char *tail;
  p->selected = local.base;
  p->selected.height = 3;
  p->selected.carrier = p->first == DIRECT ? VIA_DIRECT : VIA_MCP;
  p->repeat = p->selected;
  p->repeat.carrier = p->other == DIRECT ? VIA_DIRECT : VIA_MCP;
  REQUIRE(fixture_payload(&p->repeat,&p->original));
  p->alternate = p->original;
  tail = strstr(p->alternate.data,label);
  REQUIRE(tail && strlen(tail) > sizeof label-1+130);
  tail += sizeof label-1+128;
  REQUIRE(!memcmp(tail,"fa\"",3));
  memcpy(tail,"FA",2);
  REQUIRE(memcmp(p->alternate.data,p->original.data,p->alternate.len));
}

static void first_verify(Pair *p) {
  char payer[43], expected[96];
  PaymentText payload;
  Facilitator *stub = &local.facilitator;
  const char *name = p->example.tool;
  int n;
  challenge_one(p->first,name,p->example.arguments,&p->selected,&start);
  price_quiet();
  REQUIRE(fixture_payload(&p->selected,&payload));
  plan_post(stub,&p->selected,1,DO_VERIFY,HOLD_BODY);
  p->caller = call_tool(&local.api,p->first,name,p->example.arguments,&payload);
  price_step(&paid);
  watch(WATCH_VERIFY,stub->child.port,NULL);
  on_request(stub);
  before_body(stub);
  REQUIRE(stub->totals.verifies == 1 && stub->totals.accepted == 1 &&
          !stub->totals.submissions && !stub->totals.consumed);
  count_line(p->first,name,"received",NULL);
  count_line(p->first,name,"verify",&paid);
  held(p,0);
  continue_post(stub);
  finish_post(stub,local.api.session);
  REQUIRE(fixture_address(p->selected.payer,20,payer,sizeof payer));
  n = snprintf(expected,sizeof expected,"{\"isValid\":true,\"payer\":\"%s\"}",payer);
  REQUIRE(n > 0 && (size_t)n < sizeof expected && !strcmp(expected,stub->proof));
  author_events();
  count_line(p->first,name,"complete",&paid);
  want_silence(p->caller);
}

#include "retained.inc"
