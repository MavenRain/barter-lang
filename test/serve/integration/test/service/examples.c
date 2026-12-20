/* Each call is an isolated test process. Checkers, formatters and the
   CLI references never share a meter phase with a second heavy case. */
#include "stack.h"
#include <stdio.h>
#include <string.h>

static const ExpectedPrice quoted = {"price 3 3 1 5 20 2 7 19\n","3","10000"};
static const ExpectedPrice paid = {"price 6 5 1 8 19 1 8 19\n","6","10000"};
static const ExpectedPrice final = {"price 9 8 1 8 17 1 8 17\n","9","10000"};
static const ExampleTool kinds[] = {
  EXAMPLE_CHECK, EXAMPLE_CHECK, EXAMPLE_FMT, EXAMPLE_FMT, EXAMPLE_FMT,
  EXAMPLE_EXPLAIN, EXAMPLE_EXPLAIN, EXAMPLE_LIST, EXAMPLE_LAW, EXAMPLE_LAW, EXAMPLE_LAW
};

static void validate_verify(int fd, const Ticket *ticket) {
  Facilitator *p = &local.facilitator;
  char payer[43], expected[96];
  int n;
  price_reply(&paid);
  watch(WATCH_PRICE,local.prices,paid.answer);
  watch(WATCH_VERIFY,p->child.port,NULL);
  on_request(p);
  before_body(p);
  REQUIRE(p->totals.verifies == 1 && p->totals.accepted == 1 &&
          !p->totals.submissions && !p->totals.consumed);
  want_silence(fd);
  continue_post(p);
  finish_post(p,local.api.session);
  REQUIRE(fixture_address(ticket->payer,20,payer,sizeof payer));
  n = snprintf(expected,sizeof expected,"{\"isValid\":true,\"payer\":\"%s\"}",payer);
  REQUIRE(n > 0 && (size_t)n < sizeof expected && !strcmp(expected,p->proof));
  author_events();
}

static void settle(int fd, Hop via, const char *name, const Ticket *ticket) {
  Facilitator *p = &local.facilitator;
  want_silence(fd);
  plan_post(p,ticket,1,DO_SETTLE,HOLD_BODY);
  price_reply(&final);
  watch(WATCH_PRICE,local.prices,final.answer);
  watch(WATCH_DURABLE,1,NULL);
  watch(WATCH_SETTLE,p->child.port,NULL);
  on_request(p);
  before_body(p);
  REQUIRE(p->totals.verifies == 1 && p->totals.submissions == 1 &&
          p->totals.consumed == 1 && p->totals.accepted == 2);
  count_line(via,name,"submit",&final);
  check_book(1);
  want_silence(fd);
  continue_post(p);
  finish_post(p,local.api.session);
  check_receipt(p);
  watch(WATCH_CONFIRMED,1,NULL);
  count_line(via,name,"confirmed",&final);
}

void example_case(Hop via, PaidExample index) {
  PaidExpected example;
  Ticket ticket;
  PaymentText payment;
  const char *name;
  int fd, free_miss;
  REQUIRE((unsigned)index < sizeof kinds/sizeof *kinds && (unsigned)via < 3);
  REQUIRE(paid_example(&example,index));
  record_bytes(JOURNAL_CASE,&via,sizeof via);
  record_bytes(JOURNAL_CASE,&index,sizeof index);
  begin_stack(price_open());
  name = example.tool;
  ticket = local.base;
  ticket.height = 3;
  ticket.carrier = via == DIRECT ? VIA_DIRECT : VIA_MCP;
  ticket.tool = kinds[index];
  challenge_one(via,name,example.arguments,&ticket,&quoted);
  price_quiet();
  REQUIRE(fixture_payload(&ticket,&payment));
  plan_post(&local.facilitator,&ticket,1,DO_VERIFY,HOLD_BODY);
  fd = call_tool(&local.api,via,name,example.arguments,&payment);
  validate_verify(fd,&ticket);
  count_line(via,name,"received",NULL);
  count_line(via,name,"verify",&paid);
  free_miss = example.outcome == FREE_MISS;
  if (free_miss) {
    count_line(via,name,"miss",&paid);
  } else {
    count_line(via,name,example.outcome == ANSWER ? "complete" : "guest-refused",&paid);
    settle(fd,via,name,&ticket);
  }
  read_response(fd);
  want_object(via,&example,free_miss ? NULL : local.facilitator.proof);
  watch(WATCH_FIRST_WRITE,1,NULL);
  watch(WATCH_FINISH,1,NULL);
  count_line(via,name,"delivered",free_miss ? &paid : &final);
  check_book(1);
  quiet_facilitator(&local.facilitator);
  REQUIRE(local.facilitator.totals.verifies == 1 &&
          local.facilitator.totals.submissions == (unsigned)!free_miss &&
          local.facilitator.totals.consumed == (unsigned)!free_miss);
  price_quiet();
  end_stack();
  if (free_miss) check_totals(16,0,0,0);
  else check_totals(18,1,1,1);
  price_close();
}
