/* Additional integration cases. Link in place of cases.c. Nothing here
   changes the earlier replay, proof, lookup or formatting expectations. */
#include "edges.h"
#include <stdio.h>
#include <string.h>

#include "trials.inc"

static const ExpectedPrice low = {"price 3 3 1 5 20 2 7 19\n","3","10000"};
static const ExpectedPrice high = {"price 3 3 2 7 19 1 5 20\n","3","20000"};
static const ExpectedPrice up = {"price 4 3 2 7 19 2 7 19\n","4","20000"};
static const ExpectedPrice down = {"price 4 3 1 5 20 1 5 20\n","4","10000"};
const ExpectedPrice after_submit = {"price 5 4 2 6 19 2 6 19\n","5","20000"};
static const ExpectedPrice bad = {"price 4 3 2 7 19 2 7 21\n",NULL,NULL};

void read_price(const ExpectedPrice *price) {
  if (price) price_reply(price);
  watch(WATCH_PRICE,local.prices,price ? price->answer : NULL);
}

void unavailable(Hop via) {
  want_error(via,"503 Service Unavailable",
             "{\"error\":{\"kind\":\"unavailable\",\"message\":\"Service unavailable\"}}",NULL);
}

void success_written(Attempt *a, const ExpectedPrice *price) {
  watch(WATCH_FIRST_WRITE,1,NULL);
  watch(WATCH_FINISH,1,NULL);
  count_line(a->via,a->example.tool,"delivered",price);
  check_book(1);
}

void price_changed(Attempt *a, const ExpectedPrice *price) {
  Ticket next = a->ticket;
  next.height = 4;
  next.cents = a->trial->down ? 1 : 2;
  REQUIRE(next.cents != a->ticket.cents && price == (a->trial->down ? &down : &up));
  read_response(a->fd);
  want_offer(a->via,&next);
  count_line(a->via,a->example.tool,"reprice",price);
  count_line(a->via,a->example.tool,"challenge",price);
  success_written(a,price);
}

static void failed_price(Attempt *a, int final) {
  const ExpectedPrice *known = final ? a->paid : NULL;
  read_price(a->trial->mode == BAD_JSON ? &bad : NULL);
  read_response(a->fd);
  if (a->trial->mode == BAD_JSON) want_bad_price(a->via);
  else unavailable(a->via);
  count_line(a->via,a->example.tool,"unavailable",known);
  success_written(a,known);
}

static void paid_attempt(Attempt *a) {
  const Trial *t = a->trial;
  const char *name = a->example.tool;
  PaymentText payment;
  if (t->boundary == NO_FIRST && t->mode == DISCONNECT_BEFORE) price_offline();
  REQUIRE(fixture_payload(&a->ticket,&payment));
  if (t->verifies)
    plan_post(&local.facilitator,&a->ticket,1,DO_VERIFY,
              t->boundary == BREAK_VERIFY ? t->mode : HOLD_BODY);
  a->fd = call_tool(&local.api,a->via,name,a->example.arguments,&payment);
  count_line(a->via,name,"received",NULL);
  if (t->boundary == NO_FIRST) {
    failed_price(a,0);
    return;
  }
  read_price(a->paid);
  if (t->boundary == CHANGE_FIRST) {
    price_changed(a,a->paid);
    return;
  }
  verify_phase(a);
  if (t->boundary == BREAK_VERIFY) return;
  if (t->boundary == NO_LAST) {
    failed_price(a,1);
    return;
  }
  if (t->boundary == CHANGE_LAST) {
    read_price(a->last);
    price_changed(a,a->last);
    return;
  }
  submit_phase(a);
  if (t->boundary == REPLAY_OTHER) retry_other(a);
  if (t->boundary == CHANGE_AFTER) {
    /* A separate, later challenge proves the new head can be observed. */
    Ticket latest = a->ticket;
    latest.height = 5;
    latest.cents = 2;
    challenge_one(a->via,name,a->example.arguments,&latest,&after_submit);
  }
}

static void edge_case(Hop via, const Trial *t) {
  Attempt a = {0};
  int diagnostic = t->boundary == CHANGE_LAST;
  StubTotals *s = &local.facilitator.totals;
  REQUIRE(paid_example(&a.example,diagnostic ? UNFINISHED : ALL_BASE));
  REQUIRE(a.example.outcome == (diagnostic ? DIAGNOSTIC : ANSWER));
  a.via = via;
  a.trial = t;
  a.quoted = t->down ? &high : &low;
  a.paid = t->boundary == CHANGE_FIRST ? (t->down ? &down : &up) : a.quoted;
  a.last = t->boundary == CHANGE_LAST ? (t->down ? &down : &up) : &down;
  record_line(JOURNAL_CASE,t->name);
  record_bytes(JOURNAL_CASE,&via,sizeof via);
  begin_stack(price_open());
  a.ticket = local.base;
  a.ticket.carrier = via == DIRECT ? VIA_DIRECT : VIA_MCP;
  a.ticket.tool = diagnostic ? EXAMPLE_FMT : EXAMPLE_LIST;
  a.ticket.height = 3;
  a.ticket.cents = t->down ? 2 : 1;
  challenge_one(via,a.example.tool,a.example.arguments,&a.ticket,a.quoted);
  price_quiet();
  paid_attempt(&a);
  if (t->boundary == UNCLEAR) {
    stopped_stack(1);
    check_blocked_restart();
  } else {
    price_quiet();
    end_stack();
  }
  price_close();
  REQUIRE(s->verifies == t->verifies && a.started == t->workers &&
          s->submissions + (t->boundary == UNCLEAR && t->mode == DISCONNECT_BEFORE)
            == t->submits && s->consumed == t->consumes);
  check_totals(t->rows,t->submits,t->confirmations,t->confirmations);
}

int main(int argc, char **argv) {
  static const char *const via[] = {"direct","modern","legacy"};
  if (argc != 3 || !paid_examples_ready()) return 2;
  for (unsigned i = 0; i < 3; ++i) {
    if (strcmp(via[i],argv[1])) continue;
    for (size_t j = 0; j < sizeof trials/sizeof trials[0]; ++j) {
      const Trial *t = trials+j;
      if (strcmp(t->name,argv[2])) continue;
      client_begin();
      edge_case((Hop)i,t);
      client_finish();
      return printf("edge %s %s rows %u verify %u work %u submit %u paid %u consume %u\n",
                    via[i],t->name,t->rows,t->verifies,t->workers,t->submits,
                    t->confirmations,t->consumes) > 0 ? 0 : 1;
    }
  }
  return 2;
}
