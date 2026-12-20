/* Private settlement tests with the ordinary list-base worker. Each
   fault uses its own separately built companion service image. */
#define _DARWIN_C_SOURCE
#include "stack.h"
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>

typedef enum {
  CANCEL_LATE, SHUT_LATE, BEFORE_SPACE, AFTER_SPACE, EXPIRE_FINAL
} BoundaryCase;
static const ExpectedPrice offer = {"price 3 3 1 5 20 2 7 19\n","3","10000"};
static const ExpectedPrice price = {"price 6 5 1 8 19 1 8 19\n","6","10000"};
static const ExpectedPrice final = {"price 9 8 1 8 17 1 8 17\n","9","10000"};

static int verified(Hop via, const Ticket *ticket, const PaidExpected *example) {
  Facilitator *p = &local.facilitator;
  PaymentText payment;
  int fd;
  REQUIRE(fixture_payload(ticket,&payment));
  plan_post(p,ticket,1,DO_VERIFY,HOLD_BODY);
  fd = call_tool(&local.api,via,example->tool,example->arguments,&payment);
  price_reply(&price);
  watch(WATCH_PRICE,local.prices,price.answer);
  watch(WATCH_VERIFY,p->child.port,NULL);
  on_request(p);
  before_body(p);
  want_silence(fd);
  count_line(via,example->tool,"received",NULL);
  count_line(via,example->tool,"verify",&price);
  check_book(1);
  continue_post(p);
  finish_post(p,local.api.session);
  REQUIRE(p->totals.verifies == 1 && p->totals.accepted == 1 &&
          !p->totals.submissions && !p->totals.consumed);
  author_events();
  count_line(via,example->tool,"complete",&price);
  want_silence(fd);
  return fd;
}

static void pre_submit(Hop via, BoundaryCase which, int fd) {
  if (which == BEFORE_SPACE) {
    watch(WATCH_COUNT_FAULT,ENOSPC,"submit");
    read_response(fd);
    want_error(via,"503 Service Unavailable",
               "{\"error\":{\"kind\":\"unavailable\",\"message\":\"Service unavailable\"}}",NULL);
  } else {
    REQUIRE(which == EXPIRE_FINAL);
    watch(WATCH_CLOCK_EXPIRED,1,NULL);
    read_response(fd);
    want_error(via,"503 Service Unavailable",
               "{\"error\":{\"kind\":\"payment_expired\",\"message\":\"Payment expired\"}}",NULL);
    count_line(via,"list-base","unavailable",&final);
  }
  watch(WATCH_FIRST_WRITE,1,NULL);
  watch(WATCH_FINISH,1,NULL);
  if (which == BEFORE_SPACE) {
    finish_failed_service();
    check_totals(12,0,0,0);
  } else {
    count_line(via,"list-base","delivered",&final);
    check_book(1);
    end_stack();
    check_totals(17,0,0,0);
  }
  REQUIRE(!local.facilitator.totals.consumed && !local.facilitator.totals.submissions);
}

static void submitted(Hop via, BoundaryCase which, int fd, const PaidExpected *example) {
  Facilitator *p = &local.facilitator;
  const char *name = example->tool;
  watch(WATCH_DURABLE,1,NULL);
  watch(WATCH_SETTLE,p->child.port,NULL);
  on_request(p);
  before_body(p);
  REQUIRE(p->totals.submissions == 1 && p->totals.consumed == 1 && p->totals.accepted == 2);
  count_line(via,name,"submit",&final);
  check_book(1);
  want_silence(fd);
  if (which == CANCEL_LATE) {
    REQUIRE(via == LEGACY);
    send_cancel(&local.api,0);
    watch(WATCH_FIRST_WRITE,1,NULL);
    watch(WATCH_FINISH,1,NULL);
    /* No event may break up the submit/disposition pair. */
    check_book(1);
  } else if (which == SHUT_LATE) {
    REQUIRE(local.service.pid > 0 && !kill(local.service.pid,SIGTERM));
    watch(WATCH_DRAIN,1,NULL);
    check_book(1);
  } else REQUIRE(which == AFTER_SPACE);
  price_quiet();
  want_silence(fd);
  continue_post(p);
  finish_post(p,local.api.session);
  check_receipt(p);
  watch(WATCH_CONFIRMED,1,NULL);
  if (which == AFTER_SPACE) watch(WATCH_COUNT_FAULT,ENOSPC,"confirmed");
  else count_line(via,name,"confirmed",&final);
  if (which == CANCEL_LATE) control_count(LEGACY);
  read_response(fd);
  want_object(via,example,p->proof);
  watch(WATCH_FIRST_WRITE,1,NULL);
  watch(WATCH_FINISH,1,NULL);
  if (which == AFTER_SPACE) {
    /* The caller has a receipt. The durable book has an open marker
       and must independently stop admission when reopened. */
    stopped_stack(1);
    check_blocked_restart();
    check_totals(13,1,0,0);
  } else {
    count_line(via,name,"delivered",&final);
    if (which == SHUT_LATE) {
      finish_stop();
      check_totals(15,1,1,1);
    } else {
      check_book(1);
      end_stack();
      check_totals(21,1,1,1);
    }
  }
  REQUIRE(p->totals.verifies == 1 && p->totals.submissions == 1 && p->totals.consumed == 1);
}

static void run(Hop via, BoundaryCase which) {
  PaidExpected example;
  Ticket ticket;
  int fd;
  int free_case = which == BEFORE_SPACE || which == EXPIRE_FINAL;
  REQUIRE(paid_example(&example,ALL_BASE) && example.outcome == ANSWER);
  record_bytes(JOURNAL_CASE,&via,sizeof via);
  record_bytes(JOURNAL_CASE,&which,sizeof which);
  begin_stack(price_open());
  ticket = local.base;
  ticket.height = 3;
  ticket.carrier = via == DIRECT ? VIA_DIRECT : VIA_MCP;
  challenge_one(via,example.tool,example.arguments,&ticket,&offer);
  fd = verified(via,&ticket,&example);
  if (!free_case) plan_post(&local.facilitator,&ticket,1,DO_SETTLE,HOLD_BODY);
  price_reply(&final);
  watch(WATCH_PRICE,local.prices,final.answer);
  if (free_case) pre_submit(via,which,fd);
  else submitted(via,which,fd,&example);
  REQUIRE(local.facilitator.totals.verifies == 1);
  price_close();
}

int main(int argc, char **argv) {
  static const char *const hops[] = {"direct","modern","legacy"};
  static const char *const cases[] = {"cancel","shutdown","no-marker","lost-final","expiry"};
  if (argc != 3 || !paid_examples_ready()) return 2;
  for (unsigned i=0; i<3; ++i) {
    if (strcmp(hops[i],argv[1])) continue;
    for (unsigned j=0; j<sizeof cases/sizeof cases[0]; ++j) {
      if (strcmp(cases[j],argv[2])) continue;
      if (j == CANCEL_LATE && i != LEGACY) return 2;
      client_begin();
      run((Hop)i,(BoundaryCase)j);
      client_finish();
      return printf("late %s %s verify 1 worker 1 consumed %u\n",hops[i],cases[j],
                    j == BEFORE_SPACE || j == EXPIRE_FINAL ? 0u : 1u)>0 ? 0 : 1;
    }
  }
  return 2;
}
