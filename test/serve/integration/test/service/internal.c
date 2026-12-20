/* Receipt admission at its exact bound and one byte short. The third
   test closes only the owner's write channel to a held test worker. */
#define _DARWIN_C_SOURCE
#include "stack.h"
#include <signal.h>
#include <stdio.h>
#include <string.h>

typedef enum { EXACT_ROOM, SHORT_ROOM, LOST_OWNER } InternalCase;
static const ExpectedPrice quote = {"price 3 3 1 5 20 2 7 19\n","3","10000"};
static const ExpectedPrice paid = {"price 6 5 1 8 19 1 8 19\n","6","10000"};
static const ExpectedPrice final = {"price 9 8 1 8 17 1 8 17\n","9","10000"};

static int verify_job(Hop via, const Ticket *ticket, const char *tool, const char *args) {
  Facilitator *p = &local.facilitator;
  PaymentText data;
  int fd;
  plan_post(p,ticket,1,DO_VERIFY,HOLD_BODY);
  REQUIRE(fixture_payload(ticket,&data));
  fd = call_tool(&local.api,via,tool,args,&data);
  price_reply(&paid);
  watch(WATCH_PRICE,local.prices,paid.answer);
  watch(WATCH_VERIFY,p->child.port,NULL);
  on_request(p);
  before_body(p);
  want_silence(fd);
  count_line(via,tool,"received",NULL);
  count_line(via,tool,"verify",&paid);
  check_book(1);
  continue_post(p);
  finish_post(p,local.api.session);
  REQUIRE(p->totals.verifies == 1 && p->totals.accepted == 1 &&
          !p->totals.submissions && !p->totals.consumed);
  return fd;
}

static void good(Hop via, int fd, const Ticket *ticket, const PaidExpected *ex) {
  Facilitator *p = &local.facilitator;
  count_line(via,ex->tool,"complete",&paid);
  plan_post(p,ticket,1,DO_SETTLE,HOLD_BODY);
  price_reply(&final);
  watch(WATCH_PRICE,local.prices,final.answer);
  watch(WATCH_DURABLE,1,NULL);
  watch(WATCH_SETTLE,p->child.port,NULL);
  on_request(p);
  before_body(p);
  count_line(via,ex->tool,"submit",&final);
  check_book(1);
  want_silence(fd);
  REQUIRE(p->totals.accepted == 2 && p->totals.submissions == 1 && p->totals.consumed == 1);
  continue_post(p);
  finish_post(p,local.api.session);
  check_receipt(p);
  watch(WATCH_CONFIRMED,1,NULL);
  count_line(via,ex->tool,"confirmed",&final);
  read_response(fd);
  want_object(via,ex,p->proof);
  watch(WATCH_FIRST_WRITE,1,NULL);
  watch(WATCH_FINISH,1,NULL);
  count_line(via,ex->tool,"delivered",&final);
  check_book(1);
  quiet_facilitator(p);
  price_quiet();
  end_stack();
  check_totals(18,1,1,1);
}

static void refused(Hop via, int fd, const char *tool, int halt) {
  read_response(fd);
  want_internal(via);
  watch(WATCH_FIRST_WRITE,1,NULL);
  watch(WATCH_FINISH,1,NULL);
  count_line(via,tool,"unavailable",&paid);
  count_line(via,tool,"delivered",&paid);
  quiet_facilitator(&local.facilitator);
  price_quiet();
  if (halt) {
    finish_failed_service();
    check_totals(13,0,0,0);
  } else {
    check_book(1);
    end_stack();
    check_totals(16,0,0,0);
  }
  REQUIRE(!local.facilitator.totals.submissions && !local.facilitator.totals.consumed);
}

static void scenario(Hop via, InternalCase kind) {
  PaidExpected ex;
  int lost = kind == LOST_OWNER;
  Ticket ticket;
  const char *tool, *args;
  int fd;
  uint32_t worker;
  REQUIRE(paid_example(&ex,HINT) && ex.outcome == ANSWER);
  tool = lost ? "fmt" : ex.tool;
  args = lost ? "{\"source\":\"hold\"}" : ex.arguments;
  begin_stack(price_open());
  ticket = local.base;
  ticket.carrier = via == DIRECT ? VIA_DIRECT : VIA_MCP;
  ticket.tool = lost ? EXAMPLE_FMT : EXAMPLE_EXPLAIN;
  ticket.height = 3;
  challenge_one(via,tool,args,&ticket,&quote);
  fd = verify_job(via,&ticket,tool,args);
  worker = actor_start();
  if (lost) watch(WATCH_PARENT_LOSS,worker,NULL);
  actor_end(worker,lost ? -SIGKILL : 0);
  if (!lost) watch(WATCH_ROOM,kind == EXACT_ROOM,NULL);
  if (kind == EXACT_ROOM) good(via,fd,&ticket,&ex);
  else refused(via,fd,tool,lost);
  REQUIRE(local.facilitator.totals.verifies == 1);
  price_close();
}

int main(int argc, char **argv) {
  static const char *const hops[] = {"direct","modern","legacy"};
  static const char *const names[] = {"exact","short","lost"};
  if (argc != 3 || !paid_examples_ready()) return 2;
  for (unsigned i=0; i<3; ++i) {
    if (strcmp(hops[i],argv[1])) continue;
    for (unsigned j=0; j<3; ++j) {
      if (strcmp(names[j],argv[2])) continue;
      client_begin();
      record_line(JOURNAL_CASE,hops[i]);
      record_line(JOURNAL_CASE,names[j]);
      scenario((Hop)i,(InternalCase)j);
      client_finish();
      return printf("internal %s %s verify 1 worker 1 consumed %u\n",
                    hops[i],names[j],j == EXACT_ROOM ? 1u : 0u) > 0 ? 0 : 1;
    }
  }
  return 2;
}
