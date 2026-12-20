/* Same direct fmt traffic, same real worker, same tiny TCP buffers.
   Change only when the client starts reading the confirmed answer. */
#include "stack.h"
#include <stdio.h>
#include <string.h>

static const ExpectedPrice quote = {"price 3 3 1 5 20 2 7 19\n","3","10000"};
static const ExpectedPrice paid = {"price 6 5 1 8 19 1 8 19\n","6","10000"};
static const ExpectedPrice last = {"price 9 8 1 8 17 1 8 17\n","9","10000"};

static char comment[196608+1], arguments[200000], full[200000];

static void fixture(void) {
  static const char suffix[] = "\\ndef paidAt : Height := htSucc htZero\\n";
  int n;
  memset(comment,'z',sizeof comment-1);
  n = snprintf(arguments,sizeof arguments,"{\"source\":\"-- %s%s\"}",comment,suffix);
  REQUIRE(n > 0 && (size_t)n < sizeof arguments);
  n = snprintf(full,sizeof full,
      "{\"isError\":false,\"structuredContent\":{\"text\":\"-- %s%s\","
      "\"changed\":false,\"firstDifferenceLine\":null}}",comment,suffix);
  REQUIRE(n > 0 && (size_t)n < sizeof full);
}

static int start_job(const Ticket *ticket) {
  Facilitator *p = &local.facilitator;
  PaymentText payload;
  int fd;
  plan_post(p,ticket,1,DO_VERIFY,HOLD_BODY);
  REQUIRE(fixture_payload(ticket,&payload));
  fd = send_large(&local.api,arguments,&payload);
  price_reply(&paid);
  watch(WATCH_PRICE,local.prices,paid.answer);
  watch(WATCH_VERIFY,p->child.port,NULL);
  on_request(p);
  before_body(p);
  want_silence(fd);
  count_line(DIRECT,"fmt","received",NULL);
  count_line(DIRECT,"fmt","verify",&paid);
  check_book(1);
  continue_post(p);
  finish_post(p,local.api.session);
  REQUIRE(p->totals.verifies == 1 && p->totals.accepted == 1 &&
          !p->totals.submissions && !p->totals.consumed);
  author_events();
  count_line(DIRECT,"fmt","complete",&paid);
  want_silence(fd);
  return fd;
}

static void confirm_job(int fd, const Ticket *ticket) {
  Facilitator *p = &local.facilitator;
  plan_post(p,ticket,1,DO_SETTLE,HOLD_BODY);
  price_reply(&last);
  watch(WATCH_PRICE,local.prices,last.answer);
  watch(WATCH_DURABLE,1,NULL);
  watch(WATCH_SETTLE,p->child.port,NULL);
  on_request(p);
  before_body(p);
  REQUIRE(p->totals.submissions == 1 && p->totals.consumed == 1 && p->totals.accepted == 2);
  count_line(DIRECT,"fmt","submit",&last);
  check_book(1);
  want_silence(fd);
  continue_post(p);
  finish_post(p,local.api.session);
  check_receipt(p);
  watch(WATCH_CONFIRMED,1,NULL);
  count_line(DIRECT,"fmt","confirmed",&last);
}

static void run(int stalled) {
  Ticket ticket;
  int fd;
  size_t prefix;
  begin_stack(price_open());
  ticket = local.base;
  ticket.height = 3;
  ticket.carrier = VIA_DIRECT;
  ticket.tool = EXAMPLE_FMT;
  /* Unpaid requests never expose or evaluate the source. */
  challenge_one(DIRECT,"fmt",arguments,&ticket,&quote);
  fd = start_job(&ticket);
  confirm_job(fd,&ticket);
  watch(WATCH_FIRST_WRITE,1,NULL);
  prefix = strlen(full);
  if (stalled) {
    prefix = blocked_output(prefix);
    watch(WATCH_FINISH,0,NULL);
  }
  check_prefix(fd,full,local.facilitator.proof,prefix);
  if (!stalled) watch(WATCH_FINISH,1,NULL);
  count_line(DIRECT,"fmt",stalled ? "delivery-failed" : "delivered",&last);
  check_book(1);
  price_quiet();
  quiet_facilitator(&local.facilitator);
  REQUIRE(local.facilitator.totals.verifies == 1 &&
          local.facilitator.totals.submissions == 1 &&
          local.facilitator.totals.consumed == 1);
  /* Same endpoint after the slot has been released. */
  challenge_one(DIRECT,"fmt","{\"source\":\"\"}",&ticket,&quote);
  end_stack();
  price_close();
  check_totals(21,1,1,1);
}

int main(int argc, char **argv) {
  if (argc != 2 || (strcmp(argv[1],"consume") && strcmp(argv[1],"stall"))) return 2;
  client_begin();
  record_line(JOURNAL_CASE,argv[1]);
  fixture();
  run(!strcmp(argv[1],"stall"));
  client_finish();
  return printf("delivery %s verified 1 submitted 1 confirmed 1 consumed 1\n",argv[1]) > 0 ? 0 : 1;
}
