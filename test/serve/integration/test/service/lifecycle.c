/* Held actor inputs go only to the private fixture companion. Select a
   single scenario. No user text, URL, path, deadline or PID is accepted. */
#define _DARWIN_C_SOURCE
#include "stack.h"
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

typedef enum { FAULT, EXPIRE, CANCEL, SHUT, CONCURRENT } Scenario;
typedef struct { const char *label, *source; Scenario mode; int status; } Job;
static const Job jobs[] = {
  {"worker-exit","bad-exit",FAULT,7},
  {"short-packet","short-body",FAULT,0},
  {"empty-packet","no-packet",FAULT,0},
  {"short-header","short-head",FAULT,0},
  {"bad-tag","bad-outcome",FAULT,0},
  {"long-packet","oversized",FAULT,0},
  {"trailing","extra",FAULT,0},
  {"writer-failed","overflow",FAULT,0},
  {"worker-failed","internal",FAULT,0},
  {"deadline","broker-limit",EXPIRE,-SIGKILL},
  {"eof-deadline","after-eof",EXPIRE,-SIGKILL},
  {"shutdown","hold",SHUT,-SIGKILL},
  {"duplicate","hold",CONCURRENT,-SIGKILL},
  {"session-cancel","hold",CANCEL,-SIGKILL}
};

static const ExpectedPrice quote = {"price 3 3 1 5 20 2 7 19\n","3","10000"};
static const ExpectedPrice paid = {"price 6 5 1 8 19 1 8 19\n","6","10000"};

static int run_actor(Hop via, const Ticket *t, const char *args) {
  Facilitator *p = &local.facilitator;
  PaymentText payload;
  int fd;
  REQUIRE(fixture_payload(t,&payload));
  plan_post(p,t,1,DO_VERIFY,HOLD_BODY);
  fd = call_tool(&local.api,via,"fmt",args,&payload);
  price_reply(&paid);
  watch(WATCH_PRICE,local.prices,paid.answer);
  watch(WATCH_VERIFY,p->child.port,NULL);
  on_request(p);
  before_body(p);
  want_silence(fd);
  count_line(via,"fmt","received",NULL);
  count_line(via,"fmt","verify",&paid);
  check_book(1);
  REQUIRE(p->totals.verifies == 1 && p->totals.accepted == 1 &&
          !p->totals.submissions && !p->totals.consumed);
  continue_post(p);
  finish_post(p,local.api.session);
  return fd;
}

static void another_client(int held, Hop via, const Ticket *t, const char *args) {
  Hop other = via == DIRECT ? MODERN : DIRECT;
  Ticket retry = *t;
  PaymentText payment;
  char *suffix;
  int fd;
  retry.carrier = other == DIRECT ? VIA_DIRECT : VIA_MCP;
  REQUIRE(fixture_payload(&retry,&payment));
  suffix = strstr(payment.data,"fa\",\"authorization\":");
  REQUIRE(suffix);
  memcpy(suffix,"FA",2);
  fd = call_tool(&local.api,other,"fmt",args,&payment);
  read_response(fd);
  want_busy(other);
  watch(WATCH_FIRST_WRITE,1,NULL);
  watch(WATCH_FINISH,1,NULL);
  count_line(other,"fmt","received",NULL);
  count_line(other,"fmt","unavailable",NULL);
  count_line(other,"fmt","delivered",NULL);
  check_book(1);
  want_silence(held);
  price_quiet();
  quiet_facilitator(&local.facilitator);
}

static void test_cancel(int held, const Access *other, const Ticket *t, const char *args) {
  int fd;
  REQUIRE(strcmp(other->session,local.api.session));
  send_cancel(other,0);
  complete_control();
  want_silence(held);
  send_cancel(&local.api,1);
  complete_control();
  want_silence(held);
  /* The second negotiated session can use the same typed numeric ID.
     Busy is a tool error. It cannot retire the first session's worker. */
  PaymentText p;
  REQUIRE(fixture_payload(t,&p));
  fd = call_tool(other,LEGACY,"fmt",args,&p);
  read_response(fd);
  want_busy(LEGACY);
  watch(WATCH_FIRST_WRITE,1,NULL);
  watch(WATCH_FINISH,1,NULL);
  count_line(LEGACY,"fmt","received",NULL);
  count_line(LEGACY,"fmt","unavailable",NULL);
  count_line(LEGACY,"fmt","delivered",NULL);
  check_book(1);
  want_silence(held);
  quiet_facilitator(&local.facilitator);
  price_quiet();
  send_cancel(&local.api,0);
  complete_control();
}

static void halted(void) {
  REQUIRE(local.service.pid > 0);
  record_line(JOURNAL_GATE,"terminate-owned-service");
  REQUIRE(!kill(local.service.pid,SIGTERM));
}

static void scenario(Hop via, const Job *j) {
  Ticket ticket;
  Access other = {0};
  char args[96];
  int n, fd;
  unsigned rows = 16;
  uint32_t worker;
  record_line(JOURNAL_CASE,j->label);
  record_bytes(JOURNAL_CASE,&via,sizeof via);
  begin_stack(price_open());
  if (j->mode == CANCEL) {
    REQUIRE(via == LEGACY);
    other.port = local.api.port;
    open_access(&other);
    REQUIRE(strcmp(other.session,local.api.session));
    complete_control();
    confirm_access(&other);
    complete_control();
    rows += 6;
  }
  ticket = local.base;
  ticket.carrier = via == DIRECT ? VIA_DIRECT : VIA_MCP;
  ticket.height = 3;
  ticket.tool = EXAMPLE_FMT;
  n = snprintf(args,sizeof args,"{\"source\":\"%s\"}",j->source);
  REQUIRE(n > 0 && (size_t)n < sizeof args);
  challenge_one(via,"fmt",args,&ticket,&quote);
  fd = run_actor(via,&ticket,args);
  worker = actor_start();
  if (j->mode == CANCEL) {
    test_cancel(fd,&other,&ticket,args);
    rows += 12;
  } else if (j->mode == SHUT || j->mode == CONCURRENT) {
    if (j->mode == CONCURRENT) {
      another_client(fd,via,&ticket,args);
      rows += 3;
    }
    want_silence(fd);
    halted();
    rows -= 3;
  }
  actor_end(worker,j->status);
  read_response(fd);
  if (j->mode == CANCEL) {
    want_error(via,"200 OK",
      "{\"error\":{\"kind\":\"cancelled\",\"message\":\"Tool cancelled\"}}",NULL);
  } else if (j->mode == EXPIRE) {
    want_error(via,"504 Gateway Timeout",
      "{\"error\":{\"kind\":\"timeout\",\"message\":\"Tool deadline exceeded\"}}",NULL);
  } else if (j->mode == FAULT) want_internal(via);
  else want_error(via,"503 Service Unavailable",
      "{\"error\":{\"kind\":\"unavailable\",\"message\":\"Service unavailable\"}}",NULL);
  watch(WATCH_FIRST_WRITE,1,NULL);
  watch(WATCH_FINISH,1,NULL);
  count_line(via,"fmt",j->mode == CANCEL ? "cancelled" : "unavailable",&paid);
  count_line(via,"fmt","delivered",&paid);
  price_quiet();
  quiet_facilitator(&local.facilitator);
  if (j->mode == SHUT || j->mode == CONCURRENT) {
    finish_stop();
  } else {
    check_book(1);
    if (j->mode == CANCEL) {
      retire_access(&other);
      complete_control();
      rows += 3;
    }
    /* A subsequent unpaid request proves that the slot was retired. */
    challenge_one(via,"fmt",args,&ticket,&quote);
    rows += 3;
    end_stack();
  }
  REQUIRE(local.facilitator.totals.verifies == 1 && !local.facilitator.totals.submissions &&
          !local.facilitator.totals.consumed);
  price_close();
  check_totals(rows,0,0,0);
}

int main(int argc, char **argv) {
  static const char *const hops[] = {"direct","modern","legacy"};
  if (argc != 3) return 2;
  for (unsigned i = 0; i < 3; ++i) {
    if (strcmp(argv[1],hops[i])) continue;
    for (size_t k = 0; k < sizeof jobs/sizeof jobs[0]; ++k) {
      if (strcmp(argv[2],jobs[k].label)) continue;
      if (jobs[k].mode == CANCEL && i != LEGACY) return 2;
      client_begin();
      scenario((Hop)i,jobs+k);
      client_finish();
      return printf("lifecycle %s %s verify 1 worker 1 submit 0 consume 0\n",
                    hops[i],jobs[k].label) > 0 ? 0 : 1;
    }
  }
  return 2;
}
