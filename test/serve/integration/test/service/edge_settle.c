#define _DARWIN_C_SOURCE
#include "edges.h"
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void pending_proof(const char *p) {
  static const char begin[] = "{\"success\":false,\"transaction\":\"0x74";
  static const char tail[] =
    "\",\"network\":\"eip155:84532\",\"errorReason\":\"settlement_pending\"}";
  size_t n = sizeof begin-1;
  REQUIRE(!strncmp(p,begin,n) && strspn(p+n,"0123456789abcdef") == 62 &&
          !strcmp(p+n+62,tail));
}

static void ambiguous(Attempt *a, uint64_t elapsed) {
  Facilitator *p = &local.facilitator;
  const char *reference = NULL;
  ReplyMode mode = a->trial->mode;
  REQUIRE(p->totals.consumed == a->trial->consumes);
  if (mode == DROP || mode == DISCONNECT_BEFORE || mode == UNTIL_EOF) {
    REQUIRE(p->totals.dropped == 1 && !p->proof[0]);
    if (mode == UNTIL_EOF) REQUIRE(elapsed >= 2900 && elapsed < 3500);
  }
  if (mode == PENDING) {
    pending_proof(p->proof);
    reference = p->proof;
  }
  count_line(a->via,a->example.tool,"unresolved",a->last);
  read_response(a->fd);
  want_error(a->via,"502 Bad Gateway",
             "{\"error\":{\"kind\":\"settlement_unresolved\","
             "\"message\":\"Settlement was not confirmed\"}}",reference);
  watch(WATCH_FIRST_WRITE,1,NULL);
  watch(WATCH_FINISH,1,NULL);
  /* The log must stop at unresolved. No delivery line or automatic
     reconciliation may be appended to this book, even on restart. */
}

static void disconnect_client(Attempt *a) {
  struct linger reset = {1,0};
  REQUIRE(!setsockopt(a->fd,SOL_SOCKET,SO_LINGER,&reset,sizeof reset) && !close(a->fd));
  a->fd = -1;
  record_line(JOURNAL_GATE,"caller-reset-during-settlement");
  watch(WATCH_LOST,1,NULL);
}

static void confirmed(Attempt *a) {
  check_receipt(&local.facilitator);
  watch(WATCH_CONFIRMED,1,NULL);
  count_line(a->via,a->example.tool,"confirmed",a->last);
  if (a->trial->boundary == REMOVE_CALLER) {
    REQUIRE(a->fd == -1);
    watch(WATCH_FINISH,0,NULL);
    count_line(a->via,a->example.tool,"delivery-failed",a->last);
    check_book(1);
    return;
  }
  read_response(a->fd);
  want_object(a->via,&a->example,local.facilitator.proof);
  success_written(a,a->last);
}

void submit_phase(Attempt *a) {
  Facilitator *p = &local.facilitator;
  const Trial *t = a->trial;
  uint64_t start;
  want_silence(a->fd);
  plan_post(p,&a->ticket,1,DO_SETTLE,t->mode);
  read_price(a->last);
  watch(WATCH_DURABLE,1,NULL);
  watch(WATCH_SETTLE,p->child.port,NULL);
  start = test_ms();
  on_request(p);
  count_line(a->via,a->example.tool,"submit",a->last);
  if (t->mode == HOLD_BODY) {
    before_body(p);
    REQUIRE(p->totals.submissions == 1 && p->totals.consumed == 1 &&
            p->totals.accepted == 2);
    check_book(1);
    want_silence(a->fd);
    if (t->boundary == REMOVE_CALLER) disconnect_client(a);
    if (t->boundary == CHANGE_AFTER) price_install(&after_submit);
    continue_post(p);
  }
  finish_post(p,local.api.session);
  if (t->boundary == UNCLEAR) ambiguous(a,test_ms()-start);
  else if (t->boundary == DECLINE) {
    REQUIRE(!p->totals.consumed && p->totals.denied == 1 && p->totals.accepted == 1);
    denial_result(a,1);
  } else confirmed(a);
}

void retry_other(Attempt *a) {
  static const char mark[] = "\"signature\":\"0x";
  Hop other = a->via == DIRECT ? MODERN : DIRECT;
  Ticket again = a->ticket;
  PaymentText payment;
  char *sig;
  int fd;
  price_quiet();
  quiet_facilitator(&local.facilitator);
  again.carrier = other == DIRECT ? VIA_DIRECT : VIA_MCP;
  REQUIRE(fixture_payload(&again,&payment));
  sig = strstr(payment.data,mark);
  REQUIRE(sig);
  sig += sizeof mark-1;
  REQUIRE(strlen(sig) > 130 && !memcmp(sig+128,"fa\"",3));
  memcpy(sig+128,"FA",2);
  fd = call_tool(&local.api,other,a->example.tool,a->example.arguments,&payment);
  read_price(a->last);
  read_response(fd);
  want_error(other,"503 Service Unavailable",
             "{\"error\":{\"kind\":\"duplicate_payment\","
             "\"message\":\"Payment already reserved\"}}",NULL);
  watch(WATCH_FIRST_WRITE,1,NULL);
  watch(WATCH_FINISH,1,NULL);
  count_line(other,a->example.tool,"received",NULL);
  count_line(other,a->example.tool,"unavailable",a->last);
  count_line(other,a->example.tool,"delivered",a->last);
  check_book(1);
  quiet_facilitator(&local.facilitator);
}
