/* A valid unpaid request, independent single changes, then the unchanged
   payload. The peer rejects the restored payment at verification. */
#include "stack.h"
#include <stdio.h>
#include <string.h>
#include <time.h>

static const ExpectedPrice at_three = {"price 3 3 1 5 20 2 7 19\n","3","10000"};
static const ExpectedPrice renewed = {"price 5 4 1 7 19 1 7 19\n","5","10000"};
static const struct {
  const char *key, *before, *after;
} mutations[] = {
  {"version","\"x402Version\":2","\"x402Version\":1"},
  {"required","\"maxTimeoutSeconds\":60,",""},
  {"schema","\"minimum\":1","\"minimum\":2"},
  {"timeout-type","\"maxTimeoutSeconds\":60","\"maxTimeoutSeconds\":\"60\""},
  {"decimal","\"amount\":\"10000\"","\"amount\":\"010000\""},
  {"decoded-key","\"x402Version\":2","\"x402Version\":2,\"x402Versi\\u006fn\":2"}
};

static void change(PaymentText *copy, unsigned row) {
  const char *from = mutations[row].before, *to = mutations[row].after;
  size_t a = strlen(from), b = strlen(to);
  char *at = strstr(copy->data,from);
  REQUIRE(at && !strstr(at+a,from) && copy->len == strlen(copy->data) &&
          copy->len >= a && copy->len-a+b < sizeof copy->data);
  memmove(at+b,at+a,strlen(at+a)+1);
  memcpy(at,to,b);
  copy->len = copy->len-a+b;
  REQUIRE(strlen(copy->data) == copy->len);
  record_line(JOURNAL_CASE,mutations[row].key);
}

static void finish(void) {
  watch(WATCH_FIRST_WRITE,1,NULL);
  watch(WATCH_FINISH,1,NULL);
  check_book(1);
  price_quiet();
  quiet_facilitator(&local.facilitator);
}

static void reject_one(int fd, Hop via, int mixed, int duplicate) {
  const char *error = "";
  if (duplicate && via != DIRECT) {
    error = via == MODERN ?
      "{\"jsonrpc\":\"2.0\",\"id\":\"a\\u0000\\\"\\\\\",\"error\":{\"code\":-32600,\"message\":\"Invalid Request\"}}" :
      "{\"jsonrpc\":\"2.0\",\"id\":-0,\"error\":{\"code\":-32600,\"message\":\"Invalid Request\"}}";
  }
  rpc_expect(fd,"400 Bad Request",error);
  if ((mixed || duplicate) && via != DIRECT) malformed_count();
  else {
    count_line(via,"none","received",NULL);
    count_line(via,"none","malformed",NULL);
    count_line(via,"none","delivered",NULL);
  }
  finish();
  REQUIRE(!local.facilitator.totals.verifies && !local.facilitator.totals.submissions &&
          !local.facilitator.totals.consumed && !local.facilitator.totals.replies);
}

static void verify_restored(Hop via, const Ticket *ticket, const PaymentText *p) {
  Facilitator *peer = &local.facilitator;
  Ticket new_offer = *ticket;
  time_t now = time(NULL);
  int fd;
  REQUIRE(now > 0 && ticket->after < (uint64_t)now && (uint64_t)now < ticket->before &&
          ticket->before-(uint64_t)now <= 60);
  record_line(JOURNAL_CASE,"restored");
  plan_post(peer,ticket,1,DO_VERIFY,REJECT);
  fd = call_tool(&local.api,via,"list-base","{}",p);
  count_line(via,"list-base","received",NULL);
  price_reply(&at_three);
  watch(WATCH_PRICE,local.prices,at_three.answer);
  count_line(via,"list-base","verify",&at_three);
  watch(WATCH_VERIFY,peer->child.port,NULL);
  on_request(peer);
  finish_post(peer,local.api.session);
  REQUIRE(peer->totals.verifies == 1 && peer->totals.denied == 1 &&
          !peer->totals.accepted && !peer->totals.submissions &&
          !peer->totals.consumed && peer->totals.replies == 1 &&
          !peer->totals.invalid && !peer->totals.framing_errors &&
          !peer->totals.different && !peer->totals.dropped);
  now = time(NULL);
  REQUIRE(now > 0 && ticket->after < (uint64_t)now && (uint64_t)now < ticket->before);
  REQUIRE(!strncmp(peer->proof,"{\"isValid\":false,",sizeof "{\"isValid\":false,"-1));
  count_line(via,"list-base","verify-denied",&at_three);
  price_reply(&renewed);
  watch(WATCH_PRICE,local.prices,renewed.answer);
  new_offer.height = 5;
  read_response(fd);
  want_decline(via,&new_offer,NULL);
  count_line(via,"list-base","challenge",&renewed);
  count_line(via,"list-base","delivered",&renewed);
  finish();
}

#include "mutation_cases.inc"
