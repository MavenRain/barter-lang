/* One private service per invocation. The price peer is deliberately
   quiet except on the exact admitted calls below. */
#define _DARWIN_C_SOURCE
#include "stack.h"
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static const ExpectedPrice list = {"price 3 3 1 5 20 2 7 19\n","3","10000"};

static void wrote(void) {
  watch(WATCH_FIRST_WRITE,1,NULL);
  watch(WATCH_FINISH,1,NULL);
}

static void no_charge(Hop via) {
  count_line(via,"list-base","received",NULL);
  count_line(via,"list-base","unavailable",NULL);
  count_line(via,"list-base","delivered",NULL);
  check_book(1);
  price_quiet();
  quiet_facilitator(&local.facilitator);
}

static void free_offer(Hop via) {
  Ticket t = local.base;
  t.height = 3;
  t.carrier = via == DIRECT ? VIA_DIRECT : VIA_MCP;
  challenge_one(via,"list-base","{}",&t,&list);
}

static void rate(void) {
  static const Hop attempts[] = {
    MODERN,DIRECT,LEGACY,DIRECT,MODERN,LEGACY,DIRECT,MODERN,
    DIRECT,LEGACY,MODERN,LEGACY,DIRECT
  };
  for (unsigned i=0; i<sizeof attempts/sizeof attempts[0]; ++i) {
    Hop via = attempts[i];
    unsigned credit = i < 8 ? (7-i)*250 : i < 11 ? 249 : 0;
    int fd = call_tool(&local.api,via,"list-base","{}",NULL);
    watch(WATCH_DEBIT,credit,NULL);
    if (i < 8 || i == 11) {
      Ticket t = local.base;
      t.carrier = via == DIRECT ? VIA_DIRECT : VIA_MCP;
      t.height = 3;
      price_reply(&list);
      watch(WATCH_PRICE,local.prices,list.answer);
      read_response(fd);
      want_offer(via,&t);
      wrote();
      count_line(via,"list-base","received",NULL);
      count_line(via,"list-base","challenge",&list);
      count_line(via,"list-base","delivered",&list);
      check_book(1);
    } else {
      read_response(fd);
      want_limit(via);
      wrote();
      no_charge(via);
    }
  }
  send_cancel(&local.api,1);
  complete_control();
  check_totals(48,0,0,0);
}

static int partial(const char *prefix) {
  int fd = connect_local(local.api.port);
  record_line(JOURNAL_REQUEST,prefix);
  exact_write(fd,prefix,strlen(prefix));
  return fd;
}

static void malformed(int fd, const char *status, const char *allow) {
  read_response(fd);
  want_transport(status,allow);
  wrote();
  malformed_count();
  check_book(1);
  price_quiet();
  quiet_facilitator(&local.facilitator);
}

static void slots(void) {
  static const char finish[] = "TP/1.1\r\nHost: wrong.invalid\r\n\r\n";
  int held[7], fd;
  for (unsigned i=0; i<7; ++i) {
    held[i] = partial("POST /fmt HT");
    watch(WATCH_PARTIAL,i+1,NULL);
    want_silence(held[i]);
  }
  check_book(1);
  fd = call_tool(&local.api,DIRECT,"list-base","{}",NULL);
  read_response(fd);
  want_busy(DIRECT);
  wrote();
  no_charge(DIRECT);
  send_cancel(&local.api,1);
  complete_control();
  for (unsigned i=0; i<7; ++i) {
    want_silence(held[i]);
    record_bytes(JOURNAL_REQUEST,finish,sizeof finish-1);
    exact_write(held[i],finish,sizeof finish-1);
    malformed(held[i],"400 Bad Request",NULL);
  }
  free_offer(DIRECT);
  check_totals(36,0,0,0);
}

#define LEAD "POST /list-base HTTP/1.1\r\nHost: author.invalid\r\n"
#define JSON_LINE "Content-Type: application/json\r\n"
#define TWO "Content-Length: 2\r\n"
static const struct {
  const char *wire, *status, *allow;
  int half_close;
} frames[] = {
  {LEAD "Origin: https://wrong.invalid\r\n" JSON_LINE TWO "\r\n{}","403 Forbidden",NULL,0},
  {"POST /check HTTP/1.1\r\nHost: other.invalid\r\n" TWO "\r\n{}","400 Bad Request",NULL,0},
  {LEAD "Host: author.invalid\r\n" TWO "\r\n{}","400 Bad Request",NULL,0},
  {LEAD JSON_LINE TWO TWO "\r\n{}","400 Bad Request",NULL,0},
  {LEAD JSON_LINE "Transfer-Encoding: chunked\r\n\r\n","400 Bad Request",NULL,0},
  {LEAD JSON_LINE TWO "Content-Encoding: gzip\r\n\r\n{}","415 Unsupported Media Type",NULL,0},
  {LEAD "Content-Type: text/plain\r\n" TWO "\r\n{}","415 Unsupported Media Type",NULL,0},
  {LEAD JSON_LINE "Accept: text/plain\r\n" TWO "\r\n{}","406 Not Acceptable",NULL,0},
  {LEAD JSON_LINE "Expect: 100-continue\r\n" TWO "\r\n","417 Expectation Failed",NULL,0},
  {LEAD JSON_LINE "\r\n","411 Length Required",NULL,0},
  {LEAD JSON_LINE "Content-Length: 8388609\r\n\r\n","413 Content Too Large",NULL,0},
  {"GET /fmt HTTP/1.1\r\nHost: author.invalid\r\n\r\n","405 Method Not Allowed","POST",0},
  {"GET /mcp HTTP/1.1\r\nHost: author.invalid\r\n\r\n","405 Method Not Allowed","POST, DELETE",0},
  {"POST /missing HTTP/1.1\r\nHost: author.invalid\r\n\r\n","404 Not Found",NULL,0},
  {LEAD JSON_LINE TWO "\r\n{","400 Bad Request",NULL,1},
  {LEAD JSON_LINE TWO "\r\n{}" LEAD JSON_LINE TWO "\r\n{}","400 Bad Request",NULL,0}
};

static void framing(void) {
  for (unsigned i=0; i<sizeof frames/sizeof frames[0]; ++i) {
    int fd = partial(frames[i].wire);
    if (frames[i].half_close) REQUIRE(!shutdown(fd,SHUT_WR));
    malformed(fd,frames[i].status,frames[i].allow);
  }
  free_offer(MODERN);
  check_totals(57,0,0,0);
}

static void timeout_test(int body) {
  const char *prefix = body ? LEAD JSON_LINE TWO "\r\n{" : LEAD;
  uint64_t started = test_ms(), end;
  int fd = partial(prefix);
  want_silence(fd);
  malformed(fd,"408 Request Timeout",NULL);
  end = test_ms();
  REQUIRE(end >= started+4990 && end < started+5750);
  free_offer(LEGACY);
  check_totals(12,0,0,0);
}

int main(int argc, char **argv) {
  static const char *const cases[] = {"rate","slots","framing","header","body"};
  if (argc != 2) return 2;
  for (unsigned i=0; i<sizeof cases/sizeof cases[0]; ++i) {
    if (strcmp(argv[1],cases[i])) continue;
    client_begin();
    record_line(JOURNAL_CASE,cases[i]);
    begin_stack(price_open());
    if (!i) rate();
    else if (i == 1) slots();
    else if (i == 2) framing();
    else timeout_test(i == 4);
    REQUIRE(!local.facilitator.totals.verifies && !local.facilitator.totals.submissions &&
            !local.facilitator.totals.consumed);
    quiet_facilitator(&local.facilitator);
    price_quiet();
    end_stack();
    price_close();
    client_finish();
    return printf("pressure %s verification 0 submission 0 consumption 0\n",cases[i]) > 0 ? 0 : 1;
  }
  return 2;
}
