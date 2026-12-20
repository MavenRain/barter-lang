#define _DARWIN_C_SOURCE
#include "stack.h"
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <sys/wait.h>
#include <unistd.h>

Stack local;
static unsigned calls;
static uint64_t credited;

static WatchEvent next_watch(WatchKind expected) {
  WatchEvent event;
  read_exact(local.watcher,&event,sizeof event);
  record_bytes(JOURNAL_LIFECYCLE,&event,sizeof event);
  ++local.order;
  REQUIRE(event.order == local.order && event.kind == (uint32_t)expected &&
          event.bytes <= sizeof event.data);
  for (size_t i = event.bytes; i < sizeof event.data; ++i) REQUIRE(!event.data[i]);
  return event;
}

void watch(WatchKind kind, uint32_t expected, const char *text) {
  WatchEvent e = next_watch(kind);
  size_t n = text ? strlen(text) : 0;
  REQUIRE(e.value == expected && e.bytes == n && (!n || !memcmp(e.data,text,n)));
}

void author_events(void) {
  WatchEvent start = next_watch(WATCH_START), end = next_watch(WATCH_REAP);
  uint32_t status;
  REQUIRE(start.value > 0 && !start.bytes && end.value == start.value &&
          end.bytes == sizeof status);
  memcpy(&status,end.data,sizeof status);
  REQUIRE(status == 0);
  record_bytes(JOURNAL_WORKER,&end,sizeof end);
}

size_t blocked_output(size_t expected) {
  WatchEvent e = next_watch(WATCH_BLOCKED);
  uint64_t data[4];
  REQUIRE(e.value == 1 && e.bytes == sizeof data);
  memcpy(data,e.data,sizeof data);
  REQUIRE(data[0] && data[0] < expected && data[1] == expected);
  REQUIRE(data[2] && data[3] >= data[2] &&
          data[3]-data[2] >= 4990 && data[3]-data[2] < 5500);
  return (size_t)data[0];
}

static void port_string(char *buf, size_t cap, uint16_t port) {
  int n = snprintf(buf,cap,"%u",(unsigned)port);
  REQUIRE(port >= 1024 && n > 0 && (size_t)n < cap);
}

static char *count_path;

static void launch(char *book) {
  char price[6], listen[6], address[43], base[48];
  char *const argv[] = {
    "build/langc","serve","--price-port",price,"--listen-port",listen,
    "--pay-to",address,"--profile","eip155:84532","--origin","https://author.invalid",
    "--facilitator",base,"--counts",book,NULL
  };
  LocalSetup setup = {sizeof setup,local.facilitator.child.port};
  int pair[2], n;
  local.api.port = local.service.port = assign_local();
  REQUIRE(local.api.port != local.prices && local.api.port != setup.assigned_port &&
          local.prices != setup.assigned_port);
  port_string(price,sizeof price,local.prices);
  port_string(listen,sizeof listen,local.api.port);
  REQUIRE(fixture_address(local.base.payee,20,address,sizeof address));
  n = snprintf(base,sizeof base,"http://127.0.0.1:%u",(unsigned)setup.assigned_port);
  REQUIRE(n > 0 && (size_t)n < sizeof base);
  local_pair(pair);
  start_child(&local.service,argv,pair[1]);
  local.watcher = pair[0];
  record_bytes(JOURNAL_GATE,&setup,sizeof setup);
  exact_write(local.watcher,&setup,sizeof setup);
  watch(WATCH_CURL,1,NULL);
}

static void start_serve(char *book) {
  count_path = book;
  launch(book);
  watch(WATCH_BOOK,1,NULL);
  watch(WATCH_BIND,local.api.port,NULL);
  watch(WATCH_READY,local.api.port,NULL);
  check_book(1);
  quiet_facilitator(&local.facilitator);
}

static void checked_control(void) {
  watch(WATCH_FIRST_WRITE,1,NULL);
  watch(WATCH_FINISH,1,NULL);
  control_count(LEGACY);
}

void complete_control(void) {
  checked_control();
  check_book(1);
}

uint32_t actor_start(void) {
  WatchEvent e = next_watch(WATCH_START);
  REQUIRE(e.value > 0 && !e.bytes);
  return e.value;
}

void actor_end(uint32_t pid, int expected) {
  uint32_t raw;
  WatchEvent end = next_watch(WATCH_REAP);
  REQUIRE(end.value == pid && end.bytes == sizeof raw);
  memcpy(&raw,end.data,sizeof raw);
  record_bytes(JOURNAL_WORKER,&end,sizeof end);
  int wait_status = (int)raw;
  if (expected < 0) REQUIRE(WIFSIGNALED(wait_status) && WTERMSIG(wait_status) == -expected);
  else REQUIRE(WIFEXITED(wait_status) && WEXITSTATUS(wait_status) == expected);
}

void finish_stop(void) {
  watch(WATCH_TERMINAL,0,NULL);
  require_eof(local.watcher);
  REQUIRE(!close(local.watcher));
  reap_child(&local.service,0);
  check_book(0);
  stop_facilitator(&local.facilitator);
}

void begin_stack(uint16_t price_port) {
  time_t now = time(NULL);
  REQUIRE(!local.prices && price_port >= 1024 && now > 0);
  local.prices = price_port;
  REQUIRE(fixture_ticket(&local.base,VIA_DIRECT,EXAMPLE_LIST,0,1,(uint64_t)now));
  start_facilitator(&local.facilitator);
  start_serve(make_book());
  negotiate(&local.api);
  checked_control();
  checked_control();
  check_book(1);
  quiet_facilitator(&local.facilitator);
}

void end_stack(void) {
  retire_access(&local.api);
  checked_control();
  check_book(1);
  stop_child(&local.service);
  watch(WATCH_TERMINAL,0,NULL);
  require_eof(local.watcher);
  REQUIRE(!close(local.watcher));
  check_book(0);
  stop_facilitator(&local.facilitator);
}

/* When a record requires reconciliation the private test service must
   exit unsuccessfully, close the listener and retain the exact file. */
void stopped_stack(int code) {
  static const char expected[] = "langc serve unavailable\n";
  char actual[sizeof expected-1];
  REQUIRE(code == 1);
  watch(WATCH_TERMINAL,(uint32_t)code,NULL);
  read_exact(local.service.err,actual,sizeof actual);
  record_bytes(JOURNAL_CHILD_STREAM,actual,sizeof actual);
  REQUIRE(!memcmp(actual,expected,sizeof actual));
  require_eof(local.watcher);
  REQUIRE(!close(local.watcher));
  local.watcher = -1;
  reap_child(&local.service,code);
  check_book(0);
  quiet_facilitator(&local.facilitator);
  price_quiet();
}

void check_blocked_restart(void) {
  REQUIRE(count_path && !local.service.pid && local.watcher == -1);
  local.order = 0;
  memset(&local.api,0,sizeof local.api);
  launch(count_path);
  watch(WATCH_BOOK,0,NULL);
  stopped_stack(1);
  stop_facilitator(&local.facilitator);
}

void finish_failed_service(void) {
  stopped_stack(1);
  stop_facilitator(&local.facilitator);
}

/* Pace only for the documented 8-credit bucket, waiting one full 250 ms
   refill interval (+10 ms margin) before each call past the 8-call burst so
   earlier replay latency that caps the bucket at 2000 ms cannot starve later
   calls. The watcher must stay quiet. No delay decides event ordering. */
static void rate_credit(void) {
  if (calls >= 8) {
    uint64_t at = credited+260u;
    for (;;) {
      struct pollfd f = {local.watcher,POLLIN,0};
      uint64_t now = test_ms();
      int n;
      if (now >= at) break;
      REQUIRE(at-now <= 1000);
      n = poll(&f,1,(int)(at-now));
      if (n < 0 && errno == EINTR) continue;
      REQUIRE(!n && !f.revents);
    }
  }
}

void challenge_one(Hop via, const char *tool, const char *args, const Ticket *ticket,
                   const ExpectedPrice *price) {
  rate_credit();
  int exchange = call_tool(&local.api,via,tool,args,NULL);
  price_reply(price);
  read_response(exchange);
  if (price->amount) want_offer(via,ticket);
  else want_bad_price(via);
  watch(WATCH_PRICE,local.prices,price->answer);
  watch(WATCH_FIRST_WRITE,1,NULL);
  watch(WATCH_FINISH,1,NULL);
  credited = test_ms();
  ++calls;
  count_line(via,tool,"received",NULL);
  count_line(via,tool,price->amount ? "challenge" : "unavailable",price);
  count_line(via,tool,"delivered",price);
  check_book(1);
  quiet_facilitator(&local.facilitator);
}

void unpaid_all(unsigned step, const ExpectedPrice *price) {
  static const Hop order[] = {DIRECT,MODERN,LEGACY};
  Ticket ticket = local.base;
  REQUIRE(step < 4 && calls == 3*step);
  if (price->amount) {
    ticket.height = step == 0 ? 0 : step == 3 ? 4 : 3;
    ticket.cents = step == 3 ? 2 : 1;
  }
  for (unsigned i = 0; i < 3; ++i) {
    ticket.carrier = i ? VIA_MCP : VIA_DIRECT;
    record_bytes(JOURNAL_EXCHANGE,&order[i],sizeof order[i]);
    challenge_one(order[i],"list-base","{}",&ticket,price);
    REQUIRE(!local.facilitator.totals.verifies && !local.facilitator.totals.submissions &&
            !local.facilitator.totals.consumed);
  }
  if (step == 3) check_totals(42,0,0,0);
}
