/* Independent wire limits at the live service boundary. The ordinary
   compiler, broker, peer and client have no access to watch/ internals.
   The events below come from the instrumented test service only. */
#include "stack.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

#define BEGIN "POST /list-base HTTP/1.1\r\n"
#define HOST "Host: author.invalid\r\n"
#define MEDIA "Content-Type: application/json\r\n"
#define TWO "Content-Length: 2\r\n"
#define STANDARD BEGIN HOST MEDIA TWO
#define END "\r\n{}"
#define LARGE "431 Request Header Fields Too Large"
#define BAD "400 Bad Request"
static char request[33000];
static size_t used;
static unsigned offers, rejected;
static const ExpectedPrice current = {"price 3 3 1 5 20 2 7 19\n","3","10000"};

static void put(const char *text) {
  size_t n = strlen(text);
  REQUIRE(n <= sizeof request-used);
  memcpy(request+used,text,n);
  used += n;
}

static void repeat(char ch, size_t n) {
  REQUIRE(n <= sizeof request-used);
  memset(request+used,ch,n);
  used += n;
}

static void send_bytes(int fd, const char *bytes, size_t n) {
  record_bytes(JOURNAL_REQUEST,bytes,n);
  exact_write(fd,bytes,n);
}

static int send_packet(void) {
  int fd = connect_local(local.api.port);
  REQUIRE(used);
  send_bytes(fd,request,used);
  used = 0;
  return fd;
}

static void quiet(void) {
  check_book(1);
  price_quiet();
  quiet_facilitator(&local.facilitator);
  REQUIRE(!local.facilitator.totals.verifies && !local.facilitator.totals.submissions &&
          !local.facilitator.totals.consumed);
}

static void finished(void) {
  watch(WATCH_FIRST_WRITE,1,NULL);
  watch(WATCH_FINISH,1,NULL);
  quiet();
}

static void decline(const char *status) {
  read_response(send_packet());
  want_transport(status,NULL);
  malformed_count();
  finished();
  ++rejected;
}

static void offered(int fd) {
  Ticket ticket = local.base;
  ticket.height = 3;
  price_reply(&current);
  watch(WATCH_PRICE,local.prices,current.answer);
  read_response(fd);
  want_offer(DIRECT,&ticket);
  count_line(DIRECT,"list-base","received",NULL);
  count_line(DIRECT,"list-base","challenge",&current);
  count_line(DIRECT,"list-base","delivered",&current);
  finished();
  ++offers;
}

#include "header_sizes.inc"
#include "segments.inc"

int main(int argc, char **argv) {
  static const char *const modes[] = {"headers","segments","mixed"};
  if (argc != 2) return 2;
  for (unsigned i=0; i<sizeof modes/sizeof modes[0]; ++i) {
    if (strcmp(argv[1],modes[i])) continue;
    client_begin();
    record_line(JOURNAL_BRANCH,modes[i]);
    begin_stack(price_open());
    if (i == 0) headers();
    else if (i == 1) segments();
    else mixed();
    quiet();
    end_stack();
    price_close();
    check_totals(9+3*(offers+rejected),0,0,0);
    client_finish();
    return printf("wire %s offers %u rejected %u records %u\n",
                  modes[i],offers,rejected,9+3*(offers+rejected)) > 0 ? 0 : 1;
  }
  return 2;
}
