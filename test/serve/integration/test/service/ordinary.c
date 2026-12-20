/* The deployed entry never receives a private descriptor or a test option.
   This client requests only free lifecycle and unpaid challenges. */
#define _DARWIN_C_SOURCE
#include "stack.h"
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "ordinary.inc"

static const ExpectedPrice seen = {"price 71 70 2 5 18 3 8 16\n","71","30000"};

static void ready(void) {
  static const char expected[] = "langc serve ready\n";
  char line[sizeof expected-1];
  read_exact(app.err,line,sizeof line);
  record_bytes(JOURNAL_CHILD_STREAM,line,sizeof line);
  REQUIRE(!memcmp(line,expected,sizeof line));
  check_book(1);
  price_quiet();
}

static void try_tool(Hop via, const Ticket *original) {
  Ticket t = *original;
  int fd;
  t.carrier = via == DIRECT ? VIA_DIRECT : VIA_MCP;
  fd = call_tool(&local.api,via,"list-base","{}",NULL);
  price_reply(&seen);
  read_response(fd);
  want_base_offer(via,&t);
  count_line(via,"list-base","received",NULL);
  count_line(via,"list-base","challenge",&seen);
  count_line(via,"list-base","delivered",&seen);
  check_book(1);
  price_quiet();
}

static int reserve(uint16_t *port) {
  struct sockaddr_in a;
  socklen_t n = sizeof a;
  int fd = socket(AF_INET,SOCK_STREAM,0);
  REQUIRE(fd >= 3 && !fcntl(fd,F_SETFD,FD_CLOEXEC) && !fcntl(fd,F_SETFL,O_NONBLOCK));
  memset(&a,0,sizeof a);
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  REQUIRE(!bind(fd,(struct sockaddr *)&a,sizeof a) && !listen(fd,1) &&
          !getsockname(fd,(struct sockaddr *)&a,&n) && n == sizeof a &&
          a.sin_family == AF_INET && a.sin_addr.s_addr == htonl(INADDR_LOOPBACK) &&
          ntohs(a.sin_port) >= 1024);
  *port = ntohs(a.sin_port);
  return fd;
}

static void blocked(char *book, char *to) {
  char *words[17];
  int bound = reserve(&local.api.port);
  struct pollfd socket_guard = {bound,POLLIN,0};
  int guard;
  prepare(local.api.port,local.prices,book,to);
  arguments(words);
  launch(words);
  expect_diagnostic("langc serve unavailable\n");
  reap_child(&app,1);
  check_decoy(preload);
  REQUIRE(!poll(&socket_guard,1,0) && !socket_guard.revents);
  check_book(0);
  price_quiet();
  REQUIRE(!close(bound));
  local.api.port = assign_local();
  prepare(local.api.port,local.prices,book,to);
  arguments(words);
  guard = open(book,O_RDWR|O_CLOEXEC|O_NOFOLLOW);
  REQUIRE(guard > 2 && !flock(guard,LOCK_EX|LOCK_NB));
  launch(words);
  expect_diagnostic("langc serve unavailable\n");
  reap_child(&app,1);
  check_decoy(preload);
  check_book(1);
  price_quiet();
  REQUIRE(!flock(guard,LOCK_UN) && !fchmod(guard,0400));
  launch(words);
  expect_diagnostic("langc serve unavailable\n");
  reap_child(&app,1);
  check_decoy(preload);
  REQUIRE(!fchmod(guard,0600) && !close(guard));
  check_book(0);
  price_quiet();
}

int main(void) {
  char *book, *words[17], to[43];
  Ticket ticket;
  time_t now;
  client_begin();
  now = time(NULL);
  REQUIRE(now > 0 && fixture_ticket(&ticket,VIA_DIRECT,EXAMPLE_LIST,71,3,(uint64_t)now));
  REQUIRE(fixture_address(ticket.payee,20,to,sizeof to));
  local.prices = price_open();
  book = make_book();
  blocked(book,to);
  local.api.port = assign_local();
  prepare(local.api.port,local.prices,book,to);
  arguments(words);
  launch(words);
  ready();
  negotiate(&local.api);
  control_count(LEGACY);
  control_count(LEGACY);
  check_book(1);
  price_quiet();
  try_tool(DIRECT,&ticket);
  try_tool(MODERN,&ticket);
  try_tool(LEGACY,&ticket);
  retire_access(&local.api);
  control_count(LEGACY);
  stop_child(&app);
  check_decoy(preload);
  check_book(0);
  price_close();
  check_totals(18,0,0,0);
  client_finish();
  return puts("ordinary startup 3 refused 1 ready controls 3 offers 3 records 18") < 0;
}
