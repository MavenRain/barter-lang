/* Controlled price peer is owned by this client. Real replay sequences
   never open it. No shared parser, arithmetic, cache or default tariff. */
#define _DARWIN_C_SOURCE
#include "stack.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int listener = -1;
static uint16_t assigned;
static int refusing;
static const ExpectedPrice *installed;

void price_install(const ExpectedPrice *p) {
  price_quiet();
  REQUIRE(!installed && !refusing && p && p->answer && p->amount);
  installed = p;
  record_line(JOURNAL_GATE,"new-controlled-head");
  record_line(JOURNAL_PRICE,p->answer);
}

static void configure(int fd) {
  int on = 1;
  REQUIRE(fd >= 3 && !fcntl(fd,F_SETFD,FD_CLOEXEC) &&
          !fcntl(fd,F_SETFL,O_NONBLOCK) &&
          !setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&on,sizeof on));
}

uint16_t price_open(void) {
  struct sockaddr_in a;
  int reuse = 1;
  socklen_t n = sizeof a;
  REQUIRE(listener == -1 && !local.prices);
  listener = socket(AF_INET,SOCK_STREAM,0);
  configure(listener);
  REQUIRE(!setsockopt(listener,SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof reuse));
  memset(&a,0,sizeof a);
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  REQUIRE(!bind(listener,(struct sockaddr *)&a,n) &&
          !getsockname(listener,(struct sockaddr *)&a,&n) && n == sizeof a &&
          a.sin_family == AF_INET && a.sin_addr.s_addr == htonl(INADDR_LOOPBACK) &&
          ntohs(a.sin_port) >= 1024 && !listen(listener,4));
  assigned = ntohs(a.sin_port);
  return assigned;
}

void price_reply(const ExpectedPrice *p) {
  struct sockaddr_in a;
  socklen_t n = sizeof a;
  int fd;
  char request[6];
  if (listener == -1) {
    REQUIRE(!assigned);
    return;
  }
  REQUIRE(local.prices == assigned && p && p->answer);
  if (installed) REQUIRE(!strcmp(installed->answer,p->answer));
  ready_io(listener,POLLIN);
  fd = accept(listener,(struct sockaddr *)&a,&n);
  configure(fd);
  REQUIRE(n == sizeof a && a.sin_family == AF_INET &&
          a.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
  read_exact(fd,request,sizeof request);
  record_bytes(JOURNAL_PRICE,request,sizeof request);
  REQUIRE(!memcmp(request,"price\n",sizeof request));
  exact_write(fd,p->answer,strlen(p->answer));
  record_line(JOURNAL_PRICE,p->answer);
  REQUIRE(!shutdown(fd,SHUT_WR));
  require_eof(fd);
  REQUIRE(!close(fd));
}

static void verify_refused(uint16_t port) {
  struct sockaddr_in a;
  int fd = socket(AF_INET,SOCK_STREAM,0);
  int rc, err = 0;
  socklen_t len = sizeof err;
  configure(fd);
  memset(&a,0,sizeof a);
  a.sin_family = AF_INET;
  a.sin_port = htons(port);
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  rc = connect(fd,(struct sockaddr *)&a,sizeof a);
  REQUIRE(rc < 0);
  if (errno != ECONNREFUSED) {
    REQUIRE(errno == EINPROGRESS);
    ready_io(fd,POLLOUT);
    REQUIRE(!getsockopt(fd,SOL_SOCKET,SO_ERROR,&err,&len) &&
            len == sizeof err && err == ECONNREFUSED);
  }
  REQUIRE(!close(fd));
}

void price_quiet(void) {
  struct pollfd f = {listener,POLLIN,0};
  if (refusing) {
    REQUIRE(listener == -1 && local.prices == assigned);
    verify_refused(assigned);
    record_line(JOURNAL_GATE,"price-still-offline");
    return;
  }
  REQUIRE(listener >= 0 && local.prices == assigned &&
          !poll(&f,1,0) && !f.revents);
  record_line(JOURNAL_GATE,"price-quiet");
}

void price_close(void) {
  price_quiet();
  if (listener >= 0) REQUIRE(!close(listener));
  listener = -1;
}

/* Close the listener so Darwin sends TCP RST (ECONNREFUSED) instead of
   silently dropping SYNs on a bound TCPS_CLOSED socket, then verify refusal. */
void price_offline(void) {
  REQUIRE(listener >= 0 && local.prices == assigned && assigned);
  price_quiet();
  REQUIRE(!close(listener));
  listener = -1;
  refusing = 1;
  verify_refused(assigned);
  record_line(JOURNAL_GATE,"price-refusing-connections");
}
