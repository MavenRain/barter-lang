/* A single in-process loopback peer. All peer bytes are independent literals.
   The only clocks used for protocol decisions are explicit test arguments. */
#include "serve/head.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) fail(__LINE__); } while (0)
static const char line[] = "price 18446744073709551615 8 1 20 9 20 1 10\n";
static int listener = -1, peer = -1, owner = -1;
static uint64_t bound;
static unsigned requests, replies;
static ServeLocalEndpoint local = {{127,0,0,1},0};
static ServeHead job;

static void fail(int at) {
  fprintf(stderr,"price channel assertion %d after %u requests\n",at,requests);
  exit(1);
}

static uint64_t millis(void) {
  struct timespec t;
  CHECK(clock_gettime(CLOCK_MONOTONIC,&t) == 0 && t.tv_sec >= 0);
  return (uint64_t)t.tv_sec*1000+(uint64_t)t.tv_nsec/1000000;
}

static void wait_for(int fd, short event) {
  struct pollfd f = {fd,event,0};
  int n;
  do {
    uint64_t now = millis();
    CHECK(now < bound && bound-now <= 8000);
    n = poll(&f,1,(int)(bound-now));
  } while (n < 0 && errno == EINTR);
  CHECK(n == 1 && !(f.revents & POLLNVAL) &&
        (f.revents & (event|POLLERR|POLLHUP)));
}

static void setup(int fd) {
  int on = 1;
  CHECK(fd >= 0 && fcntl(fd,F_SETFL,O_NONBLOCK) == 0 &&
        fcntl(fd,F_SETFD,FD_CLOEXEC) == 0 &&
        setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&on,sizeof on) == 0);
}

static void open_peer(void) {
  struct sockaddr_in a;
  socklen_t n = sizeof a;
  memset(&a,0,sizeof a);
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  listener = socket(AF_INET,SOCK_STREAM,0);
  setup(listener);
  CHECK(bind(listener,(struct sockaddr *)&a,sizeof a) == 0 &&
        listen(listener,4) == 0 && getsockname(listener,(struct sockaddr *)&a,&n) == 0 &&
        n == sizeof a && a.sin_family == AF_INET &&
        a.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && a.sin_port);
  local.port = ntohs(a.sin_port);
}

static void no_other(void) {
  struct pollfd f = {listener,POLLIN,0};
  CHECK(poll(&f,1,0) == 0 && !f.revents);
}

static void check_view(ServePrice p, ServePriceStatus status) {
  CHECK(p.status == status);
  if (status == SERVE_PRICE_OK) {
    CHECK(p.head == UINT64_MAX && p.at == 8 &&
          p.current.low == 1 && p.current.build == 20 && p.current.exports == 9 &&
          p.next.low == 20 && p.next.build == 1 && p.next.exports == 10);
  } else {
    CHECK(!p.head && !p.at && !p.current.low && !p.current.build &&
          !p.current.exports && !p.next.low && !p.next.build && !p.next.exports);
  }
}

static void expect(uint64_t now, int cancel, ServeHeadState state,
                   ServePriceStatus status) {
  ServePrice view = {SERVE_PRICE_OK,1,2,{3,4,5},{6,7,8}};
  CHECK(millis() < bound);
  CHECK(serve_head_step(&job,now,cancel,&view) == state);
  check_view(view,status);
  if (state == HEAD_WAIT) {
    CHECK(job.active && job.fd == owner && job.deadline == 3000);
  } else {
    CHECK(!job.active && job.fd == -1);
    errno = 0;
    CHECK(fcntl(owner,F_GETFD) == -1 && errno == EBADF);
  }
}

static void waiting(void) {
  expect(1001,0,HEAD_WAIT,SERVE_UNAVAILABLE);
}

static void connect_job(void) {
  struct sockaddr_in a;
  char bytes[7];
  size_t used = 0;
  socklen_t size = sizeof a;
  int flags;
  no_other();
  CHECK(serve_head_begin(&job,local,1000) == 1 && job.active &&
        job.fd >= 0 && job.deadline == 3000 && !job.reply.used &&
        !job.reply.failed && !job.reply.finished);
  owner = job.fd;
  flags = fcntl(owner,F_GETFL);
  CHECK(flags >= 0 && (flags & O_NONBLOCK));
  flags = fcntl(owner,F_GETFD);
  CHECK(flags >= 0 && (flags & FD_CLOEXEC));
  CHECK(serve_head_begin(&job,local,1001) == 0);
  CHECK(job.active && job.fd == owner && job.deadline == 3000);
  wait_for(listener,POLLIN);
  peer = accept(listener,(struct sockaddr *)&a,&size);
  setup(peer);
  CHECK(size == sizeof a && a.sin_family == AF_INET &&
        a.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
  while (job.sent < 6) {
    wait_for(owner,POLLOUT);
    waiting();
  }
  CHECK(job.connected && job.sent == 6);
  while (used < 6) {
    ssize_t n;
    wait_for(peer,POLLIN);
    n = recv(peer,bytes+used,sizeof bytes-used,0);
    CHECK(n > 0 && (size_t)n <= 6-used);
    used += (size_t)n;
  }
  CHECK(!memcmp(bytes,"price\n",6));
  waiting();
  CHECK(!job.reply.used);
  ++requests;
}

#include "exchanges.inc"
