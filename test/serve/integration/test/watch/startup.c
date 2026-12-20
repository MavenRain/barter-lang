/* Observe successful admission in the actual startup translation unit. */
#define _DARWIN_C_SOURCE
#include "watch.h"
#include "serve/entry.h"
#include "serve/counts.h"
#include <arpa/inet.h>
#include <curl/curl.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int serve_remote_capable(const ServeConfig *, const ServeTransportPolicy *);

static int watch_curl(const ServeConfig *cfg, const ServeTransportPolicy *policy) {
  int ok;
  OBSERVE(cfg && policy && policy->transport == SERVE_TEST_LOOPBACK &&
          policy->assigned_port == test_facilitator);
  ok = serve_remote_capable(cfg,policy);
  SIGNAL_EVENT(WATCH_CURL,ok);
  return ok;
}

static int watch_book(CountLog *book, McpSpan path) {
  int ok = serve_count_open(book,path);
  OBSERVE(book && (ok ? book->state == COUNT_READY && book->fd > 3 :
                        book->state == COUNT_CLOSED && book->fd == -1));
  SIGNAL_EVENT(WATCH_BOOK,ok);
  return ok;
}

static int watch_bind(int fd, const struct sockaddr *sa, socklen_t len) {
  struct sockaddr_in a;
  int rc;
  OBSERVE(fd > 3 && sa && len == sizeof a);
  memcpy(&a,sa,sizeof a);
  OBSERVE(a.sin_family == AF_INET && ntohs(a.sin_port) == test_listener &&
          a.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
  rc = bind(fd,sa,len);
  if (!rc) SIGNAL_EVENT(WATCH_BIND,ntohs(a.sin_port));
  return rc;
}

static int watch_listen(int fd, int depth) {
  struct sockaddr_in a;
  socklen_t size = sizeof a;
  int rc, flags, desc;
  OBSERVE(fd > 3 && depth > 0 && depth <= 8);
  rc = listen(fd,depth);
  if (rc) return rc;
  flags = fcntl(fd,F_GETFL);
  desc = fcntl(fd,F_GETFD);
  OBSERVE(flags >= 0 && (flags & O_NONBLOCK) && desc >= 0 && (desc & FD_CLOEXEC));
  OBSERVE(!getsockname(fd,(struct sockaddr *)&a,&size) && size == sizeof a &&
          a.sin_family == AF_INET && ntohs(a.sin_port) == test_listener &&
          a.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
  SIGNAL_EVENT(WATCH_READY,ntohs(a.sin_port));
  return rc;
}

#define serve_remote_capable watch_curl
#define serve_count_open watch_book
#define bind watch_bind
#define listen(fd,n) watch_listen(fd,n)
#include "serve/service.c"
