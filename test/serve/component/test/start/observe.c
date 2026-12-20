/* Positive build only. These interpositions are confined to the startup
   translation unit. The loop replacement in cases.c accepts no traffic. */
#define _DARWIN_C_SOURCE
#include "watch.h"
#include <arpa/inet.h>
#include <curl/curl.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static CURLcode global_probe(long options) {
  CHECK(options == CURL_GLOBAL_DEFAULT);
  if (trace.fault == NO_GLOBAL) {
    observed('g');
    return CURLE_FAILED_INIT;
  }
  CHECK(curl_global_init(options) == CURLE_OK);
  observed('G');
  return CURLE_OK;
}

static void cleanup_probe(void) {
  CHECK(trace.listener < 0 && trace.counter < 0);
  curl_global_cleanup();
  observed('T');
}

static int capability_probe(const ServeConfig *cfg, const ServeTransportPolicy *policy) {
  int available;
  CHECK(cfg == trace.config && policy);
  available = startup_capability(cfg,policy);
  if (real_option_fault) {
    CHECK(trace.fault == NO_CAPABILITY && !available);
    observed('v');
    return available;
  }
  CHECK(available);
  observed(trace.fault == NO_CAPABILITY ? 'v' : 'V');
  return trace.fault != NO_CAPABILITY;
}

static int book_probe(CountLog *book, McpSpan path) {
  int ready;
  CHECK(book && path.len == trace.config->counts.len &&
        !memcmp(path.data,trace.config->counts.bytes,path.len));
  ready = serve_count_open(book,path);
  observed(ready ? 'C' : 'c');
  CHECK(ready ? (book->state == COUNT_READY && book->fd >= 3) :
                (book->state == COUNT_CLOSED && book->fd == -1));
  trace.counter = book->fd;
  return ready;
}

static void close_probe(CountLog *book) {
  CHECK(trace.listener < 0 && trace.counter >= 3 && trace.counter == book->fd);
  serve_count_close(book);
  CHECK(fcntl(trace.counter,F_GETFD) == -1 && errno == EBADF);
  trace.counter = -1;
  observed('F');
}

static int socket_probe(int family, int type, int protocol) {
  CHECK(trace.counter >= 3 && trace.listener == -1);
  CHECK(family == AF_INET && type == SOCK_STREAM && !protocol);
  if (trace.fault == NO_SOCKET) {
    observed('s');
    errno = EMFILE;
    return -1;
  }
  trace.listener = socket(family,type,protocol);
  CHECK(trace.listener >= 3);
  observed('S');
  return trace.listener;
}

static int bind_probe(int fd, const struct sockaddr *addr, socklen_t size) {
  struct sockaddr_in a;
  int result;
  CHECK(fd == trace.listener && addr && size == sizeof a);
  memcpy(&a,addr,sizeof a);
  CHECK(a.sin_family == AF_INET && a.sin_addr.s_addr == htonl(INADDR_LOOPBACK) &&
        ntohs(a.sin_port) == trace.config->listen.port);
  result = bind(fd,addr,size);
  if (result) CHECK(trace.fault == PORT_IN_USE && errno == EADDRINUSE);
  observed(result ? 'b' : 'B');
  return result;
}

static int listen_probe(int fd, int depth) {
  CHECK(trace.listener == fd && depth > 0 && depth <= 8);
  if (trace.fault == NO_LISTEN) {
    observed('l');
    errno = EIO;
    return -1;
  }
  CHECK(!listen(fd,depth));
  inspect_listener(fd);
  observed('L');
  return 0;
}

static int release_probe(int fd) {
  CHECK(trace.listener == fd && !close(fd));
  CHECK(fcntl(fd,F_GETFD) == -1 && errno == EBADF);
  trace.listener = -1;
  observed('X');
  return 0;
}

#define curl_global_init global_probe
#define curl_global_cleanup cleanup_probe
#define serve_remote_capable capability_probe
#define serve_count_open book_probe
#define serve_count_close close_probe
#define socket socket_probe
#define bind bind_probe
#define listen(fd,n) listen_probe(fd,n)
#define close release_probe
#include "serve/service.c"
