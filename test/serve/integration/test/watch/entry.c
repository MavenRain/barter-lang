/* Link only into the disposable test service. The independent owner
   selects a numeric loopback port on its connected private socket. */
#define _DARWIN_C_SOURCE
#include "watch.h"
#include "serve/entry.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

int serve_service(const ServeConfig *, const ServeTransportPolicy *);

enum { CONTROL = 3 };
uint16_t test_listener, test_prices, test_facilitator;
static uint32_t event_number;

void observe_check(int ok) {
  if (!ok) _exit(91);
}

static uint64_t watch_now(void) {
  struct timespec ts;
  OBSERVE(!clock_gettime(CLOCK_MONOTONIC,&ts));
  return 1000*(uint64_t)ts.tv_sec+(uint64_t)ts.tv_nsec/1000000;
}

static void transfer(void *buffer, size_t n, int writing) {
  unsigned char *p = buffer;
  uint64_t until = watch_now()+500;
  while (n) {
    struct pollfd io = {CONTROL,writing ? POLLOUT : POLLIN,0};
    uint64_t now = watch_now();
    int ready;
    ssize_t count;
    OBSERVE(now < until);
    ready = poll(&io,1,(int)(until-now));
    if (ready < 0 && errno == EINTR) continue;
    OBSERVE(ready == 1 && (io.revents & io.events));
    count = writing ? send(CONTROL,p,n,0) : recv(CONTROL,p,n,0);
    if (count < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
      continue;
    OBSERVE(count > 0 && (size_t)count <= n);
    n -= (size_t)count;
    p += count;
  }
}

void observe_event(WatchKind kind, uint32_t value, const void *data, size_t size) {
  WatchEvent e;
  int saved = errno;
  OBSERVE(event_number < 1024 && size <= sizeof e.data && (!size || data));
  memset(&e,0,sizeof e);
  e.order = ++event_number;
  e.kind = (uint32_t)kind;
  e.value = value;
  e.bytes = (uint32_t)size;
  if (size) memcpy(e.data,data,size);
  transfer(&e,sizeof e,1);
  errno = saved;
}

int main(int argc, char **argv) {
  struct sockaddr_un peer;
  socklen_t len = sizeof peer;
  int one = 1, type = 0, rc;
  socklen_t n = sizeof type;
  LocalSetup setup;
  ServeConfig cfg;
  ServeTransportPolicy policy;
  ServeArgumentResult selected;
  OBSERVE(!getpeername(CONTROL,(struct sockaddr *)&peer,&len) &&
          peer.sun_family == AF_UNIX &&
          !getsockopt(CONTROL,SOL_SOCKET,SO_TYPE,&type,&n) && n == sizeof type &&
          type == SOCK_STREAM && !fcntl(CONTROL,F_SETFD,FD_CLOEXEC) &&
          !fcntl(CONTROL,F_SETFL,O_NONBLOCK) &&
          !setsockopt(CONTROL,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof one));
  transfer(&setup,sizeof setup,0);
  OBSERVE(setup.size == sizeof setup && setup.assigned_port >= 1024 &&
          setup.assigned_port <= UINT16_MAX);
  policy.transport = SERVE_TEST_LOOPBACK;
  policy.assigned_port = setup.assigned_port;
  selected = serve_arguments(argc,argv,serve_candidates(),serve_references(),
                             &policy,&cfg);
  OBSERVE(selected.route == SERVE_ARGS_SELECTED &&
          selected.config.field == SERVE_NO_FIELD &&
          selected.config.reason == SERVE_CFG_OK);
  test_facilitator = (uint16_t)setup.assigned_port;
  test_listener = cfg.listen.port;
  test_prices = cfg.price.port;
  OBSERVE(test_listener != test_prices && test_listener != test_facilitator &&
          test_prices != test_facilitator);
  rc = serve_service(&cfg,&policy);
  SIGNAL_EVENT(WATCH_TERMINAL,rc);
  OBSERVE(!close(CONTROL));
  return rc;
}
