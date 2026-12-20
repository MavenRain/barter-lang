/* A closed startup test. The real service loop is never linked here.
   The test checks actual files and a private numeric loopback socket. */
#define _DARWIN_C_SOURCE
#include "watch.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

StartupWatch trace;
static unsigned completed, accepted;
static const char submitted[] = "B1 1 direct check submit 3 1\n";
static const char uncertain[] =
  "B1 1 direct check submit 3 1\nB1 2 direct check unresolved 3 1\n";
static const char valid[] =
  "B1 1 direct check submit 3 1\nB1 2 direct check confirmed 3 1\n";
static const struct { Fault fault; const char *events, *data; } cases[] = {
  {READY,         "GVCSBLRXFT",valid},
  {NO_GLOBAL,     "g",""},
  {NO_CAPABILITY, "GvT",""},
  {READ_ONLY,     "GVcT",""},
  {LOCKED,        "GVcT",""},
  {TORN,          "GVcT","B1 1 direct check received - -"},
  {OPEN_MARKER,   "GVcT",submitted},
  {UNRESOLVED,    "GVcT",uncertain},
  {NO_SOCKET,     "GVCsFT",""},
  {PORT_IN_USE,   "GVCSbXFT",""},
  {NO_LISTEN,     "GVCSBlXFT",""},
  {LOOP_FAILURE,  "GVCSBLRXFT",""},
  {READY,         "GVCSBLRXFT",""}
};

void demand(int ok, int line) {
  if (ok) return;
  fprintf(stderr,"startup test failed at %d row %u step %zu\n",line,completed,trace.seen);
  exit(70);
}

void observed(char event) {
  CHECK(trace.expected && event && event == trace.expected[trace.seen]);
  ++trace.seen;
}

void inspect_listener(int fd) {
  struct sockaddr_in addr;
  socklen_t size = sizeof addr;
  int listening = 0, flags;
  CHECK(fd >= 3 && fd == trace.listener);
  CHECK(!getsockname(fd,(struct sockaddr *)&addr,&size) && size == sizeof addr &&
        addr.sin_family == AF_INET && addr.sin_addr.s_addr == htonl(INADDR_LOOPBACK) &&
        ntohs(addr.sin_port) == trace.config->listen.port);
  flags = fcntl(fd,F_GETFL);
  CHECK(flags >= 0 && (flags & O_NONBLOCK));
  flags = fcntl(fd,F_GETFD);
  CHECK(flags >= 0 && (flags & FD_CLOEXEC));
  size = sizeof listening;
  if (!getsockopt(fd,SOL_SOCKET,SO_ACCEPTCONN,&listening,&size))
    CHECK(size == sizeof listening && listening);
  else {
    CHECK(errno == ENOPROTOOPT);
    errno = 0;
    CHECK(accept(fd,NULL,NULL) == -1 && (errno == EAGAIN || errno == EWOULDBLOCK));
  }
}

int serve_loop(int fd, const ServeConfig *cfg, const ServeTransportPolicy *policy,
               CountLog *log) {
  int second;
  observed('R');
  CHECK(trace.fault == READY || trace.fault == LOOP_FAILURE);
  CHECK(cfg == trace.config && policy && log && log->state == COUNT_READY &&
        log->fd == trace.counter && trace.counter >= 3);
  CHECK((policy->transport == SERVE_HTTPS && !policy->assigned_port) ||
        (policy->transport == SERVE_TEST_LOOPBACK && policy->assigned_port >= 1024));
  if (!completed || completed == 13)
    CHECK(log->sequence == 2 && log->revenue_cents == 1);
  else CHECK(!log->sequence && !log->revenue_cents);
  inspect_listener(fd);
  second = open(log->path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
  CHECK(second >= 3 && flock(second,LOCK_NB|LOCK_EX) < 0 && errno == EWOULDBLOCK);
  CHECK(!close(second));
  ++accepted;
  return trace.fault == LOOP_FAILURE ? 1 : 0;
}

#include "files.inc"
#include "profile.inc"
#include "contacts.inc"

static void run(unsigned index, int tls) {
  Fault fault = cases[index].fault;
  ServeConfig cfg, saved;
  ServeTransportPolicy policy;
  char path[1025];
  unsigned a, b, c;
  int bound, prices, upstream, book, result;
  trace = (StartupWatch){fault,&cfg,-1,-1,cases[index].events,0};
  bound = local_port(&a);
  prices = local_port(&b);
  upstream = local_port(&c);
  CHECK(a != b && a != c && b != c);
  no_wait(prices);
  no_wait(upstream);
  CHECK(!listen(prices,2) && !listen(upstream,2));
  witness(prices,b,upstream,c);
  witness(upstream,c,prices,b);
  book = seed(path,sizeof path,fault,cases[index].data);
  configure(&cfg,&policy,tls,a,b,c,path);
  memcpy(&saved,&cfg,sizeof cfg);
  if (fault != PORT_IN_USE) CHECK(!close(bound));
  else CHECK(!listen(bound,1));
  CHECK(quiet(prices,b) && quiet(upstream,c));
  result = tls ? serve_start(&cfg) : serve_service(&cfg,&policy);
  CHECK(quiet(prices,b) && quiet(upstream,c));
  CHECK(result == (fault == READY ? 0 : 1) && !trace.expected[trace.seen]);
  CHECK(!memcmp(&cfg,&saved,sizeof cfg));
  CHECK(trace.listener < 0 && trace.counter < 0);
  check_file(book,path,fault,cases[index].data);
  if (fault == PORT_IN_USE) CHECK(!close(bound));
  CHECK(quiet(prices,b) && quiet(upstream,c));
  witness(upstream,c,prices,b);
  witness(prices,b,upstream,c);
  configured += tls ? 1u : 2u;
  decoys += tls ? 1u : 0u;
  CHECK(!close(prices) && !close(upstream));
  ++completed;
}

int main(void) {
  (void)umask(077);
  CHECK(!mkdir("book",0700));
  CHECK(sizeof cases/sizeof cases[0] == 13);
  for (int tls = 1; tls >= 0; --tls) {
    for (unsigned i = 0; i < sizeof cases/sizeof cases[0]; ++i) run(i,tls);
  }
  CHECK(completed == 26 && accepted == 6);
  puts("startup cases 26 loop 6 success 4 refusals 22");
  CHECK(cases[2].fault == NO_CAPABILITY && cases[12].fault == READY);
  for (int tls = 1; tls >= 0; --tls) {
    real_option_fault = 1;
    run(2,tls);
    real_option_fault = 0;
    run(12,tls);
  }
  CHECK(completed == 30 && accepted == 8);
  puts("linked protocol refusals 2 recovered 2");
  CHECK(witnesses == 120 && configured == 45 && decoys == 15);
  printf("startup silence %u targets %u decoys %u controls %u\n",
         completed,configured,decoys,witnesses);
  return fflush(stdout) ? 70 : 0;
}
