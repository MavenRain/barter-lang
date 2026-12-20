#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "serve/author.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SOURCE ((size_t)1<<20)
#define ITEMS(a) (sizeof(a)/sizeof((a)[0]))
static ServeAuthor author;
static AuthorReport report;
static char input[SOURCE+1], result[MCP_OBJECT_MAX];
static unsigned ordinal, good, faults, stopped, expired, starts, reaps, invalid;
static int sockets[2];
static uint64_t owner;
static int64_t horizon;

static void fail(int line) {
  fprintf(stderr,"author assertion %d case %u\n",line,ordinal);
  exit(1);
}
#define REQUIRE(x) do { if (!(x)) fail(__LINE__); } while (0)

static int64_t now_ms(void) {
  struct timespec ts;
  REQUIRE(clock_gettime(CLOCK_MONOTONIC,&ts) == 0);
  return (int64_t)ts.tv_sec*1000+ts.tv_nsec/1000000;
}

static void invalid_call(uint64_t job, McpTool tool, const char *data,
                         size_t n, int64_t now) {
  McpCall bad = {tool,{data,n}};
  ServeAuthor before;
  memcpy(&before,&author,sizeof before);
  REQUIRE(!serve_author_begin(&author,job,&bad,now));
  REQUIRE(!memcmp(&before,&author,sizeof before));
  ++invalid;
}

static void negative(void) {
  int status;
  invalid_call(0,MCP_FMT,"x",1,1);
  invalid_call(2,(McpTool)99,"x",1,1);
  invalid_call(2,MCP_CHECK,input,SOURCE+1,1);
  invalid_call(2,MCP_FMT,NULL,1,1);
  invalid_call(2,MCP_LIST_BASE,"x",1,1);
  invalid_call(2,MCP_EXPLAIN,"",0,1);
  invalid_call(2,MCP_SHOW_LAW,NULL,0,1);
  invalid_call(2,MCP_CHECK,"a\0b",3,1);
  invalid_call(2,MCP_FMT,"x",1,INT64_MAX-MCP_WORK_MS+1);
  invalid_call(2,MCP_FMT,"x",1,-1);
  REQUIRE(waitpid(-1,&status,WNOHANG) == -1 && errno == ECHILD);
  REQUIRE(invalid == 10);
}

static void begin(McpCall call) {
  ++ordinal;
  owner = UINT64_MAX-ordinal;
  int64_t now = now_ms();
  REQUIRE(now<horizon && !author.active);
  REQUIRE(serve_author_begin(&author,owner,&call,now));
  REQUIRE(author.active && author.job == owner && author.broker>0 && author.fd>=0);
  REQUIRE(author.sent == 0 && author.input.len == call.input.len);
  REQUIRE(getpgid(author.broker) == getpgrp());
  int flags = fcntl(author.fd,F_GETFL);
  REQUIRE(flags>=0 && (flags&O_NONBLOCK));
  REQUIRE(author.deadline == now+30000);
  invalid_call(owner-1,MCP_CHECK,"x",1,now);
}

typedef enum {
  FINISH, CANCEL_ACTIVE, CANCEL_INPUT, LIMIT_PARENT, LOSE_PARENT, CANCEL_PARTIAL
} Action;

static void observe(Action action, AuthorState want, int status, int expect_eof) {
  int cancel = action == CANCEL_INPUT;
  int fired = cancel, over = 0, saw_worker = 0;
  int fd = author.fd, wait_status;
  pid_t broker = author.broker, worker = 0;
  AuthorState state;
  for (;;) {
    int64_t now = now_ms();
    REQUIRE(now<horizon);
    if (action == CANCEL_PARTIAL && author.sent && !fired) {
      REQUIRE(!worker && author.sent<author.input.len);
      cancel = fired = 1;
    }
    if (worker && !fired) {
      fired = 1;
      if (action == CANCEL_ACTIVE || action == LOSE_PARENT || action == LIMIT_PARENT)
        REQUIRE(getpgid(worker) == getpgrp());
      if (action == CANCEL_ACTIVE) cancel = 1;
      if (action == LIMIT_PARENT) over = 1;
      if (action == LOSE_PARENT) REQUIRE(!shutdown(fd,SHUT_WR));
    }
    memset(&report,0x79,sizeof report);
    state = serve_author_step(&author,over ? author.deadline : now,cancel,result,&report);
    if (action == CANCEL_PARTIAL && !fired)
      REQUIRE(state == AUTHOR_BUSY && author.sent<author.input.len);
    REQUIRE(report.job == owner && report.broker == broker);
    if (report.worker && !saw_worker) {
      REQUIRE(report.worker>0 && report.worker != broker);
      worker = report.worker;
      saw_worker = 1;
      ++starts;
    }
    REQUIRE(report.worker == worker);
    if (state != AUTHOR_BUSY) break;
    REQUIRE(!report.object.len && !report.object.data && report.outcome == MCP_INTERNAL);
    REQUIRE(author.active);
    if (worker && !fired) continue;
    struct pollfd p = {author.fd,POLLIN,0};
    if (!cancel && author.sent<author.input.len) p.events |= POLLOUT;
    REQUIRE(poll(&p,1,2)>=0 || errno == EINTR);
  }
  REQUIRE(state == want && !author.active && author.fd == -1);
  REQUIRE(report.broker_reaped && WIFEXITED(report.broker_status));
  REQUIRE(WEXITSTATUS(report.broker_status) == 0);
  REQUIRE(fcntl(fd,F_GETFD) == -1 && errno == EBADF);
  REQUIRE(waitpid(broker,&wait_status,WNOHANG) == -1 && errno == ECHILD);
  REQUIRE(report.packet_eof == expect_eof);
  if (action == CANCEL_INPUT || action == CANCEL_PARTIAL) {
    REQUIRE(fired && (action != CANCEL_PARTIAL || cancel));
    REQUIRE(!saw_worker && !report.worker_reaped);
  } else {
    REQUIRE(saw_worker && report.worker_reaped);
    if (status<0) {
      REQUIRE(WIFSIGNALED(report.worker_status) && WTERMSIG(report.worker_status) == -status);
    } else {
      REQUIRE(WIFEXITED(report.worker_status) && WEXITSTATUS(report.worker_status) == status);
    }
    ++reaps;
  }
  if (want != AUTHOR_RESULT)
    REQUIRE(!report.object.len && !report.object.data && report.outcome == MCP_INTERNAL);
  if (state == AUTHOR_FAULT) ++faults;
  if (state == AUTHOR_STOPPED) ++stopped;
  if (state == AUTHOR_EXPIRED) ++expired;
  REQUIRE(printf("%02u state=%d eof=%d worker=%d status=%d broker=%d\n",
                 ordinal,(int)state,report.packet_eof,report.worker_reaped,
                 report.worker_reaped ? report.worker_status : -1,
                 report.broker_status)>0);
  REQUIRE(!fflush(stdout));
}

#include "matrix.inc"

int main(void) {
  int file, high;
  horizon = now_ms()+8500;
  REQUIRE(socketpair(AF_UNIX,SOCK_STREAM,0,sockets) == 0);
  file = open("/dev/null",O_RDONLY);
  REQUIRE(file>=0 && file<64 && sockets[1]<64);
  high = fcntl(sockets[1],F_DUPFD,96);
  REQUIRE(high>=96 && high<128 && fcntl(high,F_GETFD) == 0);
  REQUIRE(fcntl(file,F_GETFD) == 0 && fcntl(sockets[0],F_GETFD) == 0);
  REQUIRE(!setenv("BARTER_TEST_PARENT_ONLY","not-for-child",1));
  REQUIRE(serve_author_available());
  negative();
  matrix();
  REQUIRE(starts == reaps && starts+2 == ordinal && invalid == ordinal+10);
  REQUIRE(fcntl(file,F_GETFD) == 0 && fcntl(sockets[0],F_GETFD) == 0);
  REQUIRE(getenv("BARTER_TEST_PARENT_ONLY") != NULL);
  REQUIRE(fcntl(high,F_GETFD) == 0 && !close(high));
  REQUIRE(!close(file) && !close(sockets[0]) && !close(sockets[1]));
  REQUIRE(printf("author results %u faults %u stopped %u expired %u started %u reaped %u invalid %u\n",
                 good,faults,stopped,expired,starts,reaps,invalid)>0);
  return fflush(stdout) != 0;
}
