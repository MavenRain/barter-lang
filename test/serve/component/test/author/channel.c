/* Parent-only packet controls. Exercise the real stream reader with a
   scripted wait observation. No worker or process is started here. */
#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "serve/author.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static unsigned current, closed_pairs, waits, terminal;
static int final_status;
static char storage[MCP_OBJECT_MAX];

static void failed(int line) {
  fprintf(stderr,"channel case %u line %d\n",current,line);
  exit(1);
}
#define CHECK(x) do { if (!(x)) failed(__LINE__); } while (0)

static pid_t scripted_wait(pid_t pid, int *status, int flags) {
  CHECK(pid==23 && status && flags==WNOHANG && !terminal);
  if (!waits++) return 0;
  *status = final_status;
  terminal = 1;
  return pid;
}

#define waitpid scripted_wait
#include "serve/author.c"
#undef waitpid

static void put_part(int fd, const void *src, size_t length) {
  CHECK(send(fd,src,length,0)==(ssize_t)length);
}

static AuthorState advance(ServeAuthor *a, AuthorReport *r, int cancel) {
  memset(r,0x77,sizeof *r);
  AuthorState state = serve_author_step(a,13,cancel,storage,r);
  CHECK(r->job==85 && r->broker==23);
  if (state!=AUTHOR_RESULT)
    CHECK(!r->object.data && !r->object.len && r->outcome==MCP_INTERNAL);
  CHECK((state==AUTHOR_BUSY)==a->active);
  CHECK((state!=AUTHOR_BUSY)==!!terminal);
  return state;
}

static void check_record(void) {
  int sockets[2], cancel = 0;
  unsigned body = 2;
  /* The test independently states all word positions and their values. */
  uint64_t w[8] = {85,29,AUTHOR_RESULT,0,1,MCP_SUCCESS,2,85};
  AuthorState want = current<=2 ? AUTHOR_RESULT : AUTHOR_BROKEN;
  waits = terminal = 0;
  final_status = 0;
  switch (current) {
    case 1: break;
    case 2: w[5] = MCP_TOOL_ERROR; break;
    case 3: want = AUTHOR_FAULT; w[3] = 7*256; break;
    case 4: want = AUTHOR_EXPIRED; w[3] = 9; w[4] = 0; break;
    case 5: want = AUTHOR_STOPPED; w[1] = 0; w[4] = 0; cancel = 1; break;
    case 6: want = AUTHOR_STOPPED; w[3] = 9; w[4] = 0; cancel = 1; break;
    case 7: want = AUTHOR_STOPPED; cancel = 1; break;
    case 8: w[0] = 86; break;
    case 9: w[1] = 0; break;
    case 10: w[1] = 23; break;
    case 11: w[1] = (uint64_t)INT_MAX+1; break;
    case 12: w[2] = 99; break;
    case 13: w[3] = 127; break;
    case 14: w[3] = 7*256; break;
    case 15: w[4] = 0; break;
    case 16: w[4] = 2; break;
    case 17: w[5] = 99; break;
    case 18: w[5] = MCP_INTERNAL; break;
    case 19: w[6] = 0; break;
    case 20: w[6] = MCP_OBJECT_MAX+1; break;
    case 21: w[7] = 86; break;
    case 22: body = 1; break;
    case 23: body = 3; break;
    case 24: final_status = 7*256; break;
    case 25: w[2] = AUTHOR_STOPPED; w[3] = 9; w[4] = 0; break;
    case 26: break;
    default: failed(__LINE__);
  }
  if ((current>=3 && current<=6) || current==25) {
    if (current!=25) w[2] = want;
    w[5] = MCP_INTERNAL;
    w[6] = body = 0;
  }
  CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,sockets));
  int fd = sockets[0], peer = sockets[1];
  CHECK(fd>2 && peer>2 && !fcntl(fd,F_SETFL,O_NONBLOCK));
  ServeAuthor a = {0};
  a.fd = fd;
  a.active = 1;
  a.deadline = 200;
  a.job = a.report.job = 85;
  a.broker = a.report.broker = 23;
  a.report.outcome = MCP_INTERNAL;
  AuthorReport r;
  if (current==1) {
    put_part(peer,w,15);
    CHECK(advance(&a,&r,0)==AUTHOR_BUSY && !r.worker);
    put_part(peer,(const char *)w+15,sizeof w-15);
    CHECK(advance(&a,&r,0)==AUTHOR_BUSY && r.worker==29);
    CHECK(advance(&a,&r,0)==AUTHOR_BUSY && r.worker==29);
    put_part(peer,"{",1);
    CHECK(advance(&a,&r,0)==AUTHOR_BUSY && a.body==1);
    put_part(peer,"}",1);
    CHECK(advance(&a,&r,0)==AUTHOR_BUSY && a.body==2);
    CHECK(advance(&a,&r,0)==AUTHOR_BUSY && !waits);
  } else if (current==26) {
    put_part(peer,w,15);
  } else {
    put_part(peer,w,sizeof w);
    if (body) put_part(peer,"{}x",body);
    if (current==6 || current==7)
      CHECK(advance(&a,&r,0)==AUTHOR_BUSY && r.worker==29);
    if (current==7) {
      CHECK(advance(&a,&r,0)==AUTHOR_BUSY);
      CHECK(advance(&a,&r,0)==AUTHOR_BUSY && a.body==2 && !waits);
    }
  }
  CHECK(!shutdown(peer,SHUT_WR));
  AuthorState got = AUTHOR_BUSY;
  for (int i=0;i<12 && got==AUTHOR_BUSY;++i) got = advance(&a,&r,cancel);
  CHECK(got==want && waits==2 && terminal && r.broker_reaped);
  CHECK(r.broker_status==final_status && a.fd==-1);
  if (current<=7) {
    CHECK(r.worker==(pid_t)w[1] && r.worker_reaped==(current!=5));
    CHECK(r.worker_status==(int)w[3] && r.packet_eof==(int)w[4]);
  }
  if (got==AUTHOR_RESULT)
    CHECK(r.object.data==storage && r.object.len==2 && !memcmp(storage,"{}",2) &&
          r.outcome==(current==1 ? MCP_SUCCESS : MCP_TOOL_ERROR));
  CHECK(fcntl(fd,F_GETFD)==-1 && errno==EBADF);
  CHECK(!close(peer) && fcntl(peer,F_GETFD)==-1 && errno==EBADF);
  ++closed_pairs;
}

int main(void) {
  for (current=1;current<=26;++current) check_record();
  CHECK(closed_pairs==26);
  CHECK(printf("author channel 7 controls 18 rejected 1 partial %u closed\n",closed_pairs)>0);
  return fflush(stdout)!=0;
}
