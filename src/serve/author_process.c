/* A fresh image owns the fork and wait. It has no server state.
   The request socket fills descriptors 0 to 2, which the unchanged
   S15 worker closes before calling the dispatcher. */
#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "serve/author_wire.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static char author_input[AUTHOR_SOURCE_LIMIT];
static char author_object[MCP_OBJECT_MAX];

static int64_t process_ms(void) {
  struct timespec t;
  if (clock_gettime(CLOCK_MONOTONIC,&t)) return -1;
  return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}

static int process_again(void) {
  return errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR;
}

static int process_channel(void) {
  for (int fd=0;fd<3;++fd) {
    struct sockaddr_un peer = {0};
    int type = 0, one = 1, flags = fcntl(fd,F_GETFL);
    socklen_t size = sizeof peer, n = sizeof type;
    if (flags<0 || !(flags&O_NONBLOCK) ||
        getpeername(fd,(struct sockaddr *)&peer,&size) || peer.sun_family!=AF_UNIX ||
        getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&n) || n!=sizeof type ||
        type!=SOCK_STREAM || setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof one))
      return 0;
  }
  return 1;
}

/* Zero means that the owner withdrew its input. A short write or a
   stopped reader cannot keep a worker alive indefinitely. */
static int channel_bytes(void *buffer, size_t left, int writing, int64_t end) {
  char *p = buffer;
  while (left) {
    int64_t now = process_ms();
    if (now<0 || now>=end) return -1;
    struct pollfd f = {0,writing ? POLLOUT : POLLIN,0};
    int ready = poll(&f,1,(int)(end-now));
    if (ready<0 && errno==EINTR) continue;
    if (ready<=0) return -1;
    size_t n = left>AUTHOR_CHUNK ? AUTHOR_CHUNK : left;
    ssize_t count = writing ? send(0,p,n,0) : recv(0,p,n,0);
    if (count<0 && process_again()) continue;
    if (count<0 || (!count && writing)) return -1;
    if (!count) return 0;
    left -= (size_t)count;
    p += count;
  }
  return 1;
}

#include "author_child.h"

int serve_author_process(void) {
  int64_t now = process_ms();
  if (now<0 || now>INT64_MAX-MCP_WORK_MS || !process_channel()) return 1;
  int64_t limit = now+MCP_WORK_MS;
  uint64_t request[3];
  if (channel_bytes(request,sizeof request,0,limit)!=1 ||
      !request[0] || request[1]>MCP_SHOW_LAW || request[2]>AUTHOR_SOURCE_LIMIT)
    return 1;
  McpCall call = {(McpTool)request[1],{author_input,(size_t)request[2]}};
  uint64_t words[8] = {request[0],0,AUTHOR_BROKEN,0,0,MCP_INTERNAL,0,request[0]};
  int complete = channel_bytes(author_input,call.input.len,0,limit);
  if (complete<0) return 1;
  McpWorker worker = {0};
  now = process_ms();
  if (!complete) {
    words[AR_STATE] = AUTHOR_STOPPED;
  } else if (now>=0 && now<limit && author_argument(&call) &&
             mcp_worker_start(&worker,&call,now,author_object)) {
    words[AR_PID] = (uint64_t)worker.pid;
    if (worker.deadline>limit) worker.deadline = limit;
  }
  if (channel_bytes(words,AUTHOR_ACK,1,limit)!=1) {
    int status;
    if (worker.pid>0) end_child(&worker,&status);
    return 1;
  }
  if (worker.pid>0 && !collect_worker(&worker,words)) return 1;
  /* No child remains. Allow bounded post-reap transfer grace even at expiry
     so the parent enforces its own job deadline cleanly without AUTHOR_BROKEN. */
  now = process_ms();
  if (now<0 || now>INT64_MAX-1000) return 1;
  if (words[AR_STATE]!=AUTHOR_RESULT || limit<now+1000) limit = now+1000;
  if (channel_bytes(words+2,sizeof words-AUTHOR_ACK,1,limit)!=1) return 1;
  return channel_bytes(author_object,(size_t)words[AR_SIZE],1,limit)==1 ? 0 : 1;
}
