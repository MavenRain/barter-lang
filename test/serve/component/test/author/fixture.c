/* Linked only in a private companion test image. Never link this
   dispatcher, deadlines or malformed packets into langc-author. */
#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "mcp/worker.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int named(const McpCall *call, const char *name) {
  return call->input.len == strlen(name) && call->input.data &&
         !memcmp(call->input.data,name,call->input.len);
}

int mcp_test_timeout(const McpCall *call) {
  if (named(call,"broker-limit")) return 25;
  return named(call,"after-eof") ? 500 : MCP_WORK_MS;
}

static void send_part(int fd, const void *v, size_t n) {
  const char *p = v;
  while (n) {
    ssize_t step = write(fd,p,n);
    if (step<0 && errno == EINTR) continue;
    if (step<=0) _exit(91);
    p += step;
    n -= (size_t)step;
  }
}

void mcp_test_pipe(const McpCall *call, int fd) {
  McpPacket packet = {MCP_SUCCESS,2};
  int sent = 0;
  /* Private result pipe only. The parent deliberately holds both low
     and high numbered descriptors without close-on-exec. Exercise the
     entire current range in a successful dispatch without a short timer. */
  long limit = named(call,"scan") ? sysconf(_SC_OPEN_MAX) : 128;
  if (getenv("BARTER_TEST_PARENT_ONLY") || fd<3 || fd>=64 ||
      getpgid(getppid()) != getpgrp() || limit<128 || limit>INT_MAX) _exit(92);
  for (int i=0;i<limit;++i) {
    errno = 0;
    int flags = fcntl(i,F_GETFL);
    if (i == fd) {
      if (flags<0 || (flags&O_ACCMODE) != O_WRONLY) _exit(93);
      ++sent;
    } else if (flags != -1 || errno != EBADF) _exit(94);
  }
  if (sent != 1) _exit(95);
  if (named(call,"no-packet")) _exit(0);
  if (named(call,"short-head")) {
    send_part(fd,&packet,sizeof packet-1);
    _exit(0);
  }
  if (named(call,"oversized")) packet.length = (uint32_t)MCP_OBJECT_MAX+1;
  else if (named(call,"bad-outcome")) packet.outcome = 37;
  else if (named(call,"bad-internal")) packet.outcome = MCP_INTERNAL;
  else if (named(call,"empty")) packet.length = 0;
  else if (named(call,"extra")) packet.length = 1;
  else if (!named(call,"short-body") && !named(call,"bad-exit") &&
           !named(call,"after-eof")) return;
  send_part(fd,&packet,sizeof packet);
  send_part(fd,"{}",named(call,"short-body") ? 1 : 2);
  close(fd);
  if (named(call,"after-eof")) for (;;) pause();
  _exit(named(call,"bad-exit") ? 7 : 0);
}

McpOutcome mcp_dispatch(const McpCall *call, McpWriter *out) {
  if (named(call,"hold") || named(call,"broker-limit")) for (;;) pause();
  if (named(call,"internal")) return MCP_INTERNAL;
  if (named(call,"full")) {
    memset(out->data,'a',out->cap);
    out->len = out->cap;
    return MCP_SUCCESS;
  }
  if (named(call,"overflow")) {
    out->failed = 1;
    return MCP_SUCCESS;
  }
  if (call->input.len+1>out->cap) return MCP_INTERNAL;
  out->data[0] = (char)('0'+(int)call->tool);
  if (call->input.len) memcpy(out->data+1,call->input.data,call->input.len);
  out->len = call->input.len+1;
  return named(call,"diagnostic") ? MCP_TOOL_ERROR : MCP_SUCCESS;
}
