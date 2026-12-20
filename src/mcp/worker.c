/* Each admitted call runs in a new child in the server's process group.
   Only the parent owns the protocol. A worker never executes another program. */
#define _POSIX_C_SOURCE 200809L
#include "mcp/worker.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int send_all(int fd, const void *bytes, size_t len) {
  const char *p = bytes;
  while (len) {
    ssize_t n = write(fd, p, len);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return 0;
    p += n;
    len -= (size_t)n;
  }
  return 1;
}

static void run_child(int fd, const McpCall *call, char *object) {
  close(STDIN_FILENO);
  close(STDOUT_FILENO);
  close(STDERR_FILENO);
#ifdef BARTER_MCP_WORKER_TEST
  mcp_test_pipe(call, fd);
#endif
  McpWriter out = {object, 0, MCP_OBJECT_MAX, 0};
  McpOutcome result = mcp_dispatch(call, &out);
  McpPacket packet = {MCP_INTERNAL, 0};
  if (!out.failed && out.len && out.len <= MCP_OBJECT_MAX &&
      (result == MCP_SUCCESS || result == MCP_TOOL_ERROR)) {
    packet.outcome = result;
    packet.length = (uint32_t)out.len;
  }
  int ok = send_all(fd, &packet, sizeof packet) && send_all(fd, object, packet.length);
  close(fd);
  _exit(ok ? 0 : 1);
}

int mcp_worker_start(McpWorker *w, const McpCall *call, int64_t now,
                     char object[MCP_OBJECT_MAX]) {
  int limit = MCP_WORK_MS, ends[2];
#ifdef BARTER_MCP_WORKER_TEST
  limit = mcp_test_timeout(call);
#endif
  if (w->pid || limit <= 0 || limit > MCP_WORK_MS ||
      now > INT64_MAX - limit || pipe(ends)) return 0;
  int flags = fcntl(ends[0], F_GETFL);
  if (flags < 0 || fcntl(ends[0], F_SETFL, flags | O_NONBLOCK)) {
    close(ends[0]);
    close(ends[1]);
    return 0;
  }
  pid_t pid = fork();
  if (pid == 0) {
    close(ends[0]);
    run_child(ends[1], call, object);
  }
  close(ends[1]);
  if (pid < 0) {
    close(ends[0]);
    return 0;
  }
  memset(w, 0, sizeof *w);
  w->pid = pid;
  w->fd = ends[0];
  w->deadline = now + limit;
  return 1;
}

int mcp_worker_stop(McpWorker *w) {
  if (!w->pid) return 1;
  if (w->fd >= 0) close(w->fd);
  w->fd = -1;
  if (kill(w->pid, SIGKILL) < 0 && errno != ESRCH) return 0;
  pid_t pid;
  do {
    pid = waitpid(w->pid, NULL, 0);
  } while (pid < 0 && errno == EINTR);
  w->pid = 0;
  return pid > 0;
}

static int valid_header(const McpPacket *packet) {
  if (packet->outcome == MCP_INTERNAL) return packet->length == 0;
  return (packet->outcome == MCP_SUCCESS || packet->outcome == MCP_TOOL_ERROR) &&
         packet->length && packet->length <= MCP_OBJECT_MAX;
}

/* One bounded read per turn keeps even a multi-megabyte reply cancellable.
   After the advertised body, require exactly EOF before checking exit. */
static int receive(McpWorker *w, char *object) {
  char extra, *dst;
  size_t want;
  if (w->header < sizeof w->packet) {
    dst = (char *)&w->packet + w->header;
    want = sizeof w->packet - w->header;
  } else if (w->body < w->packet.length) {
    dst = object + w->body;
    want = w->packet.length - w->body;
    if (want > 65536) want = 65536;
  } else {
    dst = &extra;
    want = 1;
  }
  ssize_t n = read(w->fd, dst, want);
  if (n < 0) return errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK;
  if (!n) {
    close(w->fd);
    w->fd = -1;
    return dst == &extra;
  }
  if (dst == &extra) return 0;
  if (w->header < sizeof w->packet) {
    w->header += (size_t)n;
    return w->header < sizeof w->packet || valid_header(&w->packet);
  }
  w->body += (size_t)n;
  return 1;
}

McpWorkerState mcp_worker_step(McpWorker *w, int64_t now,
                               char object[MCP_OBJECT_MAX], McpOutcome *result) {
  *result = MCP_INTERNAL;
  if (now >= w->deadline)
    return mcp_worker_stop(w) ? MCP_EXPIRED : MCP_REAP_FAILED;
  if (w->fd >= 0 && !receive(w, object))
    return mcp_worker_stop(w) ? MCP_FINISHED : MCP_REAP_FAILED;
  if (w->fd >= 0) return MCP_RUNNING;
  int status;
  pid_t pid = waitpid(w->pid, &status, WNOHANG);
  if (!pid || (pid < 0 && errno == EINTR)) return MCP_RUNNING;
  w->pid = 0;
  if (pid < 0) return MCP_REAP_FAILED;
  if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
    *result = (McpOutcome)w->packet.outcome;
  return MCP_FINISHED;
}
