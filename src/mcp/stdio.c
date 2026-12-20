/* One nonblocking owner of protocol I/O. A worker can finish while a
   control reply drains, but no second guest request is ever queued. */
#define _POSIX_C_SOURCE 200809L
#include "mcp/worker.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define STALL_MS 5000

typedef struct {
  McpSession session;
  McpWorker worker;
  McpScratch *scratch;
  char block[16384], *line;
  size_t pos, end, used;
  McpSpan control, result, *sending;
  int committed;
  int64_t progress;
} Connection;

static int64_t milliseconds(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) || ts.tv_sec < 0 ||
      ts.tv_sec > (INT64_MAX - 999) / 1000) return -1;
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static const char *complete(Connection *c, McpOutcome status, int expired) {
  McpAction action = mcp_complete(&c->session.pending, c->scratch, status,
                                  c->worker.body, expired, &c->result);
  return action == MCP_SEND ? NULL : "mcp: reply failed\n";
}

static const char *dispatch(Connection *c, int64_t now) {
  McpScratch *scratch = c->scratch;
  McpAction action = mcp_rpc(&c->session, scratch, c->line, c->used, now, &c->control);
  c->used = 0;
  switch (action) {
    case MCP_SILENT:
    case MCP_SEND: return NULL;
    case MCP_OVER_LIMIT: return "mcp: request limit\n";
    case MCP_FATAL: return "mcp: reply failed\n";
    case MCP_COLLISION: return "mcp: duplicate active id\n";
    case MCP_START:
      if (!mcp_worker_start(&c->worker, &scratch->call, now, scratch->object))
        return complete(c, MCP_INTERNAL, 0);
      return NULL;
    case MCP_CANCEL:
      if (c->committed) return NULL;
      if (!mcp_worker_stop(&c->worker)) return "mcp: reap failed\n";
      if (c->sending == &c->result) c->sending = NULL;
      c->result.len = 0;
      c->session.pending.active = 0;
      return NULL;
  }
  return "mcp: request failed\n";
}

/* Process at most one frame or fragment per turn, keeping the remainder
   of a coalesced read. No unbounded buffering or discard after a limit. */
static const char *input(Connection *c, int64_t now, int *eof) {
  if (c->pos == c->end) {
    ssize_t n = read(STDIN_FILENO, c->block, sizeof c->block);
    if (!n) {
      *eof = 1;
      return c->used ? "mcp: incomplete frame\n" : NULL;
    }
    if (n < 0) {
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) return NULL;
      return "mcp: input failed\n";
    }
    c->pos = 0;
    c->end = (size_t)n;
  }
  char *p = c->block + c->pos;
  char *lf = memchr(p, '\n', c->end - c->pos);
  size_t part = lf ? (size_t)(lf - p) : c->end - c->pos;
  if (part > MCP_LINE_MAX - c->used) return "mcp: frame limit\n";
  memcpy(c->line + c->used, p, part);
  c->used += part;
  c->pos += part;
  if (!lf) return NULL;
  c->pos++;
  if (c->used && c->line[c->used - 1] == '\r') c->used--;
  return dispatch(c, now);
}

static int write_some(Connection *c, int64_t now) {
  McpSpan *s = c->sending;
  ssize_t n = write(STDOUT_FILENO, s->data, s->len);
  if (n < 0) return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
  if (!n) return 0;
  c->progress = now;
  s->data += n;
  s->len -= (size_t)n;
  if (s == &c->result) {
    c->committed = s->len != 0;
    if (!s->len) c->session.pending.active = 0;
  }
  if (!s->len) c->sending = NULL;
  return 1;
}

static const char *serve(Connection *c) {
  for (;;) {
    int64_t now = milliseconds();
    if (now < 0) return "mcp: clock failed\n";
    if (c->worker.pid) {
      McpOutcome status;
      McpWorkerState state = mcp_worker_step(&c->worker, now, c->scratch->object, &status);
      if (state == MCP_REAP_FAILED) return "mcp: reap failed\n";
      if (state != MCP_RUNNING) {
        const char *error = complete(c, status, state == MCP_EXPIRED);
        if (error) return error;
        now = milliseconds();
        if (now < 0) return "mcp: clock failed\n";
      }
    }

    /* Keep the choice across short writes. Only cancellation before the
       first byte may withdraw a selected result. */
    if (!c->sending && (c->control.len || c->result.len)) {
      c->sending = c->control.len ? &c->control : &c->result;
      c->progress = now;
    }
    int wait = -1;
    if (c->sending) {
      int64_t elapsed = now - c->progress;
      if (elapsed < 0 || elapsed >= STALL_MS) return "mcp: output failed\n";
      wait = STALL_MS - (int)elapsed;
    }
    if (c->worker.pid) {
      int64_t left = c->worker.deadline - now;
      /* EOF can precede waitable exit. No pipe event will follow it. */
      if (c->worker.fd < 0 && left > 2) left = 2;
      if (wait < 0 || left < wait) wait = (int)left;
    }
    int buffered = !c->control.len && c->pos < c->end;
    struct pollfd fds[] = {
      {c->control.len ? -1 : STDIN_FILENO, POLLIN, 0},
      {c->sending ? STDOUT_FILENO : -1, POLLOUT, 0},
      {c->worker.pid ? c->worker.fd : -1, POLLIN, 0}
    };
    if (poll(fds, 3, buffered ? 0 : wait) < 0) {
      if (errno == EINTR) continue;
      return "mcp: poll failed\n";
    }
    now = milliseconds();
    if (now < 0) return "mcp: clock failed\n";
    if (c->sending && now - c->progress >= STALL_MS) return "mcp: output failed\n";
    if (buffered || fds[0].revents) {
      int eof = 0;
      const char *error = input(c, now, &eof);
      if (error || eof) return error;
    }
    if (c->sending && fds[1].revents && !write_some(c, now)) return "mcp: output failed\n";
  }
}

int mcp_stdio(void) {
  const char *error = "mcp: setup failed\n";
  int in = fcntl(STDIN_FILENO, F_GETFL), out = fcntl(STDOUT_FILENO, F_GETFL);
  if (in >= 0 && out >= 0 && signal(SIGPIPE, SIG_IGN) != SIG_ERR &&
      signal(SIGCHLD, SIG_DFL) != SIG_ERR && !fcntl(STDIN_FILENO, F_SETFL, in | O_NONBLOCK)) {
    if (!fcntl(STDOUT_FILENO, F_SETFL, out | O_NONBLOCK)) {
      Connection c = {0};
      c.scratch = malloc(sizeof *c.scratch);
      c.line = malloc(MCP_LINE_MAX);
      if (c.scratch && c.line) error = serve(&c);
      if (!mcp_worker_stop(&c.worker)) error = "mcp: reap failed\n";
      free(c.line);
      free(c.scratch);
      if (fcntl(STDOUT_FILENO, F_SETFL, out) && !error) error = "mcp: output failed\n";
    }
    if (fcntl(STDIN_FILENO, F_SETFL, in) && !error) error = "mcp: input failed\n";
  }
  if (!error) return 0;
  (void)write(STDERR_FILENO, error, strlen(error));
  return 2;
}
