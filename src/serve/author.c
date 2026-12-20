/* The network process owns one socket and one exact companion PID.
   No fork, guest dispatch, blocking reads or blocking waits here. */
#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "serve/author_wire.h"
#include <errno.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include "author_spawn.h"

static int author_later(void) {
  return errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR;
}

static int write_argument(ServeAuthor *a) {
  size_t moved = 0;
  while (moved<AUTHOR_CHUNK && a->sent<a->input.len) {
    size_t n = a->input.len-a->sent;
    if (n>AUTHOR_CHUNK-moved) n = AUTHOR_CHUNK-moved;
    ssize_t sent = send(a->fd,a->input.data+a->sent,n,0);
    if (sent<0) return author_later();
    if (!sent) return 0;
    a->sent += (size_t)sent;
    moved += (size_t)sent;
  }
  return 1;
}

/* An acknowledgement is observable on its own turn, even when an
   immediate worker result is already queued behind it. */
static int author_header(ServeAuthor *a) {
  size_t limit = a->received<AUTHOR_ACK ? AUTHOR_ACK : sizeof a->wire;
  ssize_t n = recv(a->fd,(char *)a->wire+a->received,limit-a->received,0);
  if (n<0) return author_later();
  if (!n) return 0;
  a->received += (size_t)n;
  if (a->received==AUTHOR_ACK) {
    if (a->wire[AR_JOB]!=a->job || a->wire[AR_PID]>INT_MAX ||
        a->wire[AR_PID]==(uint64_t)a->broker) return 0;
    a->report.worker = (pid_t)a->wire[AR_PID];
  }
  if (a->received!=sizeof a->wire) return 1;
  const uint64_t *w = a->wire;
  if (w[AR_END]!=a->job || w[AR_EOF]>1 || w[AR_STATUS]>65535) return 0;
  int status = (int)w[AR_STATUS];
  if (a->report.worker) {
    if (!WIFEXITED(status) && !WIFSIGNALED(status)) return 0;
  } else if (status || w[AR_EOF] ||
             (w[AR_STATE]!=AUTHOR_STOPPED && w[AR_STATE]!=AUTHOR_BROKEN)) {
    return 0;
  }
  if (w[AR_STATE]==AUTHOR_RESULT)
    return !status && w[AR_EOF] && w[AR_SIZE] && w[AR_SIZE]<=MCP_OBJECT_MAX &&
           (w[AR_OUTCOME]==MCP_SUCCESS || w[AR_OUTCOME]==MCP_TOOL_ERROR);
  if (w[AR_SIZE] || w[AR_OUTCOME]!=MCP_INTERNAL) return 0;
  return (w[AR_STATE]==AUTHOR_FAULT && w[AR_EOF]) ||
         w[AR_STATE]==AUTHOR_EXPIRED || w[AR_STATE]==AUTHOR_STOPPED ||
         w[AR_STATE]==AUTHOR_BROKEN;
}

static int author_body(ServeAuthor *a, char *object) {
  size_t moved = 0;
  for (;;) {
    size_t more = (size_t)a->wire[AR_SIZE]-a->body;
    char extra;
    if (moved && !more) return 1;
    if (more>AUTHOR_CHUNK-moved) more = AUTHOR_CHUNK-moved;
    ssize_t n = recv(a->fd,more ? object+a->body : &extra,more ? more : 1,0);
    if (n<0) return author_later();
    if (!n) {
      a->eof = 1;
      return !more;
    }
    if (!more) return 0;
    a->body += (size_t)n;
    moved += (size_t)n;
    if (moved>=AUTHOR_CHUNK) return 1;
  }
}

static AuthorState author_finish(ServeAuthor *a, char *object) {
  AuthorReport *r = &a->report;
  pid_t got = waitpid(a->broker,&r->broker_status,WNOHANG);
  if (!got || (got<0 && errno==EINTR)) return AUTHOR_BUSY;
  r->broker_reaped = got==a->broker;
  if (close(a->fd)) a->failed = 1;
  a->fd = -1;
  a->active = 0;
  int sent = a->sent==a->input.len;
  a->input = (McpSpan){NULL,0};
  if (!r->broker_reaped || r->broker_status || a->failed || !a->eof ||
      a->received!=sizeof a->wire || a->body!=a->wire[AR_SIZE])
    return AUTHOR_BROKEN;
  r->worker_reaped = r->worker!=0;
  r->worker_status = (int)a->wire[AR_STATUS];
  r->packet_eof = (int)a->wire[AR_EOF];
  AuthorState state = (AuthorState)a->wire[AR_STATE];
  if (state==AUTHOR_BROKEN) return state;
  if (a->stopping) return (AuthorState)a->stopping;
  if (state==AUTHOR_STOPPED || !sent) return AUTHOR_BROKEN;
  if (state==AUTHOR_RESULT) {
    r->outcome = (McpOutcome)a->wire[AR_OUTCOME];
    r->object = (McpSpan){object,a->body};
  }
  return state;
}

AuthorState serve_author_step(ServeAuthor *a, int64_t now, int cancel,
                              char object[MCP_OBJECT_MAX], AuthorReport *out) {
  AuthorState state = AUTHOR_BUSY;
  if (!a || !a->active) return AUTHOR_BROKEN;
  if (!out || !object || now<0) a->failed = 1;
  if (!a->failed && !a->stopping && (cancel || now>=a->deadline)) {
    a->stopping = cancel ? AUTHOR_STOPPED : AUTHOR_EXPIRED;
    if (!a->eof && shutdown(a->fd,SHUT_WR) && errno!=ENOTCONN) a->failed = 1;
  }
  if (!a->failed && !a->eof) {
    int ok;
    if (!a->stopping && a->sent<a->input.len) ok = write_argument(a);
    else if (a->received<sizeof a->wire) ok = author_header(a);
    else ok = author_body(a,object);
    if (!ok) a->failed = 1;
  }
  if (a->failed && !a->eof) {
    shutdown(a->fd,SHUT_RDWR);
    a->eof = 1;
  }
  if (a->eof) state = author_finish(a,object);
  if (out) *out = a->report;
  return state;
}
