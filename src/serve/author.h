#ifndef BARTER_SERVE_AUTHOR_H
#define BARTER_SERVE_AUTHOR_H
#include "mcp/worker.h"

/* One private author process and at most one authoring child per job.
   All three processes stay in the same supervised process group. */
typedef enum {
  AUTHOR_BUSY, AUTHOR_RESULT, AUTHOR_FAULT, AUTHOR_STOPPED,
  AUTHOR_EXPIRED, AUTHOR_BROKEN
} AuthorState;

typedef struct {
  uint64_t job;
  pid_t broker, worker;
  int broker_reaped, broker_status;
  int worker_reaped, worker_status;
  int packet_eof;
  McpOutcome outcome;
  McpSpan object;
} AuthorReport;

/* Internal transport storage. The caller owns the validated input and
   exclusive result space until a terminal state. A report exposes no
   result for any state other than AUTHOR_RESULT. */
typedef struct {
  uint64_t job;
  int fd, active;
  pid_t broker;
  int64_t deadline;
  McpSpan input;
  size_t sent, received, body;
  int stopping, failed, eof;
  uint64_t wire[8];
  AuthorReport report;
} ServeAuthor;

/* Validate the private sibling beside the current image. Do not search
   PATH, load a caller-selected executable or transfer configuration. */
int serve_author_available(void);
int serve_author_begin(ServeAuthor *, uint64_t job, const McpCall *, int64_t now);
AuthorState serve_author_step(ServeAuthor *, int64_t now, int cancel,
                             char object[MCP_OBJECT_MAX], AuthorReport *);
#endif
