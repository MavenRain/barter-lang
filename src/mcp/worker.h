#ifndef BARTER_MCP_WORKER_H
#define BARTER_MCP_WORKER_H

#include "mcp/rpc.h"
#include <sys/types.h>

#define MCP_WORK_MS 30000

/* A private, same-host pipe between fork and reap, never a protocol frame. */
typedef struct {
  uint32_t outcome, length;
} McpPacket;

typedef struct {
  pid_t pid; /* Zero when idle. A positive PID is owned until waitpid. */
  int fd;
  int64_t deadline;
  McpPacket packet;
  size_t header, body;
} McpWorker;

typedef enum {
  MCP_RUNNING, MCP_FINISHED, MCP_EXPIRED, MCP_REAP_FAILED
} McpWorkerState;

int mcp_worker_start(McpWorker *worker, const McpCall *call, int64_t now,
                     char object[MCP_OBJECT_MAX]);
/* Advance the pipe without blocking, including the EOF-to-exit interval.
   Only MCP_FINISHED supplies a result. Invalid packets become MCP_INTERNAL. */
McpWorkerState mcp_worker_step(McpWorker *worker, int64_t now,
                               char object[MCP_OBJECT_MAX], McpOutcome *result);
int mcp_worker_stop(McpWorker *worker);

#ifdef BARTER_MCP_WORKER_TEST
int mcp_test_timeout(const McpCall *call);
void mcp_test_pipe(const McpCall *call, int fd);
#endif

#endif
