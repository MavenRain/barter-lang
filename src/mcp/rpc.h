#ifndef BARTER_MCP_RPC_H
#define BARTER_MCP_RPC_H

#include "mcp/mcp.h"
#include <stdint.h>

#define MCP_OBJECT_MAX ((size_t)7 << 20)
#define MCP_REPLY_MAX ((size_t)24 << 20)

typedef enum { MCP_FRESH, MCP_WAITING, MCP_READY } McpLegacy;

/* Input lines can be reused as soon as the child forks. Keep the decoded
   ID and the negotiated reply shape until the last output byte. */
typedef struct {
  char id[MCP_ID_MAX];
  size_t len;
  int active, string_id, modern;
} McpPending;

typedef struct {
  McpLegacy legacy;
  int64_t last_ms;
  unsigned credit_ms;
  McpPending pending;
} McpSession;

typedef enum {
  MCP_SEND, MCP_SILENT, MCP_START, MCP_CANCEL, MCP_COLLISION, MCP_OVER_LIMIT, MCP_FATAL
} McpAction;

typedef struct {
  McpDocument document;
  McpCall call;
  char control[16384]; /* Static schemas, discovery, ping and small errors. */
  char object[MCP_OBJECT_MAX];
  char wire[MCP_REPLY_MAX];
  char fallback[2048]; /* Fits even a fully escaped maximum-length worker ID. */
} McpScratch;

/* A zeroed session starts fresh. Control and worker replies use separate
   storage. MCP_START borrows the call from this line until fork. */
McpAction mcp_rpc(McpSession *session, McpScratch *scratch, char *line,
                  size_t len, int64_t now_ms, McpSpan *reply);
McpAction mcp_complete(const McpPending *pending, McpScratch *scratch,
                       McpOutcome outcome, size_t len, int expired, McpSpan *reply);

#endif
