#ifndef BARTER_MCP_H
#define BARTER_MCP_H

#include "mcp/json.h"

typedef enum {
  MCP_CHECK, MCP_FMT, MCP_EXPLAIN, MCP_LIST_BASE, MCP_SHOW_LAW
} McpTool;

typedef struct {
  McpTool tool;
  McpSpan input; /* Validated source, code or name. Empty for list-base. */
} McpCall;

typedef enum {
  MCP_SUCCESS, MCP_TOOL_ERROR, MCP_INTERNAL
} McpOutcome;

/* A worker writes one compact object, without an envelope, text copy
   or trailing LF. Only the protocol fixture replaces the dispatcher. */
McpOutcome mcp_dispatch(const McpCall *call, McpWriter *object);
int mcp_stdio(void);

#endif
