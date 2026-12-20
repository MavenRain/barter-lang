#ifndef BARTER_MCP_TOOLS_H
#define BARTER_MCP_TOOLS_H

#include "mcp/mcp.h"

/* Reference lookups use only compiler data and the embedded domain. */
McpOutcome mcp_reference(const McpCall *call, McpWriter *object);

#ifdef BARTER_MCP_WORKER_TEST
int mcp_test_result(const McpCall *call, McpWriter *object);
#endif

#endif
