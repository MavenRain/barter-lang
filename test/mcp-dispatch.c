/* S15 U2 only. Identify the validated input that reached this boundary.
   The single fixed hint is the wire example, without a catalogue lookup. */
#include "mcp/mcp.h"

#include <stdio.h>

McpOutcome mcp_dispatch(const McpCall *call, McpWriter *object) {
  const char *name = NULL;
  switch (call->tool) {
    case MCP_CHECK: name = "check"; break;
    case MCP_FMT: name = "fmt"; break;
    case MCP_EXPLAIN:
      /* Faults are confined to this test link. */
      if (mcp_equal(call->input, "FIXTURE_BAD_JSON")) {
        mcp_put(object, "{\"ok\":}");
        return MCP_SUCCESS;
      }
      if (mcp_equal(call->input, "FIXTURE_DUPLICATE")) {
        mcp_put(object, "{\"k\":1,\"\\u006b\":2}");
        return MCP_TOOL_ERROR;
      }
      if (mcp_equal(call->input, "FIXTURE_FAILED")) return MCP_INTERNAL;
      if (mcp_equal(call->input, "REFUSE_DIV")) {
        mcp_put(object, "{\"code\":\"REFUSE_DIV\",\"hint\":\"Use the operations of the domain "
                        "on this word. Do not read its value.\"}");
        return MCP_SUCCESS;
      }
      name = "explain";
      break;
    case MCP_LIST_BASE:
      mcp_put(object, "{\"fixture\":\"list-base\"}");
      return MCP_SUCCESS;
    case MCP_SHOW_LAW: name = "show-law"; break;
  }
  if (!name) return MCP_INTERNAL;
  char count[32];
  int n = snprintf(count, sizeof count, "%zu", call->input.len);
  if (n < 1 || (size_t)n >= sizeof count) return MCP_INTERNAL;
  mcp_put(object, "{\"fixture\":");
  mcp_string(object, name);
  mcp_put(object, ",\"bytes\":");
  mcp_put(object, count);
  mcp_put(object, "}");
  return MCP_SUCCESS;
}
