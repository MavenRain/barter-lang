/* Only build/langc-mcp-guest links these deterministic worker controls.
   The tool name and input schema are the regular validated explain slot. */
#define _POSIX_C_SOURCE 200809L
#include "mcp/worker.h"
#include "mcp/tools.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int fixture(const McpCall *call, const char *code) {
  return call->tool == MCP_EXPLAIN && mcp_equal(call->input, code);
}

static int descriptor(const char *key) {
  const char *s = getenv(key);
  if (!s || !*s) _exit(30);
  char *end;
  long fd = strtol(s, &end, 10);
  if (*end || fd < 3 || fd > INT_MAX) _exit(31);
  return (int)fd;
}

static void wait_gate(void) {
  for (int fd = 0; fd < 3; fd++) {
    if (fcntl(fd, F_GETFD) != -1 || errno != EBADF) _exit(32);
  }
  int report = descriptor("MCP_TEST_REPORT");
  int gate = descriptor("MCP_TEST_GATE");
  pid_t pid = getpid();
  if (write(report, &pid, sizeof pid) != (ssize_t)sizeof pid) _exit(33);
  char c;
  if (read(gate, &c, 1) != 1 || c != 'G') _exit(34);
}

int mcp_test_timeout(const McpCall *call) {
  return fixture(call, "TIMEOUT") ? 500 : MCP_WORK_MS;
}

/* No real guest has access to the result fd. Malformed private packets
   here test the parent's independent framing and status checks. */
void mcp_test_pipe(const McpCall *call, int fd) {
  if (fixture(call, "EXIT")) _exit(7);
  if (fixture(call, "NO_RESULT")) _exit(0);
  if (fixture(call, "SIGNAL")) {
    raise(SIGKILL);
    _exit(35);
  }
  McpPacket header = {MCP_SUCCESS, 2};
  if (fixture(call, "SHORT")) header.length = 3;
  else if (fixture(call, "INVALID")) header.outcome = 123;
  else if (fixture(call, "HUGE")) header.length = UINT32_MAX;
  else if (!fixture(call, "LATE_EXIT") && !fixture(call, "EXTRA")) return;
  if (write(fd, &header, sizeof header) != (ssize_t)sizeof header ||
      write(fd, "{}", 2) != 2) _exit(36);
  if (fixture(call, "EXTRA") && write(fd, "x", 1) != 1) _exit(37);
  _exit(fixture(call, "LATE_EXIT") ? 8 : 0);
}

/* Fall through to the real dispatcher for every non-fixture call. */
int mcp_test_result(const McpCall *call, McpWriter *out) {
  if (fixture(call, "HOLD") || fixture(call, "TIMEOUT")) {
    wait_gate();
    mcp_put(out, "{\"held\":true}");
  } else if (fixture(call, "BAD_JSON")) {
    mcp_put(out, "{\"missing\":}");
  } else if (fixture(call, "DUPLICATE")) {
    mcp_put(out, "{\"k\":1,\"\\u006b\":2}");
  } else if (fixture(call, "FAILED")) {
    /* Inject the writer failure explicitly. Unknown codes use explain. */
    out->failed = 1;
  } else if (fixture(call, "BLOB") || fixture(call, "BLOB_AT") ||
             fixture(call, "BLOB_BELOW") || fixture(call, "BLOB_ABOVE")) {
    char data[4096];
    size_t len = MCP_OBJECT_MAX - (sizeof "{\"blob\":\"\"}" - 1);
    if (fixture(call, "BLOB")) len = 1u << 20;
    if (fixture(call, "BLOB_BELOW")) len--;
    if (fixture(call, "BLOB_ABOVE")) len++;
    memset(data, 'x', sizeof data);
    mcp_put(out, "{\"blob\":\"");
    while (len) {
      size_t n = len < sizeof data ? len : sizeof data;
      mcp_append(out, (McpSpan){data, n});
      len -= n;
    }
    mcp_put(out, "\"}");
  } else {
    return 0;
  }
  return 1;
}
