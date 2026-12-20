/* Private companion only. Its proof object never enters a service. */
#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "mcp/worker.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include "descriptors.h"

#ifdef BARTER_MCP_WORKER_TEST
#error This observer requires the real dispatcher
#endif

static int channel_proved;

static McpOutcome isolated_dispatch(const McpCall *call, McpWriter *out) {
  static const char name[] = "REFUSE_OPEN";
  static const char hint[] =
    "{\"code\":\"REFUSE_OPEN\",\"hint\":\"Use open only in a law def of domain/domain.lang.\"}";
  int fd = pipe_controls();
  if (!channel_proved || fd<3 || getenv("BARTER_TEST_PARENT_ONLY") ||
      call->tool!=MCP_EXPLAIN || call->input.len!=sizeof name-1 ||
      !call->input.data || memcmp(call->input.data,name,sizeof name-1) ||
      !out->data || out->len || out->failed) _exit(96);
  if (mcp_dispatch(call,out)!=MCP_SUCCESS || out->failed ||
      out->len!=sizeof hint-1 || memcmp(out->data,hint,sizeof hint-1) ||
      private_result()!=fd) _exit(97);
#ifndef ISOLATION_PASSTHROUGH
  out->len=0;
  mcp_put(out,"{\"channel\":3,\"extra\":0,\"pipe\":1,\"controls\":4,\"hint\":1}");
  if (out->failed) _exit(98);
#endif
  return MCP_SUCCESS;
}

#define main observed_companion
#define mcp_dispatch isolated_dispatch
#include "../author/observer.c"
#undef mcp_dispatch
#undef main

int main(int argc, char **argv) {
  const char *locale = getenv("LC_ALL");
  const char *zones = getenv("MallocMediumZone");
  if (argc!=1 || !argv[0] || !locale || strcmp(locale,"C") ||
      !zones || strcmp(zones,"0") || getenv("BARTER_TEST_PARENT_ONLY") ||
      !channel_controls()) return 95;
  channel_proved=1;
  return observed_companion();
}
