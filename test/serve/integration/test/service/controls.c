/* One new service and independently generated request stream per mode.
   RPC errors and silence are compared through HTTP EOF, not by substring. */
#include "stack.h"
#include <stdio.h>
#include <string.h>
#include "descriptors.inc"

#define L "2025-11-25"
#define M "2026-07-28"
#define FIELD "MCP-Protocol-Version: "
#define METHOD "Mcp-Method: "
#define NAME "Mcp-Name: "
#define VER FIELD M "\r\n"
#define MARK(m) VER METHOD m "\r\n"
#define CALL MARK("tools/call")
#define LIST MARK("tools/list")
#define TOOL NAME "list-base\r\n"
#define RPC "{\"jsonrpc\":\"2.0\","
#define ZERO RPC "\"id\":0,"
#define NS "io.modelcontextprotocol/"
#define VERSION(x) "\"" NS "protocolVersion\":\"" x "\""
#define CAPS "\"" NS "clientCapabilities\":{}"
#define META VERSION(M) "," CAPS
#define USING(m) "\"method\":\"" m "\",\"params\":{\"_meta\":{"
#define SERVER "\"_meta\":{\"" NS "serverInfo\":{\"name\":\"barter-lang\",\"version\":\"0.1.0\"}}"
#define COMPLETE "\"resultType\":\"complete\","
#define VERSIONS "[\"" M "\",\"" L "\"]"
#define OK "200 OK"
#define BAD "400 Bad Request"
#define UNFOUND "404 Not Found"
#define ACCEPTED "202 Accepted"
#define INVALID ZERO "\"error\":{\"code\":-32602,\"message\":\"Invalid params\"}}\n"
#define PING ZERO "\"method\":\"ping\"}"
#define PONG ZERO "\"result\":{}}\n"
static unsigned valid, errors, offers;

static void quiet(void) {
  check_book(1);
  price_quiet();
  quiet_facilitator(&local.facilitator);
  REQUIRE(!local.facilitator.totals.verifies && !local.facilitator.totals.submissions &&
          !local.facilitator.totals.consumed);
}

static void sent(void) {
  watch(WATCH_FIRST_WRITE,1,NULL);
  watch(WATCH_FINISH,1,NULL);
}

static void control(Hop via, const char *head, const char *body,
                    const char *status, const char *expected) {
  rpc_expect(rpc_send(&local.api,head,body),status,expected);
  sent();
  control_count(via);
  quiet();
  ++valid;
}

static void refused(Hop via, int unclassified, const char *head, const char *body,
                    const char *status, const char *expected) {
  rpc_expect(rpc_send(&local.api,head,body),status,expected);
  sent();
  if (unclassified) malformed_count();
  else {
    count_line(via,"none","received",NULL);
    count_line(via,"none","malformed",NULL);
    count_line(via,"none","delivered",NULL);
  }
  quiet();
  ++errors;
}

static void inventory(Hop via, const char *head, const char *body) {
  char value[4096];
  int n = snprintf(value,sizeof value,ZERO "\"result\":{%s\"tools\":[%s,%s,%s,%s,%s]%s}}\n",
                   via == MODERN ? COMPLETE : "",
                   permitted[0],permitted[1],permitted[2],permitted[3],permitted[4],
                   via == MODERN ? "," SERVER : "");
  REQUIRE(n > 0 && (size_t)n < sizeof value);
  control(via,head,body,OK,value);
}

#include "modern_http.inc"
#include "legacy_http.inc"

int main(int argc, char **argv) {
  static const char *const modes[] = {"modern","legacy","age"};
  if (argc != 2) return 2;
  for (unsigned i=0; i<sizeof modes/sizeof modes[0]; ++i) {
    if (strcmp(argv[1],modes[i])) continue;
    client_begin();
    record_line(JOURNAL_BRANCH,modes[i]);
    begin_stack(price_open());
    quiet();
    if (i == 0) modern();
    else if (i == 1) legacy();
    else age();
    end_stack();
    price_close();
    check_totals(9+3*(valid+errors+offers),0,0,0);
    client_finish();
    return printf("controls %s free %u errors %u offers %u records %u\n",
                  modes[i],valid+3,errors,offers,9+3*(valid+errors+offers))>0 ? 0 : 1;
  }
  return 2;
}
