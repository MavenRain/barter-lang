/* Typed requests after HTTP framing. Inspect only the public routing
   result, the immutable request and subsequent observable behavior. */
#include "serve/routing.h"
#include "serve/field.h"
#include "../http/payment.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static McpScratch scratch;
static ServeRouter router;
static ServeMessage message;
static uint64_t now = 4000;
static unsigned checks, starts, controls, errors, cancels, retirements;
static char text[HTTP_BODY+1], mirror[HTTP_BODY+1], result[16385];
static const char *const names[] = {"check","fmt","explain","list-base","show-law"};
static const char *const args[] = {
  "{\"source\":\"\"}", "{\"source\":\"path\\ntext\"}",
  "{\"code\":\"REFUSE_1\"}", "{}", "{\"name\":\"test_1\"}"
};
static const char *const inputs[] = {"","path\ntext","REFUSE_1","","test_1"};
static const FrameRoute paths[] = {FRAME_CHECK,FRAME_FMT,FRAME_EXPLAIN,FRAME_LIST,FRAME_LAW};
static const McpTool tools[] = {MCP_CHECK,MCP_FMT,MCP_EXPLAIN,MCP_LIST_BASE,MCP_SHOW_LAW};
#define ITEMS(x) (sizeof(x)/sizeof((x)[0]))
#define CHECK(p) do { if (!(p)) failure(__FILE__,__LINE__); } while (0)
#define MOD "2026-07-28"
#define LEG "2025-11-25"
#define NAME "io.modelcontextprotocol/"
#define VER "\"" NAME "protocolVersion\":\"" MOD "\""
#define CAPS "\"" NAME "clientCapabilities\":{}"
#define META VER "," CAPS
#define RPC "{\"jsonrpc\":\"2.0\","
#define METHOD(m) "\"method\":\"" m "\""
#define ID "\"id\":0,"
#define SERVER "\"io.modelcontextprotocol/serverInfo\":{\"name\":\"barter-lang\",\"version\":\"0.1.0\"}"
#define COMPLETE "\"resultType\":\"complete\""

static void failure(const char *file, int line) {
  fprintf(stderr,"routing check %u at %s line %d\n",checks,file,line);
  exit(1);
}

static McpSpan span(const char *s) {
  return s ? (McpSpan){s,strlen(s)} : (McpSpan){0};
}

static int equals(McpSpan a, const char *b) {
  return a.len == strlen(b) && (!a.len || (a.data && !memcmp(a.data,b,a.len)));
}

static void reset(void) {
  memset(&router,0,sizeof router);
  now = 4000;
}

static FrameRequest request(FrameRoute path, const char *body) {
  FrameRequest f = {0};
  f.route = path;
  f.method = FRAME_BODY;
  f.body = span(body);
  return f;
}

static FrameRequest modern(const char *method, const char *name, const char *body) {
  FrameRequest f = request(FRAME_RPC,body);
  f.protocol = span(MOD);
  f.rpc_method = span(method);
  f.tool = span(name);
  return f;
}

static FrameRequest legacy(const char *id, const char *body) {
  FrameRequest f = request(FRAME_RPC,body);
  f.protocol = span(LEG);
  f.session = span(id);
  return f;
}

static void route(FrameRequest f, ServeRoute expected, unsigned status) {
  ServeRoute got;
  uint64_t previous = router.active;
  ++checks;
  CHECK(f.body.len <= HTTP_BODY);
  if (f.body.len) memcpy(mirror,f.body.data,f.body.len);
  memset(&message,0x5b,sizeof message);
  got = serve_route(&router,&scratch,&f,(ServeMoment){1000,now},&message);
  CHECK(!f.body.len || !memcmp(mirror,f.body.data,f.body.len));
  CHECK(got == expected && message.status == status);
  CHECK(message.body.len < sizeof result);
  CHECK(!message.body.len || message.body.data);
  if (message.body.len) memcpy(result,message.body.data,message.body.len);
  result[message.body.len] = 0;
  CHECK(strlen(result) == message.body.len);
  if (expected == ROUTE_TOOL) {
    CHECK(!previous && message.job && router.active == message.job);
    CHECK(!message.body.len && !message.session[0]);
    ++starts;
  } else {
    CHECK(previous == router.active);
    CHECK(message.authorization == AUTH_NONE && !message.payment.original.len);
    if (expected == ROUTE_ERROR) ++errors;
    if (expected == ROUTE_CONTROL) ++controls;
    if (expected == ROUTE_CANCEL) {
      CHECK(previous && message.job == previous);
      ++cancels;
    } else CHECK(!message.job);
    if (status == 202 || status == 204) CHECK(!message.body.len);
  }
}

static void retire(uint64_t job) {
  CHECK(job && job == router.active);
  CHECK(!serve_retire(&router,0,now));
  CHECK(!serve_retire(&router,job+1,now) && router.active == job);
  CHECK(serve_retire(&router,job,now));
  CHECK(!router.active && !serve_retire(&router,job,now));
  ++retirements;
}

static void tool(unsigned index, CountTransport via, ServePaymentState paid) {
  CHECK(message.transport == via && message.call.tool == tools[index]);
  CHECK(equals(message.call.input,inputs[index]));
  CHECK(message.authorization == paid);
  if (via != COUNT_DIRECT) {
    CHECK(message.id.active && message.id.modern == (via == COUNT_MODERN));
    CHECK(message.id.len == 1 && message.id.id[0] == '0' && !message.id.string_id);
  }
}

static void code(const char *number) {
  char pattern[64];
  int n = snprintf(pattern,sizeof pattern,"\"code\":%s,",number);
  CHECK(n>0 && (size_t)n<sizeof pattern && strstr(result,pattern));
  CHECK(strstr(result,"\"error\":{") && !strstr(result,"\"result\":"));
}

#include "direct.inc"
#include "modern.inc"
#include "legacy.inc"
#include "payment.inc"
#include "capacity.inc"

int main(void) {
  direct_cases();
  modern_cases();
  legacy_cases();
  payment_cases();
  capacity_cases();
  CHECK(starts == retirements && checks == starts+controls+errors+cancels);
  CHECK(list_controls == 36);
  CHECK(checks == 286 && starts == 53 && controls == 127 && errors == 102 && cancels == 4);
  CHECK(printf("route checks %u tools %u controls %u errors %u cancels %u retired %u\n",
               checks,starts,controls,errors,cancels,retirements)>0);
  return fflush(stdout) != 0;
}
