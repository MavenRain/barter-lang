/* In-memory framing only. Link the actual parser as a separate unit.
   Do not link startup, price, authoring, counter or payment actions. */
#include "contract.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEXT(s) (McpSpan){s,sizeof(s)-1}
#define CHECK(test) do { if (!(test)) { \
  fprintf(stderr,"framing failure %s %d\n",__FILE__,__LINE__); exit(1); \
} } while (0)
#define ITEMS(a) (sizeof(a)/sizeof((a)[0]))
#define AUTHORITY "author.invalid"
#define HOST "Host: " AUTHORITY "\r\n"
#define POST "POST /check HTTP/1.1\r\n"
#define MEDIA "Content-Type: application/json\r\n"
#define LENGTH "Content-Length: 2\r\n"
#define BOTH "Accept: application/json, text/event-stream\r\n"
#define OK_BODY "\r\n{}"
#define STANDARD POST HOST MEDIA LENGTH
#define SIMPLE STANDARD OK_BODY
#define RPC "POST /mcp HTTP/1.1\r\n"
#define LEGACY "MCP-Protocol-Version: 2025-11-25\r\nMCP-Session-Id: ABCD\r\n"
#define HEAD "https://" AUTHORITY

enum { BODY = 8388608, LINES = 64, LINE = 2048, HEADERS = 32768, PAYMENT = 16384 };
static char bytes[HEADERS+BODY+256];
static size_t have;
static unsigned accepted, rejected, splits, timed_out, cut_short;

static int empty(McpSpan x) { return !x.data && x.len == 0; }
static int equals(McpSpan x, const char *s) {
  return x.data && x.len == strlen(s) && !memcmp(x.data,s,x.len);
}
static void hidden(const FrameRequest *v) {
  CHECK(v->route == FRAME_UNKNOWN && empty(v->host) && empty(v->origin) &&
        empty(v->payment) && empty(v->session) && empty(v->protocol) &&
        empty(v->rpc_method) && empty(v->tool) && empty(v->body));
}

static FrameState feed(ServeFrame *f, McpSpan s, FrameInput input, FrameRequest *v) {
  FrameState state;
  memset(v,0xa5,sizeof *v);
  state = serve_http_frame(f,TEXT(HEAD),s,input,v);
  CHECK(f->state == state && f->consumed <= s.len);
  if (state != FRAME_ACCEPT) hidden(v);
  if (state == FRAME_REJECT) CHECK(f->status >= 400 && f->status < 500);
  else CHECK(!f->status);
  return state;
}

static void reset(const char *s) {
  have = strlen(s);
  CHECK(have < sizeof bytes);
  memcpy(bytes,s,have);
}
static void push(const char *s) {
  size_t n = strlen(s);
  CHECK(n <= sizeof bytes-have);
  memcpy(bytes+have,s,n);
  have += n;
}
static void pad(size_t n, char c) {
  CHECK(n <= sizeof bytes-have);
  memset(bytes+have,c,n);
  have += n;
}

#include "status.inc"
#include "fragment.inc"
#include "bounds.inc"

int main(void) {
  request_status();
  fragmented();
  boundary_values();
  CHECK(printf("B02 framing accepted %u rejected %u splits %u expired %u eof %u\n",
               accepted,rejected,splits,timed_out,cut_short) > 0 && !fflush(stdout));
  return 0;
}
