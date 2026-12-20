/* Client expectations share only the independent fixture reader. The
   production JSON parser, frame decoder and Base64 code are never linked. */
#define _DARWIN_C_SOURCE
#include "wire.h"
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define LEGACY_VERSION "2025-11-25"
#define MODERN_VERSION "2026-07-28"
#define MODERN_META "\"io.modelcontextprotocol/protocolVersion\":\"" MODERN_VERSION \
  "\",\"io.modelcontextprotocol/clientCapabilities\":{}"
#define AUTHORITY "Host: author.invalid\r\nOrigin: https://author.invalid\r\n"
#define ACCEPT "Accept: application/json, text/event-stream\r\n"
#define LEGACY_MARK "MCP-Protocol-Version: " LEGACY_VERSION "\r\nMCP-Session-Id: "
#define CURRENT_MARK "MCP-Protocol-Version: " MODERN_VERSION "\r\nMCP-Method: tools/call\r\nMCP-Name: "
#define PREFIX "{\"jsonrpc\":\"2.0\",\"id\":"
enum { WIRE_MAX = 262144, HEADER_MAX = 98304 };
static char bytes[WIRE_MAX+1];
static struct {
  char head[HEADER_MAX+1];
  size_t length;
  struct { const char *data; size_t len; } body;
} response;
typedef Hop CountTransport;
#define COUNT_DIRECT DIRECT
#define COUNT_MODERN MODERN
#include "../responses/reader.inc"

static int start(const Access *a, const char *route, const char *fields,
                 const char *body) {
  static char frame[98304];
  char head[32768];
  size_t size = body ? strlen(body) : 0;
  int fd;
  int n = snprintf(head,sizeof head,"%s /%s HTTP/1.1\r\n" AUTHORITY ACCEPT
                   "Connection: close\r\n%s%sContent-Length: %zu\r\n\r\n",
                   body ? "POST" : "DELETE",route,fields,
                   body ? "Content-Type: application/json\r\n" : "",size);
  REQUIRE(n > 0 && (size_t)n < sizeof head);
  record_bytes(JOURNAL_REQUEST,head,(size_t)n);
  record_bytes(JOURNAL_REQUEST,body,size);
  fd = connect_local(a->port);
  /* Coalesce head+body into one write so early 400 header rejection + close
     does not race a second write and trigger TCP RST (ECONNRESET) on Darwin. */
  if (size && (size_t)n + size <= sizeof frame) {
    memcpy(frame,head,(size_t)n);
    memcpy(frame+n,body,size);
    exact_write(fd,frame,(size_t)n+size);
  } else {
    exact_write(fd,head,(size_t)n);
    if (size) exact_write(fd,body,size);
  }
  return fd;
}

void want_silence(int fd) {
  struct pollfd p = {fd,POLLIN,0};
  REQUIRE(fd >= 0 && !poll(&p,1,0) && !p.revents);
  record_line(JOURNAL_GATE,"before-release-silent");
}

void read_response(int fd) {
  size_t used = 0, i;
  for (;;) {
    ssize_t n;
    ready_io(fd,POLLIN);
    REQUIRE(used < sizeof bytes);
    n = recv(fd,bytes+used,sizeof bytes-used,0);
    if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
    REQUIRE(n >= 0);
    if (!n) break;
    used += (size_t)n;
  }
  REQUIRE(!close(fd));
  record_bytes(JOURNAL_RESPONSE,bytes,used);
  REQUIRE(used <= WIRE_MAX && !memchr(bytes,0,used));
  bytes[used] = 0;
  for (i = 0; i+4 <= used; ++i)
    if (!memcmp(bytes+i,"\r\n\r\n",4)) break;
  REQUIRE(i+4 <= used && i+4 <= HEADER_MAX);
  response.length = i+4;
  memcpy(response.head,bytes,response.length);
  response.head[response.length] = 0;
  response.body.data = bytes+response.length;
  response.body.len = used-response.length;
}

static void same_body(const char *body) {
  size_t n = strlen(body);
  REQUIRE(response.body.len == n && !memcmp(response.body.data,body,n));
}

static void legacy_header(const Access *a, char *buf, size_t cap) {
  int n;
  REQUIRE(strlen(a->session) == 32);
  n = snprintf(buf,cap,LEGACY_MARK "%s\r\n",a->session);
  REQUIRE(n > 0 && (size_t)n < cap);
}

void open_access(Access *a) {
  static const char init[] = PREFIX "0,\"method\":\"initialize\",\"params\":{"
    "\"protocolVersion\":\"" LEGACY_VERSION "\",\"capabilities\":{},"
    "\"clientInfo\":{\"name\":\"price-client\",\"version\":\"1\"}}}";
  static const char ack[] = PREFIX "0,\"result\":{\"protocolVersion\":\""
    LEGACY_VERSION "\",\"capabilities\":{\"tools\":{}},"
    "\"serverInfo\":{\"name\":\"barter-lang\",\"version\":\"0.1.0\"}}}\n";
  static const char label[] = "\r\nMCP-Session-Id: ";
  const char *s;
  REQUIRE(!a->session[0]);
  read_response(start(a,"mcp","",init));
  s = strstr(response.head,label);
  REQUIRE(s);
  s += sizeof label-1;
  REQUIRE(strlen(s) == 36 && !memcmp(s+32,"\r\n\r\n",4));
  for (size_t i = 0; i < 32; ++i) REQUIRE(s[i] >= 33 && s[i] <= 126);
  memcpy(a->session,s,32);
  a->session[32] = 0;
  REQUIRE(head_matches("200 OK",NULL,NULL,a->session,NULL));
  same_body(ack);
}

void confirm_access(const Access *a) {
  static const char notice[] =
    "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}";
  char legacy[128];
  legacy_header(a,legacy,sizeof legacy);
  read_response(start(a,"mcp",legacy,notice));
  REQUIRE(head_matches("202 Accepted",NULL,NULL,NULL,NULL));
  same_body("");
}

void negotiate(Access *a) {
  open_access(a);
  confirm_access(a);
}

void retire_access(Access *a) {
  char legacy[128];
  legacy_header(a,legacy,sizeof legacy);
  read_response(start(a,"mcp",legacy,NULL));
  REQUIRE(head_matches("204 No Content",NULL,NULL,NULL,NULL));
  same_body("");
  memset(a->session,0,sizeof a->session);
}

#include "tools.inc"
#include "base.inc"

void send_cancel(const Access *a, int as_string) {
  char header[128], body[256];
  int n = snprintf(body,sizeof body,
    "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\","
    "\"params\":{\"requestId\":%s}}",as_string ? "\"0\"" : "0");
  REQUIRE(n > 0 && (size_t)n < sizeof body);
  legacy_header(a,header,sizeof header);
  read_response(start(a,"mcp",header,body));
  REQUIRE(head_matches("202 Accepted",NULL,NULL,NULL,NULL));
  same_body("");
}

void want_internal(Hop via) {
  static const char error[] = ",\"error\":{\"code\":-32603,\"message\":\"Internal error\"}}";
  if (via == DIRECT) {
    REQUIRE(head_matches("500 Internal Server Error",NULL,NULL,NULL,NULL));
    same_body("{\"error\":{\"kind\":\"internal\",\"message\":\"Internal error\"}}");
  } else {
    char obj[256];
    int n = snprintf(obj,sizeof obj,PREFIX "%s%s\n",
                     via == MODERN ? "\"a\\u0000\\\"\\\\\"" : "-0",error);
    REQUIRE(head_matches("200 OK",NULL,NULL,NULL,NULL));
    REQUIRE(n > 0 && (size_t)n < sizeof obj);
    same_body(obj);
  }
}

void want_busy(Hop via) {
  if (via == DIRECT) {
    REQUIRE(head_matches("503 Service Unavailable",NULL,NULL,NULL,NULL));
    same_body("");
  } else {
    /* Busy is the existing S15 completed tool error in an HTTP body. */
    REQUIRE(response.body.len && response.body.data[response.body.len-1] == '\n');
    REQUIRE(head_matches("200 OK",NULL,NULL,NULL,NULL));
    --response.body.len;
    REQUIRE(result_matches(via,
      "{\"error\":{\"kind\":\"busy\",\"message\":\"A tool is already running\"}}",1,NULL));
    ++response.body.len;
  }
}

void want_limit(Hop via) {
  if (via == DIRECT) {
    want_transport("429 Too Many Requests",NULL);
  } else {
    REQUIRE(response.body.len && response.body.data[response.body.len-1] == '\n');
    REQUIRE(head_matches("200 OK",NULL,NULL,NULL,NULL));
    --response.body.len;
    REQUIRE(result_matches(via,
      "{\"error\":{\"kind\":\"rate_limit\",\"message\":\"Too many tool calls\"}}",1,NULL));
    ++response.body.len;
  }
}

void want_transport(const char *status, const char *allow) {
  REQUIRE(head_matches(status,NULL,NULL,NULL,allow));
  same_body("");
}

int send_large(const Access *api, const char *body, const PaymentText *payment) {
  char head[32768], field[17000];
  size_t len = strlen(body);
  int n, fd;
  signature_field(field,sizeof field,payment);
  n = snprintf(head,sizeof head,"POST /fmt HTTP/1.1\r\n" AUTHORITY ACCEPT
    "Connection: close\r\n%sContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n",
    field,len);
  REQUIRE(n > 0 && (size_t)n < sizeof head && len && len < WIRE_MAX);
  record_bytes(JOURNAL_REQUEST,head,(size_t)n);
  record_bytes(JOURNAL_REQUEST,body,len);
  fd = narrow_socket(api->port);
  exact_write(fd,head,(size_t)n);
  exact_write(fd,body,len);
  return fd;
}

void check_prefix(int fd, const char *whole, const char *proof, size_t prefix) {
  size_t len = strlen(whole);
  read_response(fd);
  REQUIRE(prefix && prefix <= len && len < WIRE_MAX && response.body.len == prefix &&
          !memcmp(response.body.data,whole,prefix));
  response.body.len = len;
  REQUIRE(head_matches("200 OK",NULL,proof,NULL,NULL));
  response.body.len = prefix;
}

int rpc_send(const Access *a, const char *headers, const char *body) {
  return start(a,"mcp",headers,body);
}

void rpc_expect(int fd, const char *status, const char *body) {
  read_response(fd);
  REQUIRE(head_matches(status,NULL,NULL,NULL,NULL));
  same_body(body);
}

void rpc_legacy(const Access *a, char *text, size_t cap) {
  legacy_header(a,text,cap);
}

#include "carriers.inc"
