/* H6 runs through real pipes except for the writer capacity and the
   explicit clock of mcp_rpc. All sizes are independent contract values. */
#ifndef TEST_MCP_LIMITS_H
#define TEST_MCP_LIMITS_H

#include "mcp/rpc.h"

static void entry(void) {
  char *bad[][3] = {
    {"--kit", "mcp", NULL}, {"mcp", "--kit", NULL},
    {"mcp", "--json", NULL}, {"mcp", "extra", NULL},
    {"--json", "mcp", NULL}, {"--kit", "mcp", "extra"}
  };
  for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
    start("exact compiler command", bad[i][0], bad[i][1], bad[i][2]);
    finish(2, "langc mcp\n");
  }
  launch("production stdio");
  quiet();
  EXCHANGE("modern discovery", REQUEST("1","server/discover",DISCOVERY), OK("1",DISCOVERED));
  initialize();
  EXCHANGE("legacy ping", PING("2"), OK("2","{}"));
  finish(0, NULL);
}

static void frames(void) {
  const size_t limit = 8u << 20;
  const char ping[] = PING("1");
  char *buf = malloc(limit + 2);
  REQUIRE(buf);
  memset(buf, ' ', limit + 2);
  memcpy(buf, ping, sizeof ping - 1);
  for (size_t len = limit - 1; len <= limit + 1; ++len) {
    launch("frame bytes before LF");
    if (len > limit) {
      /* The first excess byte ends the connection without waiting for LF. */
      send_bytes(buf, len);
      finish(2, "mcp: frame limit\n");
    } else {
      buf[len - 1] = '\r';
      buf[len] = '\n';
      send_bytes(buf, len + 1);
      EXPECT(OK("1","{}") "\n");
      EXCHANGE("next frame", PING("2"), OK("2","{}"));
      buf[len - 1] = buf[len] = ' ';
      finish(0, NULL);
    }
  }
  free(buf);
}

static void limit_reply(int excess, const char *expected) {
  if (excess) {
    finish(2, "mcp: request limit\n");
  } else {
    EXPECT(expected);
    EXCHANGE("after boundary", PING("92"), OK("92","{}"));
    finish(0, NULL);
  }
}

#define EXTRA ID("1") METHOD("ping") ",\"extra\":"
#define PONG OK("1","{}") "\n"

static void collections(void) {
  char buf[20000];
  for (int delta = -1; delta <= 1; ++delta) {
    launch("nested JSON containers");
    size_t depth = (size_t)(32 + delta);
    send_line(EXTRA);
    /* The top-level object already uses one level. */
    memset(buf, '[', depth - 1);
    memset(buf + depth - 1, ']', depth - 1);
    send_bytes(buf, (depth - 1) * 2);
    send_line("}\n");
    limit_reply(delta > 0, PONG);

    launch("tokens including object keys");
    /* Root, three pairs, the extra key and its array use nine tokens. */
    size_t items = (size_t)(8192 + delta - 9);
    for (size_t i = 0; i < items; ++i) memcpy(buf + 2 * i, "0,", 2);
    send_line(EXTRA "[");
    send_bytes(buf, items * 2 - 1);
    send_line("]}\n");
    limit_reply(delta > 0, PONG);

    launch("members of one object");
    size_t used = 0;
    for (int i = 0; i < 256 + delta; ++i) {
      int n = snprintf(buf + used, sizeof buf - used, "%s\"k%d\":0", i ? "," : "", i);
      checked(n, sizeof buf - used);
      used += (size_t)n;
    }
    send_line(EXTRA "{");
    send_bytes(buf, used);
    send_line("}}\n");
    limit_reply(delta > 0, PONG);
  }
}

static void fields(void) {
  char escaped[6 * 257], value[258], expected[1024];
  for (size_t i = 0; i < 257; ++i) memcpy(escaped + 6 * i, "\\u0037", 6);
  for (int delta = -1; delta <= 1; ++delta) {
    size_t n = (size_t)(256 + delta);
    memset(value, '7', n);
    value[n] = 0;
    launch("decoded key");
    send_line(ID("1") METHOD("ping") ",\"");
    send_bytes(escaped, 6 * n);
    send_line("\":0}\n");
    limit_reply(delta > 0, PONG);

    for (int str = 0; str <= 1; ++str) {
      launch(str ? "decoded string ID" : "integer ID");
      send_line(RPC "\"id\":");
      if (str) {
        send_line("\"");
        send_bytes(escaped, 6 * n);
        send_line("\"");
      } else {
        send_bytes(value, n);
      }
      send_line("," METHOD("ping") "}\n");
      const char *q = str ? "\"" : "";
      checked(snprintf(expected, sizeof expected, RPC "\"id\":%s%s%s,\"result\":{}}\n",
                       q, value, q), sizeof expected);
      limit_reply(delta > 0, expected);
    }

    n = (size_t)(128 + delta);
    value[n] = 0;
    launch("modern protocol version");
    send_line(ID("81") METHOD("server/discover") ",\"params\":{\"_meta\":{"
              CAPS ",\"" KEY "protocolVersion\":\"");
    send_bytes(escaped, 6 * n);
    send_line("\"}}}\n");
    checked(snprintf(expected, sizeof expected, ID("81")
      "\"error\":{\"code\":-32022,\"message\":\"Unsupported protocol version\","
      "\"data\":{\"supported\":" VERSIONS ",\"requested\":\"%s\"}}}\n", value), sizeof expected);
    limit_reply(delta > 0, expected);

    launch("legacy protocol version");
    send_line(ID("81") METHOD("initialize") ",\"params\":{\"capabilities\":{},"
              "\"clientInfo\":{\"name\":\"test\",\"version\":\"1\"},\"protocolVersion\":\"");
    send_bytes(escaped, 6 * n);
    send_line("\"}}\n");
    limit_reply(delta > 0, OK("81",OLD) "\n");

    launch("client version");
    send_line(ID("81") METHOD("server/discover") ",\"params\":{\"_meta\":{"
              BOTH ",\"" KEY "clientInfo\":{\"name\":\"test\",\"version\":\"");
    send_bytes(escaped, 6 * n);
    send_line("\"}}}}\n");
    limit_reply(delta > 0, OK("81",DISCOVERED) "\n");
  }
}

/* Each pair of parentheses enters one more parse_term. Include the
   initial term itself in the depth, independently of JSON nesting. */
static void parse_limits(void) {
  launch("guest parser depth");
  const char prefix[] = "def nested : Unit := ";
  char src[2100], expected[1024];
  for (int depth = 999; depth <= 1001; ++depth) {
    size_t pairs = (size_t)(depth - 1);
    size_t start = sizeof prefix - 1;
    memcpy(src, prefix, start);
    memset(src + start, '(', pairs);
    memcpy(src + start + pairs, "unit", 4);
    memset(src + start + pairs + 4, ')', pairs);
    src[start + 2 * pairs + 4] = 0;
    if (depth <= 1000) {
      guest_call(depth == 999 ? "1" : "2", "fmt", 1, src, 0,
          "{\"text\":\"def nested : Unit := unit\\n\",\"changed\":true,\"firstDifferenceLine\":1}");
    } else {
      checked(snprintf(expected, sizeof expected, "{\"diagnostics\":[{\"code\":\"PARSE_DEPTH\","
        "\"kernel\":null,\"file\":\"snippet.lang\",\"line\":1,\"col\":%zu,\"def\":\"nested\","
        "\"message\":\"terms nest deeper than 1000 levels\","
        "\"hint\":\"Make the term less deep. Use a def for each part.\"}]}", start + pairs + 1),
        sizeof expected);
      guest_call("3", "fmt", 1, src, 1, expected);
    }
  }
  finish(0, NULL);
}

/* The formatter adds an LF after a final comment. Check both large
   successful objects byte for byte, including all escaping and the LF
   on the wire. The next byte beyond this limit is covered by bounds. */
static void canonical_limits(void) {
  const size_t limit = 1u << 20;
  char *src = malloc(limit);
  REQUIRE(src);
  memset(src, 'x', limit);
  launch("canonical output just below and at capacity");
  for (size_t len = limit - 1; len <= limit; ++len) {
    send_line(len == limit ? FMT_START("2") "--" : FMT_START("1") "--");
    send_bytes(src, len - 3);
    send_line(FMT_END);
    if (len == limit) {
      BYTES(ID("2"));
      /* The frame is committed. A late cancellation cannot truncate it. */
      send_line(CANCEL_NEW("2") PING("3") "\n");
    } else {
      BYTES(ID("1"));
    }
    BYTES("\"result\":{" MODERN "\"isError\":false,\"structuredContent\":{\"text\":\"--");
    repeated('x', len - 3);
    BYTES("\\n\",\"changed\":true,\"firstDifferenceLine\":1},"
          "\"content\":[{\"type\":\"text\",\"text\":\"{\\\"text\\\":\\\"--");
    repeated('x', len - 3);
    BYTES("\\\\n\\\",\\\"changed\\\":true,\\\"firstDifferenceLine\\\":1}\"}]" INFO "}}\n");
    ++replies;
    if (len == limit) EXPECT(OK("3","{}") "\n");
  }
  free(src);
  finish(0, NULL);
}

/* The 7 MiB body limit prevents a valid call from reaching the 24 MiB
   final wire capacity. Test both writer sizes directly, with a sentinel
   byte at each end and a sticky failure on overflow. */
static void storage(size_t cap) {
  char *buf = malloc(cap + 2);
  REQUIRE(buf);
  memset(buf, '#', cap + 2);
  McpWriter w = {buf + 1, 0, cap, 0};
  char slab[4096];
  memset(slab, 'x', sizeof slab);
  while (w.len + sizeof slab < cap) mcp_append(&w, (McpSpan){slab, sizeof slab});
  mcp_append(&w, (McpSpan){slab, cap - w.len - 1});
  REQUIRE(!w.failed && w.len == cap - 1 && buf[cap] == '#');
  mcp_put(&w, "!");
  REQUIRE(!w.failed && w.len == cap && buf[cap] == '!');
  mcp_put(&w, "x");
  REQUIRE(w.failed && w.len == cap && buf[0] == '#' && buf[cap + 1] == '#');
  w.len = 0;
  mcp_put(&w, "y");
  REQUIRE(w.len == 0 && buf[1] == 'x');
  w.failed = 0;
  w.len = cap - 1;
  mcp_append(&w, (McpSpan){slab, SIZE_MAX});
  REQUIRE(w.failed && w.len == cap - 1 && buf[cap] == '!' && buf[cap + 1] == '#');
  free(buf);
}

static void object_limits(void) {
  REQUIRE(MCP_OBJECT_MAX == (7u << 20) && MCP_REPLY_MAX == (24u << 20));
  storage(7u << 20);
  storage(24u << 20);
  launch("worker packet and object capacity");
  for (size_t n = (7u << 20) - 1; n <= (7u << 20); ++n) {
    size_t len = n - (sizeof "{\"blob\":\"\"}" - 1);
    if (n == (7u << 20)) {
      send_line(MOCK("2","BLOB_AT"));
      BYTES(ID("2"));
    } else {
      send_line(MOCK("1","BLOB_BELOW"));
      BYTES(ID("1"));
    }
    BYTES("\"result\":{" MODERN "\"isError\":false,\"structuredContent\":{\"blob\":\"");
    repeated('x', len);
    BYTES("\"},\"content\":[{\"type\":\"text\",\"text\":\"{\\\"blob\\\":\\\"");
    repeated('x', len);
    BYTES("\\\"}\"}]" INFO "}}\n");
    ++replies;
  }
  send_line(MOCK("3","BLOB_ABOVE"));
  EXPECT(INTERNAL("3") "\n");
  /* A real reference must remain usable after the failed write. */
  send_line(MOCK("4","REFUSE_DIV"));
  result("4", 1, 0, "{\"code\":\"REFUSE_DIV\","
         "\"hint\":\"Use the operations of the domain on this word. Do not read its value.\"}");
  finish(0, NULL);
}

/* Force the same debit path as a known call with missing arguments. The
   clock is a parameter of the real router, never a protocol field. */
static void debit(McpSession *s, McpScratch *scratch, int64_t now, int limited) {
  char line[] = CALL("1","{" META "," TOOL("fmt") "}");
  McpSpan reply;
  REQUIRE(mcp_rpc(s, scratch, line, strlen(line), now, &reply) == MCP_SEND);
  REQUIRE(reply.len && reply.data[reply.len - 1] == '\n');
  REQUIRE(mcp_parse(&document, (char *)reply.data, reply.len - 1) == MCP_PARSED);
  const McpValue *r = mcp_get(document.nodes, "result");
  const McpValue *error = mcp_get(mcp_get(r, "structuredContent"), "error");
  field(error, "kind", limited ? "rate_limit" : "invalid_arguments");
}

static void credits(void) {
  McpScratch *scratch = malloc(sizeof *scratch);
  REQUIRE(scratch);
  for (int elapsed = 249; elapsed <= 251; ++elapsed) {
    McpSession s = {0};
    for (int i = 0; i < 9; ++i) debit(&s, scratch, 1000, i == 8);
    debit(&s, scratch, 1000 + elapsed, elapsed < 250);
    if (elapsed < 250) debit(&s, scratch, 1250, 0);
    debit(&s, scratch, 1251, 1);
    debit(&s, scratch, 1499, 1);
    debit(&s, scratch, 1500, 0);
    for (int i = 0; i < 9; ++i) debit(&s, scratch, 4000, i == 8);
  }
  free(scratch);
  rate();
}

#define REAL_BASE(i) CALL(i,"{" META "," TOOL("list-base") "}") "\n"

static void production_lifetime(void) {
  /* Submit in one atomic write. The parent must service the overlap
     before a pending reply can be committed. */
  launch("production busy, cancel, reuse and late cancellation");
  initialize();
  const char batch[] = CALL("1","{" TOOL("list-base") "}") "\n"
                       CALL("2","{" TOOL("explain") ARGS("{\"code\":\"REFUSE_DIV\"}") "}") "\n"
                       CANCEL("1")
                       CALL("3","{" TOOL("explain") ARGS("{\"code\":\"REFUSE_DIV\"}") "}") "\n";
  REQUIRE(sizeof batch - 1 <= 512);
  REQUIRE(write(in_fd, batch, sizeof batch - 1) == (ssize_t)(sizeof batch - 1));
  result("2", 0, 1, BUSY);
  result("3", 0, 0, "{\"code\":\"REFUSE_DIV\","
         "\"hint\":\"Use the operations of the domain on this word. Do not read its value.\"}");
  send_line(CANCEL("3") PING("4") "\n");
  EXPECT(OK("4","{}") "\n");
  finish(0, NULL);

  launch("broken output from production handler");
  close(out_fd);
  send_line(REAL_BASE("5"));
  wait_server(2, "mcp: output failed\n");
  close(in_fd);

  hold_output = 1;
  launch("EOF during real catalogue lookup");
  size_t filled = fill_output();
  send_line(REAL_BASE("6"));
  close(in_fd);
  wait_server(0, NULL);
  repeated('#', filled);
  char extra;
  REQUIRE(receive(out_fd, &extra, 1) == 0);
  close(out_fd);
}
#endif
