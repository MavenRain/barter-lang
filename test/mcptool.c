/* S15 protocol client. Run one group against a separate TinyCC executable.
   No MCP headers, decoder, descriptor table or fixture implementation here. */
#define _POSIX_C_SOURCE 200809L
#include "mcp-client.h"

#define SCHEMA "\"inputSchema\":{\"$schema\":\"https://json-schema.org/draft/2020-12/schema\"," \
               "\"type\":\"object\",\"properties\":{"
#define FIELD(k) "\"" k "\":{\"type\":\"string\"}},\"required\":[\"" k "\"]"
#define DESC(t,d,fields) "{\"name\":\"" t "\",\"description\":\"" d "\"," SCHEMA \
                         fields ",\"additionalProperties\":false}}"
#define TOOLS "\"tools\":[" \
  DESC("check","Check guest source and report progress and the first refusal. No execution or kit mode.",FIELD("source")) "," \
  DESC("fmt","Format guest syntax without type checking or writing files.",FIELD("source")) "," \
  DESC("explain","Look up a public compiler hint. Historical hints never permit kit mode or guest law declarations.",FIELD("code")) "," \
  DESC("list-base","List implemented guest types and operations with restrictions on their use.","},\"required\":[]") "," \
  DESC("show-law","Look up an embedded law definition or a named plan obligation. No proof is rechecked.",FIELD("name")) "]"

/* Compare both representations against an independent compact JSON literal.
   These fixtures have no raw control bytes. Quote the text copy separately. */
static void tool(int line, const char *id, int modern, int error, const char *object) {
  char escaped[2048], expected[4096];
  size_t used = 0;
  for (const char *p = object; *p; p++) {
    REQUIRE((unsigned char)*p >= 32 && used + 2 < sizeof escaped);
    if (*p == '\\' || *p == '"') escaped[used++] = '\\';
    escaped[used++] = *p;
  }
  escaped[used] = '\0';
  int n = snprintf(expected, sizeof expected,
      RPC "\"id\":%s,\"result\":{%s\"isError\":%s,\"structuredContent\":%s,"
      "\"content\":[{\"type\":\"text\",\"text\":\"%s\"}]%s}}\n",
      id, modern ? MODERN : "", error ? "true" : "false",
      object, escaped, modern ? INFO : "");
  REQUIRE(n > 0 && (size_t)n < sizeof expected);
  expect_line(line, expected);
}

#define TOOL_CASE(label,input,id,modern,error,obj) do { \
  fixture = label; send_line(input "\n"); tool(__LINE__,id,modern,error,obj); \
} while (0)

static void h1(void) {
  launch("idle and clean EOF");
  quiet();
  finish(0, NULL);

  const char *bad[] = {"--kit", "--json", "--other", "extra.lang"};
  for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
    start(bad[i], "mcp", (char *)bad[i], NULL);
    finish(2, "usage:");
  }
  start("kit prefix", "--kit", "mcp", NULL);
  finish(2, "usage:");
  start("kit with operand", "--kit", "mcp", "extra.lang");
  finish(2, "usage:");
  start("json prefix", "--json", "mcp", NULL);
  finish(2, "usage:");
  start("exact command", "mcpx", NULL, NULL);
  finish(2, "usage:");
  REQUIRE(access("mcp", F_OK) < 0 && errno == ENOENT);
  start("mcp as filename", "fmt", "mcp", NULL);
  finish(2, "cannot open mcp");

  launch("split and coalesced records");
  send_line("{\"json");
  quiet();
  send_line("rpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\r");
  quiet();
  send_line("\n" PING("\"two\"") "\n" PING("-9007199254740993") "\n");
  EXPECT(OK("1","{}") "\n");
  EXPECT(OK("\"two\"","{}") "\n");
  EXPECT(OK("-9007199254740993","{}") "\n");
  TOOL_CASE("escaped source and scalar ID",
            CALL("\"x\\n\\ud83d\\ude3a\"","{" META "," FMT "}"),
            "\"x\\n\xf0\x9f\x98\xba\"", 1, 0, "{\"fixture\":\"fmt\",\"bytes\":6}");
  send_line(RPC "\"id\":\"split\xf0\x9f");
  send_line("\x98\xba\"," METHOD("ping") "}\n");
  EXPECT(OK("\"split\xf0\x9f\x98\xba\"","{}") "\n");
  EXCHANGE("embedded zero ID", PING("\"a\\u0000b\""), OK("\"a\\u0000b\"","{}"));
  EXCHANGE("control and delimiter ID", PING("\"\\b\\f\\t\\r\\\"\\\\\\/\""),
           OK("\"\\b\\f\\t\\r\\\"\\\\/\"","{}"));
  EXCHANGE("single scalar escapes", PING("\"\\u007f\\u0080\\u0800\\udbff\\udfff\""),
           OK("\"\x7f\xc2\x80\xe0\xa0\x80\xf4\x8f\xbf\xbf\"","{}"));
  finish(0, NULL);

  launch("unfinished record");
  send_line(PING("\"private\""));
  finish(2, "mcp: incomplete frame\n");
  launch("CR is allowed only before LF");
  EXCHANGE("extra CR", PING("1") "\r\r", PARSE);
  EXCHANGE("embedded CR", RPC "\r\"id\":2," METHOD("ping") "}", PARSE);
  EXCHANGE("clean after CR", PING("3") "\r", OK("3","{}"));
  finish(0, NULL);
}

static void h2(void) {
  launch("modern first");
  EXCHANGE("discovery",REQUEST("\"d\"","server/discover",DISCOVERY),OK("\"d\"",DISCOVERED));
  EXCHANGE("modern list",REQUEST("0","tools/list",DISCOVERY),OK("0","{" MODERN TOOLS INFO "}"));
  EXCHANGE("modern ping",REQUEST("1","ping",DISCOVERY),ID("1") ERROR(-32601,"Method not found"));
  EXCHANGE("modern initialize",REQUEST("2","initialize",DISCOVERY),ID("2") ERROR(-32601,"Method not found"));
  EXCHANGE("discover needs metadata",ID("3") METHOD("server/discover") "}",BAD("3"));
  finish(0, NULL);

  launch("direct tool");
  TOOL_CASE("direct call before discovery",CALL("\"4\"","{" META "," TOOL("list-base") "}"),
            "\"4\"", 1, 0, "{\"fixture\":\"list-base\"}");
  EXCHANGE("legacy remains fresh",LIST("4"),EARLY("4"));
  send_line(INITIALIZED);
  EXCHANGE("out of order notification",LIST("5"),EARLY("5"));
  EXCHANGE("early ping",PING("6"),OK("6","{}"));
  EXCHANGE("incomplete hello",REQUEST("7","initialize","{\"protocolVersion\":\"2025-11-25\"}"),BAD("7"));
  EXCHANGE("legacy hello",REQUEST("1","initialize",HELLO("2025-11-25")),OK("1",OLD));
  EXCHANGE("waiting ping",PING("8"),OK("8","{}"));
  EXCHANGE("early call",CALL("9","{" TOOL("list-base") "}"),EARLY("9"));
  EXCHANGE("discover while waiting",REQUEST("10","server/discover",DISCOVERY),OK("10",DISCOVERED));
  EXCHANGE("still waiting",LIST("11"),EARLY("11"));
  send_line(INITIALIZED);
  TOOL_CASE("legacy example",
            CALL("2","{" TOOL("explain") ARGS("{\"code\":\"REFUSE_DIV\"}") "}"),
            "2", 0, 0, "{\"code\":\"REFUSE_DIV\",\"hint\":\"Use the operations of the domain on this word. Do not read its value.\"}");
  EXCHANGE("legacy list",LIST("12"),OK("12","{" TOOLS "}"));
  EXCHANGE("duplicate initialize",REQUEST("13","initialize",HELLO("2025-11-25")),
           ID("13") ERROR(-32602,"Already initialized"));
  EXCHANGE("mixed list",REQUEST("14","tools/list",DISCOVERY),OK("14","{" MODERN TOOLS INFO "}"));
  EXCHANGE("only version",REQUEST("15","tools/list","{\"_meta\":{" VERSION("2026-07-28") "}}"),BAD("15"));
  EXCHANGE("only caps",REQUEST("16","tools/list","{\"_meta\":{" CAPS "}}"),BAD("16"));
  EXCHANGE("only client info",REQUEST("17","tools/list","{\"_meta\":{\"" KEY "clientInfo\":{}}}"),BAD("17"));
  EXCHANGE("only log level",REQUEST("18","tools/list","{\"_meta\":{\"" KEY "logLevel\":\"debug\"}}"),BAD("18"));
  EXCHANGE("wrong version form",REQUEST("19","tools/list","{\"_meta\":{" VERSION("2025-11-25") "," CAPS "}}"),
           ID("19") ERROR(-32602,"Use initialize for 2025-11-25"));
  EXCHANGE("unsupported version",REQUEST("20","tools/list","{\"_meta\":{" VERSION("1900-01-01") "," CAPS "}}"),
           ID("20") "\"error\":{\"code\":-32022,\"message\":\"Unsupported protocol version\","
           "\"data\":{\"supported\":" VERSIONS ",\"requested\":\"1900-01-01\"}}}");
  EXCHANGE("wrong caps type",REQUEST("21","tools/list",
           "{\"_meta\":{" VERSION("2026-07-28") ",\"" KEY "clientCapabilities\":[]}}"),BAD("21"));
  EXCHANGE("invalid client",REQUEST("22","tools/list","{\"_meta\":{" BOTH ",\"" KEY "clientInfo\":{\"name\":1}}}"),BAD("22"));
  EXCHANGE("invalid level",REQUEST("23","tools/list","{\"_meta\":{" BOTH ",\"" KEY "logLevel\":\"trace\"}}"),BAD("23"));
  EXCHANGE("invalid icon metadata",REQUEST("26","tools/list",
           "{\"_meta\":{" BOTH ",\"" KEY "clientInfo\":{\"name\":\"c\",\"version\":\"1\","
           "\"icons\":[{\"src\":\"data:,x\",\"sizes\":[0]}]}}}"),BAD("26"));
  EXCHANGE("optional metadata",REQUEST("24","server/discover",
           "{\"_meta\":{" BOTH ",\"" KEY "logLevel\":\"notice\",\"" KEY
           "clientInfo\":{\"name\":\"c\",\"version\":\"1\"},\"x\":[null,1.25e-2]}}"),OK("24",DISCOVERED));
  EXCHANGE("legacy unaffected",REQUEST("25","tools/list","{\"_meta\":{\"progressToken\":0}}"),OK("25","{" TOOLS "}"));
  finish(0, NULL);

  launch("legacy counteroffer");
  EXCHANGE("counteroffer",REQUEST("1","initialize",HELLO("1900-01-01")),OK("1",OLD));
  send_line(INITIALIZED);
  EXCHANGE("counteroffer accepted",LIST("2"),OK("2","{" TOOLS "}"));
  finish(0, NULL);
}

#define TOOL_ERROR(k,m) "{\"error\":{\"kind\":\"" k "\",\"message\":\"" m "\"}}"
#define ARGS_ERROR TOOL_ERROR("invalid_arguments","Arguments must match the tool input schema")
#define INVALID_ARGS(label,id,name,a) \
  TOOL_CASE(label,CALL(id,"{" META "," TOOL(name) ARGS(a) "}"),id,1,1,ARGS_ERROR)

static void h3(void) {
  launch("bad records");
  EXCHANGE("empty frame","",PARSE);
  EXCHANGE("broken JSON","{\"id\":4,",PARSE);
  EXCHANGE("two values",PING("3") "{}",PARSE);
  EXCHANGE("BOM","\xef\xbb\xbf" PING("3"),PARSE);
  EXCHANGE("bad UTF-8",PING("\"\xc0\x80\""),PARSE);
  EXCHANGE("UTF-8 surrogate",PING("\"\xed\xa0\x80\""),PARSE);
  EXCHANGE("too high",PING("\"\xf4\x90\x80\x80\""),PARSE);
  EXCHANGE("unpaired lead",PING("\"\\ud800\""),PARSE);
  EXCHANGE("unpaired trail",PING("\"\\udc00\""),PARSE);
  EXCHANGE("unknown escape",PING("\"\\v\""),PARSE);
  EXCHANGE("leading zero",PING("01"),PARSE);
  EXCHANGE("bad exponent",PING("5e-"),PARSE);
  EXCHANGE("trailing comma",RPC "\"id\":1,}",PARSE);
  EXCHANGE("scalar","true",RPC ERROR(-32600,"Invalid Request"));
  EXCHANGE("batch","[" PING("1") "]",RPC ERROR(-32600,"Invalid Request"));
  EXCHANGE("null ID",PING("null"),RPC ERROR(-32600,"Invalid Request"));
  EXCHANGE("bool ID",PING("true"),RPC ERROR(-32600,"Invalid Request"));
  EXCHANGE("fraction ID",PING("1.0"),RPC ERROR(-32600,"Invalid Request"));
  EXCHANGE("exponent ID",PING("2e0"),RPC ERROR(-32600,"Invalid Request"));
  EXCHANGE("object ID",PING("{}"),RPC ERROR(-32600,"Invalid Request"));
  EXCHANGE("duplicate ID",ID("5") "\"i\\u0064\":6," METHOD("ping") "}",
           RPC ERROR(-32600,"Invalid Request"));
  EXCHANGE("escaped duplicate",RPC METHOD("ping") ",\"m\\u0065thod\":\"ping\",\"id\":\"7\"}",
           INVALID("\"7\""));
  EXCHANGE("nested duplicate",REQUEST("8","ping","{\"ignored\":[{\"a\":1,\"\\u0061\":2}]}"),INVALID("8"));
  EXCHANGE("missing version","{\"method\":\"ping\",\"id\":9}",INVALID("9"));
  EXCHANGE("nonstring method",ID("10") "\"method\":null}",INVALID("10"));
  EXCHANGE("mixed envelope",ID("11") METHOD("ping") ",\"result\":{}}",INVALID("11"));
  EXCHANGE("params array",REQUEST("12","ping","[]"),BAD("12"));
  EXCHANGE("unknown method",REQUEST("13","unknown",DISCOVERY),ID("13") ERROR(-32601,"Method not found"));
  EXCHANGE("unknown tool",CALL("14","{" META "," TOOL("build") "}"),BAD("14"));
  EXCHANGE("tool name is exact",CALL("15","{" META "," TOOL("fmt\\u0000x") "}"),BAD("15"));
  EXCHANGE("no cursor",REQUEST("16","tools/list","{" META ",\"cursor\":\"\"}"),BAD("16"));
  EXCHANGE("arguments array",CALL("17","{" META "," TOOL("fmt") ARGS("[]") "}"),BAD("17"));
  EXCHANGE("missing arguments object name",CALL("18","{" META "}"),BAD("18"));
  EXCHANGE("metadata type",REQUEST("19","tools/list","{\"_meta\":null}"),BAD("19"));
  send_line(RPC METHOD("notifications/example") "}\n"
            RPC METHOD("tools/call") ",\"params\":{" META "," TOOL("fmt") "}}\n"
            RPC METHOD("notifications/cancelled") ",\"params\":{\"requestId\":42}}\n"
            OK("77","{}") "\n" ID("88") ERROR(-32600,"ignored") "\n");
  quiet();
  EXCHANGE("usable after malformed input",REQUEST("\"ok\"","tools/list",DISCOVERY),
           OK("\"ok\"","{" MODERN TOOLS INFO "}"));
  finish(0, NULL);

  launch("invalid arguments");
  INVALID_ARGS("path", "1", "check", "{\"source\":\"\",\"path\":\"private\"}");
  INVALID_ARGS("NUL", "2", "fmt", "{\"source\":\"x\\u0000z\"}");
  TOOL_CASE("missing source", CALL("3","{" META "," TOOL("check") "}"),"3",1,1,ARGS_ERROR);
  INVALID_ARGS("wrong source type", "4", "fmt", "{\"source\":null}");
  INVALID_ARGS("bad code", "5", "explain", "{\"code\":\"lower\"}");
  INVALID_ARGS("bad name", "6", "show-law", "{\"name\":\"S1/\"}");
  INVALID_ARGS("no arguments allowed", "7", "list-base", "{\"kit\":true}");
  TOOL_CASE("empty guest input", CALL("8","{" META "," TOOL("check") ARGS("{\"source\":\"\"}") "}"),
            "8",1,0,"{\"fixture\":\"check\",\"bytes\":0}");
  EXCHANGE("still responsive",PING("9"),OK("9","{}"));
  finish(0, NULL);

  launch("dispatcher failure");
  EXCHANGE("corrupt object",CALL("\"bad\\n\"","{" META "," TOOL("explain") ARGS("{\"code\":\"FIXTURE_BAD_JSON\"}") "}"),
           ID("\"bad\\n\"") ERROR(-32603,"Internal error"));
  EXCHANGE("duplicate result key",CALL("5","{" META "," TOOL("explain") ARGS("{\"code\":\"FIXTURE_DUPLICATE\"}") "}"),
           ID("5") ERROR(-32603,"Internal error"));
  EXCHANGE("dispatcher reported error",CALL("6","{" META "," TOOL("explain") ARGS("{\"code\":\"FIXTURE_FAILED\"}") "}"),
           ID("6") ERROR(-32603,"Internal error"));
  EXCHANGE("usable after bad output",REQUEST("7","tools/list",DISCOVERY),OK("7","{" MODERN TOOLS INFO "}"));
  finish(0, NULL);

  launch("source byte bound");
  send_line(ID("\"limit\"") METHOD("tools/call") ",\"params\":{" META ","
            TOOL("check") ",\"arguments\":{\"source\":\"");
  char block[4096];
  memset(block, 'a', sizeof block);
  for (int i = 0; i < 255; i++) send_bytes(block, sizeof block);
  send_bytes(block, sizeof block - 1);
  send_line("\\u00e9\"}}}\n");
  tool(__LINE__, "\"limit\"", 1, 1, TOOL_ERROR("source_limit","Source exceeds 1048576 UTF-8 bytes"));
  TOOL_CASE("valid lookup syntax",CALL("9","{" META "," TOOL("show-law") ARGS("{\"name\":\"s2Cross\"}") "}"),
            "9",1,0,"{\"fixture\":\"show-law\",\"bytes\":7}");
  finish(0, NULL);

  launch("overlong ID");
  send_line(RPC "\"id\":\"");
  send_bytes(block, 257);
  send_line("\"," METHOD("ping") "}\n");
  finish(2, "mcp: request limit\n");

  launch("overlong version");
  send_line(ID("3") METHOD("server/discover") ",\"params\":{\"_meta\":{" CAPS ",\"" KEY "protocolVersion\":\"");
  send_bytes(block, 129);
  send_line("\"}}}\n");
  finish(2, "mcp: request limit\n");

  launch("over-depth extension");
  send_line(ID("4") METHOD("ping") ",\"x\":");
  for (int i = 0; i < 32; i++) send_line("[");
  for (int i = 0; i < 32; i++) send_line("]");
  send_line("}\n");
  finish(2, "mcp: request limit\n");
}

int main(int argc, char **argv) {
  if (argc != 3 || signal(SIGPIPE, SIG_IGN) == SIG_ERR) return 2;
  server = argv[1];
  group = argv[2];
  if (strcmp(group, "H1") == 0) h1();
  else if (strcmp(group, "H2") == 0) h2();
  else if (strcmp(group, "H3") == 0) h3();
  else return 2;
  printf("%s passed (%u sessions, %u replies)\n", group, sessions, replies);
  return 0;
}
