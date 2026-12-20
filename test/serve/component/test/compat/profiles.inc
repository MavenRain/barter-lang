/* Two fresh stdio conversations. This client includes neither the
   production JSON writer nor any S15 test support. */
#define VERSION_INFO "{\"name\":\"barter-lang\",\"version\":\"0.1.0\"}"
#define META_FIELDS "\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":" \
                    "\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}}"
#define REPLY_META ",\"_meta\":{\"io.modelcontextprotocol/serverInfo\":" VERSION_INFO "}"
#define INITIAL "{\"jsonrpc\":\"2.0\",\"id\":16,"
#define FOLLOW "{\"jsonrpc\":\"2.0\",\"id\":\"16\","
#define ASK_HINT "\"method\":\"tools/call\",\"params\":{\"name\":\"explain\"," \
                 "\"arguments\":{\"code\":\"REFUSE_OPEN\"}"
#define HINT "Use open only in a law def of domain/domain.lang."
#define REPLY_HINT "\"isError\":false,\"structuredContent\":{\"code\":\"REFUSE_OPEN\"," \
                   "\"hint\":\"" HINT "\"},\"content\":[{\"type\":\"text\",\"text\":" \
                   "\"{\\\"code\\\":\\\"REFUSE_OPEN\\\",\\\"hint\\\":\\\"" HINT "\\\"}\"}]"
#define RESULT_TYPE "\"resultType\":\"complete\","
#define TOOLS "\"capabilities\":{\"tools\":{}}"

static void line_exchange(const char *query, const char *reply) {
  send_bytes(query);
  expect_bytes(1,reply);
}

static void compare_stdio(void) {
  char *cmd[] = {"build/langc","mcp",NULL};
  spawn_compiler(cmd);
  line_exchange(INITIAL "\"method\":\"server/discover\",\"params\":{" META_FIELDS "}}\n",
                INITIAL "\"result\":{" RESULT_TYPE
                "\"supportedVersions\":[\"2026-07-28\",\"2025-11-25\"],"
                TOOLS REPLY_META "}}\n");
  line_exchange(FOLLOW ASK_HINT "," META_FIELDS "}}\n",
                FOLLOW "\"result\":{" RESULT_TYPE REPLY_HINT REPLY_META "}}\n");
  /* Modern requests do not initialize the legacy session. */
  line_exchange(FOLLOW ASK_HINT "}}\n",
                FOLLOW "\"error\":{\"code\":-32602,\"message\":"
                "\"Send initialize then notifications/initialized\"}}\n");
  seal_input();
  finish_compiler(0);
  spawn_compiler(cmd);
  line_exchange(INITIAL "\"method\":\"initialize\",\"params\":{\"protocolVersion\":"
                "\"2025-11-25\",\"capabilities\":{},\"clientInfo\":"
                "{\"name\":\"s16-b01\",\"version\":\"1\"}}}\n",
                INITIAL "\"result\":{\"protocolVersion\":\"2025-11-25\"," TOOLS
                ",\"serverInfo\":" VERSION_INFO "}}\n");
  line_exchange("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n"
                FOLLOW ASK_HINT "}}\n",FOLLOW "\"result\":{" REPLY_HINT "}}\n");
  line_exchange(INITIAL "\"method\":\"ping\"}\r\n",INITIAL "\"result\":{}}\n");
  seal_input();
  finish_compiler(0);
  EXACT(ordinal == 2);
}
