#define BAD_FIELDS ZERO "\"error\":{\"code\":-32020,\"message\":\"Missing or mismatched MCP headers\"}}"
#define SUBMIT(n) USING("tools/call") META "},\"name\":\"" n "\",\"arguments\":{}}}"
#define MISSING ZERO SUBMIT("list-base")
#define FOREIGN "2024-01-01"
#define SENTINEL NAME "=?base64?bGlzdC1iYXNl?=\r\n"

static void modern_offer(const char *head) {
  static const char body[] = RPC "\"id\":\"a\\u0000\\\"\\\\\"," SUBMIT("list-base");
  static const ExpectedPrice p = {"price 3 3 1 5 20 2 7 19\n","3","10000"};
  Ticket ticket = local.base;
  int fd = rpc_send(&local.api,head,body);
  ticket.carrier = VIA_MCP;
  ticket.height = 3;
  price_reply(&p);
  watch(WATCH_PRICE,local.prices,p.answer);
  read_response(fd);
  want_offer(MODERN,&ticket);
  sent();
  count_line(MODERN,"list-base","received",NULL);
  count_line(MODERN,"list-base","challenge",&p);
  count_line(MODERN,"list-base","delivered",&p);
  quiet();
  ++offers;
}

static void modern(void) {
  static const char *const bad_headers[] = {
    METHOD "tools/call\r\n" TOOL, VER TOOL, CALL,
    FIELD L "\r\n" METHOD "tools/call\r\n" TOOL, MARK("Tools/call") TOOL,
    CALL NAME "List-base\r\n", CALL NAME "=?base64?%%?=\r\n",
    CALL NAME "=?base64?Y2hlY2s=?=\r\n",
    MARK("=?base64?dG9vbHMvY2FsbA==?=") TOOL,
    CALL NAME "=?base64?PT9iYXNlNjQ/YkdsemRDMWlZWE5sPz0=?=\r\n"
  };
  modern_offer(CALL TOOL);
  control(MODERN,MARK("server/discover"),ZERO USING("server/discover") META "}}}",OK,
      ZERO "\"result\":{" COMPLETE "\"supportedVersions\":" VERSIONS
      ",\"capabilities\":{\"tools\":{}}," SERVER "}}\n");
  inventory(MODERN,LIST,ZERO USING("tools/list") META "}}}");
  modern_offer(CALL SENTINEL "MCP-Session-Id: ignored-by-modern\r\n");
  for (size_t i=0; i<sizeof bad_headers/sizeof bad_headers[0]; ++i)
    refused(MODERN,0,bad_headers[i],MISSING,BAD,BAD_FIELDS);
  refused(MODERN,0,LIST,ZERO USING("tools/list") CAPS "}}}",BAD,BAD_FIELDS);
  refused(MODERN,0,LIST,ZERO USING("tools/list") VERSION(M) "}}}",OK,INVALID);
  refused(MODERN,0,FIELD FOREIGN "\r\n" METHOD "tools/list\r\n",
      ZERO USING("tools/list") VERSION(FOREIGN) "," CAPS "}}}",BAD,
      ZERO "\"error\":{\"code\":-32022,\"message\":\"Unsupported protocol version\","
      "\"data\":{\"supported\":" VERSIONS ",\"requested\":\"" FOREIGN "\"}}}\n");
  refused(MODERN,0,MARK("ping"),ZERO USING("ping") META "}}}",UNFOUND,
      ZERO "\"error\":{\"code\":-32601,\"message\":\"Method not found\"}}\n");
  refused(MODERN,0,LIST,ZERO USING("tools/list") META "},\"cursor\":\"\"}}",OK,INVALID);
  refused(MODERN,0,CALL NAME "missing\r\n",ZERO SUBMIT("missing"),OK,INVALID);
  refused(MODERN,1,CALL TOOL,ZERO "\"i\\u0064\":\"again\"," SUBMIT("list-base"),BAD,
      RPC "\"error\":{\"code\":-32600,\"message\":\"Invalid Request\"}}");
  refused(MODERN,1,LIST,"{",BAD,RPC "\"error\":{\"code\":-32700,\"message\":\"Parse error\"}}");
  control(MODERN,CALL TOOL,RPC SUBMIT("list-base"),ACCEPTED,"");
  REQUIRE(valid == 3 && errors == 18 && offers == 2);
}
