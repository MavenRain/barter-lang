#define DISCOVER RPC ID METHOD("server/discover") ",\"params\":{\"_meta\":{" META "}}}"
#define LIST RPC ID METHOD("tools/list") ",\"params\":{\"_meta\":{" META "}}}"
#define CALL_START RPC ID METHOD("tools/call") ",\"params\":{\"_meta\":{"
#define CALL_END "},\"name\":\"list-base\",\"arguments\":{}}}"
#define BASE_CALL CALL_START META CALL_END
#define CLIENT "\"" NAME "clientInfo\":"
#define LEVEL "\"" NAME "logLevel\":"

static void discover(void) {
  const char *expected = RPC ID "\"result\":{" COMPLETE
    ",\"supportedVersions\":[\"" MOD "\",\"" LEG "\"],\"capabilities\":{\"tools\":{}},"
    "\"_meta\":{" SERVER "}}}";
  size_t size = strlen(expected);
  route(modern("server/discover",NULL,DISCOVER),ROUTE_CONTROL,200);
  CHECK(!message.session[0] && message.transport == COUNT_MODERN);
  CHECK(!strncmp(result,expected,size) && (!result[size] || !strcmp(result+size,"\n")));
}

#include "catalog.inc"

static FrameRequest native_call(unsigned i, const char *session, const char *payment) {
  int n = snprintf(text,sizeof text,CALL_START "%s%s%s},\"name\":\"%s\",\"arguments\":%s}}",
                   session ? "" : META,
                   payment ? (session ? "\"x402/payment\":" : ",\"x402/payment\":") : "",
                   payment ? payment : "",names[i],args[i]);
  CHECK(n>0 && (size_t)n<sizeof text);
  return session ? legacy(session,text) : modern("tools/call",names[i],text);
}

static void modern_cases(void) {
  static const struct { const char *version, *method, *name; } headers[] = {
    {NULL,"tools/call","list-base"}, {MOD,NULL,"list-base"}, {MOD,"tools/call",NULL},
    {LEG,"tools/call","list-base"}, {MOD,"Tools/call","list-base"},
    {MOD,"tools/call","List-base"}, {MOD,"tools/call","=?base64?%%?="},
    {MOD,"tools/call","=?base64?Y2hlY2s=?="},
    {MOD,"=?base64?dG9vbHMvY2FsbA==?=","list-base"},
    {MOD,"tools/call","=?base64?PT9iYXNlNjQ/YkdsemRDMWlZWE5sPz0=?="}
  };
  static const char *const params[] = {
    CALL_START VER CALL_END,
    CALL_START META "," CLIENT "{}" CALL_END,
    CALL_START META "," LEVEL "\"trace\"" CALL_END,
    CALL_START META "," CLIENT "{\"name\":\"a\",\"version\":\"1\",\"icons\":[{}]}" CALL_END,
    CALL_START VER ",\"" NAME "clientCapabilities\":true" CALL_END,
    CALL_START META "},\"name\":\"list-base\",\"arguments\":[]}}"
  };
  static const char *const methods[] = {"ping","new/unknown","initialize"};
  FrameRequest f;
  unsigned start = checks, begun = starts;
  reset();
  route(modern("tools/call","list-base",BASE_CALL),ROUTE_TOOL,0);
  tool(3,COUNT_MODERN,AUTH_NONE);
  retire(message.job);
  discover();
  route(modern("tools/list",NULL,LIST),ROUTE_CONTROL,200);
  list_result(1);
  for (unsigned i=0; i<ITEMS(names); ++i) {
    now += 250;
    route(native_call(i,NULL,NULL),ROUTE_TOOL,0);
    tool(i,COUNT_MODERN,AUTH_NONE);
    retire(message.job);
  }
  f = modern("tools/call","=?base64?bGlzdC1iYXNl?=",BASE_CALL);
  f.session = span("ignored-by-modern");
  route(f,ROUTE_TOOL,0);
  tool(3,COUNT_MODERN,AUTH_NONE);
  retire(message.job);
  for (unsigned i=0; i<ITEMS(headers); ++i) {
    now += 250;
    f = modern(headers[i].method,headers[i].name,BASE_CALL);
    f.protocol = span(headers[i].version);
    route(f,ROUTE_ERROR,400);
    code("-32020");
    CHECK(strstr(result,ID) && !message.session[0]);
  }
  for (unsigned i=0; i<ITEMS(params); ++i) {
    now += 250;
    route(modern("tools/call","list-base",params[i]),ROUTE_ERROR,200);
    code("-32602");
  }
  for (unsigned i=0; i<ITEMS(methods); ++i) {
    int n = snprintf(text,sizeof text,RPC ID METHOD("%s") ",\"params\":{\"_meta\":{" META "}}}",
                     methods[i]);
    CHECK(n>0 && n<1024);
    route(modern(methods[i],NULL,text),ROUTE_ERROR,404);
    code("-32601");
  }
  f = modern("tools/call","list-base",CALL_START CAPS CALL_END);
  route(f,ROUTE_ERROR,400);
  code("-32020");
  f = modern("tools/call","list-base",CALL_START "\"" NAME "protocolVersion\":\"2024-01-01\"," CAPS CALL_END);
  f.protocol = span("2024-01-01");
  route(f,ROUTE_ERROR,400);
  code("-32022");
  CHECK(strstr(result,"\"requested\":\"2024-01-01\""));
  CHECK(strstr(result,"\"supported\":[\"" MOD "\",\"" LEG "\"]"));
  route(modern("tools/list",NULL,RPC ID METHOD("tools/list")
               ",\"params\":{\"cursor\":\"\",\"_meta\":{" META "}}}"),ROUTE_ERROR,200);
  code("-32602");
  route(modern("tools/call","missing",CALL_START META "},\"name\":\"missing\"}}"),
        ROUTE_ERROR,200);
  code("-32602");
  route(modern("tools/call","check",CALL_START META "},\"name\":\"check\"}}"),
        ROUTE_ERROR,200);
  CHECK(strstr(result,"invalid_arguments") && strstr(result,COMPLETE) && strstr(result,SERVER));
  route(modern("tools/call","list-base",RPC ID "\"i\\u0064\":\"second\","
               METHOD("tools/call") ",\"params\":{\"_meta\":{" META CALL_END),ROUTE_ERROR,400);
  code("-32600");
  CHECK(!strstr(result,"\"id\":"));
  route(modern("tools/list",NULL,"{"),ROUTE_ERROR,400);
  code("-32700");
  CHECK(!strstr(result,"\"id\":"));
  route(modern("tools/call","list-base",RPC METHOD("tools/call")
               ",\"params\":{\"_meta\":{" META CALL_END),ROUTE_CONTROL,202);
  route(modern("tools/call","list-base",RPC "\"id\":\"a\\u0000b\"," METHOD("tools/call")
               ",\"params\":{\"_meta\":{" META CALL_END),ROUTE_TOOL,0);
  CHECK(message.id.active && message.id.string_id && message.id.modern);
  CHECK(message.id.len == 3 && !memcmp(message.id.id,"a\0b",3));
  retire(message.job);
  CHECK(checks-start == 37 && starts-begun == 8);
}
