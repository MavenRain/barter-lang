#define INIT RPC ID METHOD("initialize") ",\"params\":{\"protocolVersion\":\"" LEG "\"," \
             "\"capabilities\":{},\"clientInfo\":{\"name\":\"probe\",\"version\":\"1\"}}}"
#define INITIALIZED RPC METHOD("notifications/initialized") "}"
#define PING RPC ID METHOD("ping") "}"
#define OLD_LIST RPC ID METHOD("tools/list") "}"
#define OLD_CALL CALL_START CALL_END
#define CANCEL(id) RPC METHOD("notifications/cancelled") ",\"params\":{\"requestId\":" id "}}"
typedef char Client[SERVE_SESSION_CHARS+1];

static void open_session(Client id) {
  route(request(FRAME_RPC,INIT),ROUTE_CONTROL,200);
  CHECK(message.transport == COUNT_LEGACY);
  CHECK(strstr(result,"\"protocolVersion\":\"" LEG "\""));
  CHECK(!strstr(result,COMPLETE) && !strstr(result,"x402/"));
  for (unsigned i=0; i<SERVE_SESSION_CHARS; ++i)
    CHECK(message.session[i]>=33 && message.session[i]<=126);
  CHECK(!message.session[SERVE_SESSION_CHARS]);
  memcpy(id,message.session,sizeof(Client));
  CHECK(!strstr(result,id));
}

static void start_session(Client id) {
  open_session(id);
  route(legacy(id,INITIALIZED),ROUTE_CONTROL,202);
}

static FrameRequest remove_session(const char *id) {
  FrameRequest f = legacy(id,NULL);
  f.method = FRAME_DELETE;
  return f;
}

static void same_number(const char *first, const char *second) {
  uint64_t job;
  route(legacy(first,OLD_CALL),ROUTE_TOOL,0);
  tool(3,COUNT_LEGACY,AUTH_NONE);
  job = message.job;
  route(legacy(first,OLD_LIST),ROUTE_ERROR,400);
  code("-32600");
  route(legacy(second,OLD_LIST),ROUTE_CONTROL,200);
  list_result(0);
  route(legacy(second,OLD_CALL),ROUTE_ERROR,200);
  CHECK(strstr(result,"\"kind\":\"busy\""));
  route(legacy(second,CANCEL("0")),ROUTE_CONTROL,202);
  route(legacy(first,CANCEL("\"0\"")),ROUTE_CONTROL,202);
  route(legacy(first,CANCEL("1")),ROUTE_CONTROL,202);
  route(legacy(first,CANCEL("-0")),ROUTE_CANCEL,202);
  CHECK(message.job == job);
  retire(job);
  route(legacy(first,CANCEL("0")),ROUTE_CONTROL,202);
  route(legacy(second,OLD_CALL),ROUTE_TOOL,0);
  CHECK(message.job != job);
  CHECK(!serve_retire(&router,job,now));
  job = message.job;
  route(legacy(first,CANCEL("0")),ROUTE_CONTROL,202);
  route(legacy(second,CANCEL("0")),ROUTE_CANCEL,202);
  CHECK(message.job == job);
  retire(job);
}

static void legacy_cases(void) {
  Client first, second;
  FrameRequest f;
  uint64_t job;
  unsigned start = checks, begun = starts, free_calls = controls;
  reset();
  open_session(first);
  route(legacy(first,OLD_CALL),ROUTE_ERROR,200);
  code("-32602");
  route(legacy(first,INITIALIZED),ROUTE_CONTROL,202);
  route(legacy(first,PING),ROUTE_CONTROL,200);
  CHECK(strstr(result,"\"result\":{}") && !strstr(result,SERVER));
  route(legacy(first,OLD_LIST),ROUTE_CONTROL,200);
  list_result(0);
  route(legacy(first,INIT),ROUTE_ERROR,200);
  code("-32602");
  CHECK(!message.session[0]);
  route(legacy(NULL,OLD_CALL),ROUTE_ERROR,400);
  route(legacy("no-such-session",OLD_CALL),ROUTE_ERROR,404);
  route(request(FRAME_RPC,OLD_CALL),ROUTE_ERROR,400);
  f = legacy(first,OLD_LIST);
  f.protocol = span(NULL);
  route(f,ROUTE_ERROR,400);
  route(legacy(first,RPC METHOD("notifications/unrecognized") "}"),ROUTE_CONTROL,202);
  route(legacy(first,CALL_START CAPS CALL_END),ROUTE_ERROR,400);
  code("-32020");
  route(legacy(first,RPC ID METHOD("ping") ",\"params\":{\"_meta\":{\"x402/payment\":{}}}}"),
        ROUTE_ERROR,400);
  route(legacy(first,BASE_CALL),ROUTE_ERROR,400);
  code("-32020");
  start_session(second);
  CHECK(strcmp(first,second));
  same_number(first,second);
  now += 250;
  route(legacy(first,RPC "\"id\":\"0\"," METHOD("tools/call")
               ",\"params\":{\"name\":\"list-base\"}}"),ROUTE_TOOL,0);
  CHECK(message.id.string_id && message.id.len == 1 && message.id.id[0] == '0');
  job = message.job;
  route(legacy(first,CANCEL("0")),ROUTE_CONTROL,202);
  route(legacy(first,CANCEL("\"0\"")),ROUTE_CANCEL,202);
  retire(job);
  route(remove_session(second),ROUTE_CONTROL,204);
  route(legacy(second,PING),ROUTE_ERROR,404);
  now += 299999;
  route(legacy(first,PING),ROUTE_CONTROL,200);
  now += 300000;
  route(legacy(first,PING),ROUTE_ERROR,404);
  route(remove_session(first),ROUTE_ERROR,404);
  start_session(first);
  route(legacy(first,OLD_CALL),ROUTE_TOOL,0);
  job = message.job;
  now += 300001;
  route(legacy(first,CANCEL("0")),ROUTE_CANCEL,202);
  retire(job);
  route(legacy(first,PING),ROUTE_CONTROL,200);
  route(remove_session(first),ROUTE_CONTROL,204);
  CHECK(checks-start == 42 && starts-begun == 4 && controls-free_calls == 20);
}
