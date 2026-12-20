#define UNMARKED FIELD L "\r\n"
#define LEGACY_LIST ZERO "\"method\":\"tools/list\"}"
#define INIT_AGAIN ZERO "\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"" L \
  "\",\"capabilities\":{},\"clientInfo\":{\"name\":\"price-client\",\"version\":\"1\"}}}"

static void additional(Access *b, int waiting_case) {
  char headers[128];
  b->port = local.api.port;
  open_access(b);
  REQUIRE(b->session[0] && strcmp(local.api.session,b->session));
  complete_control();
  ++valid;
  quiet();
  if (waiting_case) {
    rpc_legacy(b,headers,sizeof headers);
    refused(LEGACY,0,headers,LEGACY_LIST,OK,
        ZERO "\"error\":{\"code\":-32602,"
        "\"message\":\"Send initialize then notifications/initialized\"}}\n");
  }
  confirm_access(b);
  complete_control();
  ++valid;
  quiet();
}

static void legacy(void) {
  Access other = {0};
  char mine[128], theirs[128];
  rpc_legacy(&local.api,mine,sizeof mine);
  control(LEGACY,mine,PING,OK,PONG);
  inventory(LEGACY,mine,LEGACY_LIST);
  refused(LEGACY,0,UNMARKED,PING,BAD,"");
  refused(LEGACY,0,UNMARKED "MCP-Session-Id: no-such-session\r\n",PING,UNFOUND,"");
  refused(LEGACY,0,mine,INIT_AGAIN,OK,
      ZERO "\"error\":{\"code\":-32602,\"message\":\"Already initialized\"}}\n");
  refused(LEGACY,0,mine,ZERO "\"method\":\"ping\",\"params\":{\"_meta\":{"
      "\"x402/payment\":{}}}}",BAD,"");
  refused(MODERN,0,mine,MISSING,BAD,BAD_FIELDS);
  control(LEGACY,mine,RPC "\"method\":\"notifications/unknown\"}",ACCEPTED,"");
  additional(&other,1);
  rpc_legacy(&other,theirs,sizeof theirs);
  control(LEGACY,theirs,PING,OK,PONG);
  inventory(LEGACY,theirs,LEGACY_LIST);
  retire_access(&other);
  complete_control();
  ++valid;
  quiet();
  refused(LEGACY,0,theirs,PING,UNFOUND,"");
  refused(LEGACY,0,theirs,NULL,UNFOUND,"");
  control(LEGACY,mine,PING,OK,PONG);
  REQUIRE(valid == 9 && errors == 8 && !offers);
}

static void age(void) {
  Access other = {0};
  char first[128], second[128];
  additional(&other,0);
  rpc_legacy(&local.api,first,sizeof first);
  rpc_legacy(&other,second,sizeof second);
  for (unsigned i=0; i<3; ++i) {
    int fd = rpc_send(&local.api,i == 1 ? second : first,PING);
    watch(WATCH_AGE,i ? 400000 : 399999,NULL);
    rpc_expect(fd,i == 1 ? UNFOUND : OK,i == 1 ? "" : PONG);
    sent();
    if (i == 1) {
      count_line(LEGACY,"none","received",NULL);
      count_line(LEGACY,"none","malformed",NULL);
      count_line(LEGACY,"none","delivered",NULL);
      ++errors;
    } else {
      control_count(LEGACY);
      ++valid;
    }
    quiet();
  }
  REQUIRE(valid == 4 && errors == 1 && !offers);
}
