static McpCall named_call(McpTool tool, const char *s) {
  return (McpCall){tool,{s,s ? strlen(s) : 0}};
}

static void echo_call(McpCall call, McpOutcome outcome) {
  begin(call);
  observe(FINISH,AUTHOR_RESULT,0,1);
  REQUIRE(report.outcome == outcome && report.object.data == result);
  REQUIRE(report.object.len == call.input.len+1 && result[0] == '0'+(int)call.tool);
  if (call.input.len) REQUIRE(!memcmp(result+1,call.input.data,call.input.len));
  ++good;
}

static void matrix(void) {
  const char *bad[] = {
    "no-packet","short-head","oversized","bad-outcome","bad-internal",
    "empty","extra","short-body","internal","overflow"
  };
  echo_call(named_call(MCP_CHECK,"a\nb"),MCP_SUCCESS);
  echo_call(named_call(MCP_FMT,"a\tb"),MCP_SUCCESS);
  echo_call(named_call(MCP_EXPLAIN,"REFUSE_DIV"),MCP_SUCCESS);
  echo_call(named_call(MCP_LIST_BASE,NULL),MCP_SUCCESS);
  echo_call(named_call(MCP_SHOW_LAW,"balance"),MCP_SUCCESS);
  echo_call(named_call(MCP_CHECK,""),MCP_SUCCESS);
  echo_call(named_call(MCP_FMT,"diagnostic"),MCP_TOOL_ERROR);
  for (size_t i=0;i<SOURCE;++i) input[i] = (char)('a'+(int)(i%26));
  echo_call((McpCall){MCP_CHECK,{input,SOURCE}},MCP_SUCCESS);
  begin(named_call(MCP_FMT,"full"));
  observe(FINISH,AUTHOR_RESULT,0,1);
  REQUIRE(report.object.len == MCP_OBJECT_MAX && report.object.data == result);
  REQUIRE(report.outcome == MCP_SUCCESS);
  for (size_t i=0;i<MCP_OBJECT_MAX;++i) REQUIRE(result[i] == 'a');
  ++good;

  for (size_t i=0;i<ITEMS(bad);++i) {
    begin(named_call(MCP_CHECK,bad[i]));
    observe(FINISH,AUTHOR_FAULT,0,1);
  }
  begin(named_call(MCP_FMT,"bad-exit"));
  observe(FINISH,AUTHOR_FAULT,7,1);
  begin((McpCall){MCP_FMT,{input,SOURCE}});
  observe(CANCEL_INPUT,AUTHOR_STOPPED,0,0);
  begin(named_call(MCP_CHECK,"hold"));
  observe(CANCEL_ACTIVE,AUTHOR_STOPPED,-SIGKILL,0);
  begin(named_call(MCP_CHECK,"broker-limit"));
  observe(FINISH,AUTHOR_EXPIRED,-SIGKILL,0);
  begin(named_call(MCP_CHECK,"after-eof"));
  observe(FINISH,AUTHOR_EXPIRED,-SIGKILL,1);
  begin(named_call(MCP_FMT,"hold"));
  observe(LIMIT_PARENT,AUTHOR_EXPIRED,-SIGKILL,0);
  echo_call(named_call(MCP_CHECK,"recovery"),MCP_SUCCESS);
  REQUIRE(good == 10 && faults == 11 && stopped == 2 && expired == 3);

  begin((McpCall){MCP_FMT,{input,SOURCE}});
  observe(CANCEL_PARTIAL,AUTHOR_STOPPED,0,0);
  echo_call(named_call(MCP_FMT,"scan"),MCP_SUCCESS);
  REQUIRE(good == 11 && stopped == 3 && ordinal == 28);

  /* Loss of the parent's write side was not an authorized stop. Require
     the broker to stop the blocked worker and report reap, then stop here. */
  begin(named_call(MCP_FMT,"hold"));
  observe(LOSE_PARENT,AUTHOR_BROKEN,-SIGKILL,0);
  REQUIRE(ordinal == 29 && starts == 27 && reaps == 27 && invalid == 39);
}
