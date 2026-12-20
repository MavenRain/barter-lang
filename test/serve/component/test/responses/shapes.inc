static ServeEvaluation good_evaluation(unsigned index) {
  ServeEvaluation out = {MCP_SUCCESS,SERVE_ANSWER};
  if (index == REFUSED || index == UNFINISHED) {
    out.outcome = MCP_TOOL_ERROR;
    out.kind = index == REFUSED ? SERVE_CHECK_DIAGNOSTIC : SERVE_FMT_DIAGNOSTIC;
  }
  if (index == NO_HINT || index == NO_LAW)
    out = (ServeEvaluation){MCP_TOOL_ERROR,SERVE_LOOKUP_MISS};
  return out;
}

static void bad_shape(McpTool tool, McpOutcome outcome, McpSpan raw) {
  ServeEvaluation got = serve_evaluation(tool,outcome,raw,&scratch);
  CHECK(got.outcome == MCP_INTERNAL && got.kind == SERVE_MALFORMED_RESULT);
  ++rejected;
}

static void shape_cases(void) {
  static const struct { McpTool tool; McpOutcome outcome; const char *bytes; } invalid[] = {
    {MCP_CHECK,MCP_SUCCESS,"{}"},
    {MCP_CHECK,MCP_SUCCESS,"{\"diagnostics\":[],\"progress\":null}"},
    {MCP_CHECK,MCP_SUCCESS,"{\"diagnostics\":[],\"progress\":{\"parsed\":1,"
      "\"typed\":2,\"laws_discharged\":0,\"laws_total\":0}}"},
    {MCP_CHECK,MCP_SUCCESS,"{\"diagnostics\":[],\"progress\":{\"parsed\":1,"
      "\"typed\":1,\"laws_discharged\":2,\"laws_total\":1}}"},
    {MCP_CHECK,MCP_TOOL_ERROR,"{\"diagnostics\":[]}"},
    {MCP_FMT,MCP_TOOL_ERROR,"{\"diagnostics\":[{}]}"},
    {MCP_FMT,MCP_TOOL_ERROR,"{\"diagnostics\":[{\"code\":\"OOM\",\"kernel\":null,"
      "\"file\":\"snippet.lang\",\"line\":1,\"col\":1,\"def\":null,\"message\":\"x\",\"hint\":null}]}"},
    {MCP_CHECK,MCP_TOOL_ERROR,"{\"diagnostics\":[{\"code\":\"IO_FILE\",\"kernel\":null,"
      "\"file\":\"snippet.lang\",\"line\":1,\"col\":1,\"def\":null,\"message\":\"x\",\"hint\":null}],"
      "\"progress\":{\"parsed\":0,\"typed\":0,\"laws_discharged\":0,\"laws_total\":0}}"},
    {MCP_FMT,MCP_SUCCESS,"{\"text\":\"a\",\"changed\":true,\"firstDifferenceLine\":null}"},
    {MCP_FMT,MCP_SUCCESS,"{\"text\":\"a\",\"changed\":false,\"firstDifferenceLine\":3}"},
    {MCP_FMT,MCP_SUCCESS,"{\"text\":1,\"changed\":false,\"firstDifferenceLine\":null}"},
    {MCP_FMT,MCP_SUCCESS,"{\"text\":\"x\",\"changed\":true,\"firstDifferenceLine\":0}"},
    {MCP_EXPLAIN,MCP_TOOL_ERROR,"{\"error\":{\"kind\":\"busy\",\"message\":\"x\"}}"},
    {MCP_EXPLAIN,MCP_SUCCESS,"{\"code\":\"A\",\"hint\":\"x\",\"h\\u0069nt\":\"y\"}"},
    {MCP_EXPLAIN,MCP_SUCCESS,"{\"code\":\"A\",\"hint\":\"x\",\"extra\":true}"},
    {MCP_LIST_BASE,MCP_SUCCESS,"{\"types\":[],\"operations\":[]}"},
    {MCP_SHOW_LAW,MCP_SUCCESS,"{\"kind\":\"definition\",\"name\":\"X\"}"},
    {MCP_SHOW_LAW,MCP_SUCCESS,"{\"kind\":\"obligation\",\"definitions\":[]}"},
    {MCP_SHOW_LAW,MCP_TOOL_ERROR,"{\"error\":{\"kind\":\"no_hint\",\"message\":\"x\"}}"}
  };
  for (unsigned i=0; i<PAID_EXAMPLES; ++i) {
    ServeEvaluation want = good_evaluation(i), got;
    McpSpan raw;
    CHECK(paid_example(&expected,(PaidExample)i));
    raw = (McpSpan){expected.object,expected.object_size};
    memcpy(saved,raw.data,raw.len);
    got = serve_evaluation(types[i],want.outcome,raw,&scratch);
    CHECK(got.outcome == want.outcome && got.kind == want.kind);
    CHECK(!memcmp(saved,raw.data,raw.len));
    ++accepted;
    bad_shape(types[i],want.outcome == MCP_SUCCESS ? MCP_TOOL_ERROR : MCP_SUCCESS,raw);
    bad_shape(types[i],MCP_INTERNAL,raw);
    bad_shape(types[i],want.outcome,(McpSpan){raw.data,raw.len-1});
    bad_shape(types[i],want.outcome,(McpSpan){raw.data,raw.len+1});
    CHECK(!memcmp(saved,raw.data,raw.len));
    for (unsigned j=0; j<5; ++j)
      if ((McpTool)j != types[i]) bad_shape((McpTool)j,want.outcome,raw);
  }
  for (unsigned i=0; i<ITEMS(invalid); ++i)
    bad_shape(invalid[i].tool,invalid[i].outcome,view(invalid[i].bytes));
  bad_shape(MCP_FMT,MCP_SUCCESS,(McpSpan){0});
  CHECK(accepted == 11 && rejected == 108);
}
