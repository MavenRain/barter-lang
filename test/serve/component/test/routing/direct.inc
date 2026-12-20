static void direct_cases(void) {
  static const struct { FrameRoute path; const char *body; } invalid[] = {
    {FRAME_CHECK,""}, {FRAME_CHECK,"{}"}, {FRAME_CHECK,"null"}, {FRAME_CHECK,"[]"},
    {FRAME_CHECK,"{\"source\":\"A\\u0000B\"}"},
    {FRAME_CHECK,"{\"source\":\"A\",\"sourc\\u0065\":\"B\"}"},
    {FRAME_CHECK,"{\"source\":\"A\",\"kit\":true}"},
    {FRAME_CHECK,"{\"source\":0}"}, {FRAME_FMT,"{\"source\":{}}"},
    {FRAME_FMT,"{\"source\":\"A\nB\"}"}, {FRAME_FMT,"{\"source\":\"\\ud800\"}"},
    {FRAME_FMT,"{\"source\":\"\xc0\xbf\"}"}, {FRAME_FMT,"{\"source\":\"A\"}[]"},
    {FRAME_EXPLAIN,"{\"code\":\"a\"}"}, {FRAME_EXPLAIN,"{\"code\":\"\"}"},
    {FRAME_EXPLAIN,"{\"code\":\"BAD\\u0000TAIL\"}"},
    {FRAME_EXPLAIN,"{\"code\":\"1UNIT\"}"}, {FRAME_EXPLAIN,"{\"code\":\"BAD-KEY\"}"},
    {FRAME_LAW,"{\"name\":\"_f\"}"}, {FRAME_LAW,"{\"name\":\"A.B\"}"},
    {FRAME_LAW,"{\"name\":false}"}, {FRAME_LIST,"{\"extra\":null}"},
    {FRAME_LIST,"{\"_meta\":{\"x402/payment\":{}}}"}, {FRAME_LIST,"{\"a\":01}"}
  };
  unsigned old = checks;
  reset();
  for (unsigned i=0; i<ITEMS(names); ++i) {
    route(request(paths[i],args[i]),ROUTE_TOOL,0);
    tool(i,COUNT_DIRECT,AUTH_NONE);
    CHECK(!message.id.active);
    retire(message.job);
  }
  for (unsigned i=0; i<ITEMS(invalid); ++i) {
    now += 250;
    route(request(invalid[i].path,invalid[i].body),ROUTE_ERROR,400);
  }
  now += 250;
  route(request(FRAME_FMT," \t{\r\n \"source\" : \"path\\ntext\" \n}\r\n"),ROUTE_TOOL,0);
  tool(1,COUNT_DIRECT,AUTH_NONE);
  retire(message.job);
  for (unsigned size=1048575; size<=1048577; ++size) {
    const char *prefix = "{\"source\":\"";
    size_t start = strlen(prefix);
    now += 250;
    memcpy(text,prefix,start);
    memset(text+start,'x',size);
    memcpy(text+start,"\xf0\x9f\x92\xa0",4);
    memcpy(text+start+size,"\"}",3);
    if (size>1048576) route(request(FRAME_CHECK,text),ROUTE_ERROR,413);
    else {
      route(request(FRAME_CHECK,text),ROUTE_TOOL,0);
      CHECK(message.call.input.len == size && !memcmp(message.call.input.data,text+start,size));
      retire(message.job);
    }
  }
  for (unsigned i=0; i<2; ++i) {
    for (unsigned size=127; size<=129; ++size) {
      unsigned index = i ? 4 : 2;
      int n = snprintf(text,sizeof text,"{\"%s\":\"",i ? "name" : "code");
      CHECK(n>0 && n<20);
      memset(text+n,i ? 'n' : 'K',size);
      memcpy(text+n+size,"\"}",3);
      now += 250;
      if (size>128) route(request(paths[index],text),ROUTE_ERROR,400);
      else {
        route(request(paths[index],text),ROUTE_TOOL,0);
        CHECK(message.call.input.len == size && !memcmp(message.call.input.data,text+n,size));
        retire(message.job);
      }
    }
  }
  CHECK(checks-old == 39 && starts == 12 && errors == 27);
}
