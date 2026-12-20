static void syntax_and_options(void) {
  unsigned flags, carrier, tool;
  size_t i;
  const unsigned char *s;
  char old;
  for (carrier=1; carrier<=2; ++carrier)
    for (tool=1; tool<=5; ++tool)
      for (flags=0; flags<8; ++flags) {
        setup((Carrier)carrier,(ExampleTool)tool,UINT64_MAX-flags,1+flags);
        t.omit_resource = flags & 1;
        t.omit_method = (flags>>1) & 1;
        t.omit_flow = (flags>>2) & 1;
        TEST(fixture_exchange(&t,&request));
        TEST(stub_valid(&t,(const unsigned char *)request.data,request.len));
        ++controls;
      }
  setup(VIA_MCP,EXAMPLE_LAW,4,2);
  s = (const unsigned char *)request.data;
  TEST(!stub_valid(&t,NULL,0) && !stub_valid(&t,s,TEST_BODY+1));
  for (i=0; i<request.len; ++i) TEST(!stub_valid(&t,s,i));
  TEST(request.len+32 < TEST_BODY);
  old = request.data[request.len-1];
  TEST(old == '}');
  strcpy(request.data+request.len-1,",\"x402Version\":2}");
  TEST(!stub_valid(&t,s,strlen(request.data)));
  strcpy(request.data+request.len-1,",\"source\":\"no-hop-sentinel\"}");
  TEST(!stub_valid(&t,s,strlen(request.data)));
  request.data[request.len-1] = old;
  request.data[request.len] = '\0';
  TEST(!stub_valid(&t,s,request.len+1));
  send_once(DO_VERIFY,PLAIN,now,1);
  /* Semantically equal JSON, different body. No byte changes between
     the service's verification and submission are permitted. */
  request.data[request.len++] = ' ';
  TEST(stub_valid(&t,s,request.len));
  send_once(DO_SETTLE,PLAIN,now,0);
  TEST(!meter.spent && meter.totals.different == 1);
  request.data[--request.len] = 0;
  send_once(DO_SETTLE,PLAIN,now,1);
  TEST(meter.spent);
}

static void response_faults(void) {
  static const ReplyMode modes[] = {
    DROP,TRUNCATE,HOLD_BODY,BAD_JSON,CONTRADICT,TOO_LARGE,WRONG_PAYER,
    WRONG_NETWORK,WRONG_AMOUNT,MISSING_TRANSACTION,PENDING,MISLEADING_STATUS,
    REDIRECT,OVERSIZE_HEADER,WRONG_MEDIA,REPEATED_MEMBER,HOLD_REQUEST,TRAILING_JSON
  };
  size_t i;
  for (i=0; i<sizeof modes/sizeof *modes; ++i) {
    ReplyMode mode = modes[i];
    setup(VIA_DIRECT,EXAMPLE_CHECK,4,2);
    send_once(DO_SETTLE,mode,now,1);
    TEST(meter.spent && meter.totals.consumed == 1);
    if (mode == MISLEADING_STATUS)
      TEST(reply.code == 503 && strstr(reply.bytes,"\"success\":true"));
    if (mode == REDIRECT) TEST(reply.code == 307);
    if (mode == PENDING)
      TEST(strstr(reply.bytes,"settlement_pending") &&
           strstr(reply.bytes,"\"transaction\":\"0x"));
    if (mode == BAD_JSON) TEST(reply.size == 1 && reply.bytes[0] == '{');
    if (mode == MISSING_TRANSACTION) TEST(strstr(reply.bytes,"\"transaction\":\"\""));
    if (mode == CONTRADICT)
      TEST(strstr(reply.bytes,"\"success\":true") && strstr(reply.bytes,"\"errorReason\":"));
    if (mode == REPEATED_MEMBER)
      TEST(strstr(reply.bytes,"\"success\":true,\"success\":true"));
  }
  setup(VIA_MCP,EXAMPLE_CHECK,4,2);
  send_once(DO_VERIFY,UPSTREAM_SECRET,now,0);
  TEST(strstr(reply.bytes,"upstream-private-sentinel") && !meter.spent);
  send_once(DO_SETTLE,UPSTREAM_SECRET,now,0);
  TEST(strstr(reply.bytes,"upstream-private-sentinel") && !meter.spent);
  TEST(steps == 59);
}
