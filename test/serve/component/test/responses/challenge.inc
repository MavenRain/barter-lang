static void offer_for(CountTransport via, McpTool tool) {
  static const unsigned char asset[20] = {
    3,108,189,83,132,44,84,38,99,78,121,41,84,30,194,49,143,61,207,126
  };
  static const char *const names[] = {"check","fmt","explain","list-base","show-law"};
  ServeInvoice *i;
  int n;
  context(via,tool);
  i = &flow.current;
  CHECK(fixture_ticket(&ticket,via == COUNT_DIRECT ? VIA_DIRECT : VIA_MCP,
                       (ExampleTool)(tool+1),3,1,1000));
  CHECK(fixture_offer(&ticket,&offer));
  i->quote.tool = tool;
  i->quote.cents = 1;
  strcpy(i->quote.height,"3");
  strcpy(i->quote.amount,"10000");
  memcpy(i->asset.bytes,asset,sizeof asset);
  memcpy(i->recipient.bytes,ticket.payee,sizeof ticket.payee);
  FILL(i->network,"eip155:84532");
  FILL(i->name,"USDC");
  FILL(i->version,"2");
  FILL(i->scheme,"exact");
  FILL(i->method,"eip3009");
  FILL(i->flow,"authorization");
  i->timeout_seconds = 60;
  n = snprintf(i->resource.bytes,sizeof i->resource.bytes,"%s/%s",
               via == COUNT_DIRECT ? "https://author.invalid" : "mcp://tool",names[tool]);
  CHECK(n>0 && (size_t)n<sizeof i->resource.bytes);
  i->resource.len = (size_t)n;
  flow.output = FLOW_OFFER;
}

static void challenge(CountTransport via, McpTool tool, ServeOfferReason reason) {
  static const char prefix[] = "{\"x402Version\":2,";
  const char *extra = reason == OFFER_UNPAID ? "" : reason == OFFER_VERIFY_DENIED ?
      "\"error\":\"Verification failed\"," : "\"error\":\"Settlement failed\",";
  const char *proof = reason == OFFER_SETTLE_DENIED ? denial : NULL;
  McpSpan secret = LITERAL("{\"internal\":\"never-return-this\"}");
  int n;
  offer_for(via,tool);
  flow.reason = reason;
  flow.paid = reason != OFFER_UNPAID;
  flow.submitted = reason == OFFER_SETTLE_DENIED;
  if (proof) receipt(proof);
  CHECK(!strncmp(offer.data,prefix,sizeof prefix-1));
  n = snprintf(saved,sizeof saved,"%s%s%s",prefix,extra,offer.data+sizeof prefix-1);
  CHECK(n>0 && (size_t)n == offer.len+strlen(extra) && (size_t)n<sizeof saved);
  CHECK(serve_response(&flow,&id,secret,bytes,sizeof bytes,&response));
  CHECK(response.body.data == bytes && response.body.len<sizeof bytes);
  if (via == COUNT_DIRECT) {
    CHECK(head_matches("402 Payment Required",saved,proof,NULL,NULL));
    CHECK(response.body.len == (size_t)n && !memcmp(bytes,saved,(size_t)n));
    saved[1] ^= 1;
    CHECK(!head_matches("402 Payment Required",saved,proof,NULL,NULL));
    saved[1] ^= 1;
  } else {
    CHECK(head_matches("200 OK",NULL,NULL,NULL,NULL));
    CHECK(result_matches(via,saved,1,proof) && !result_matches(via,saved,0,proof));
    if (proof) ++metadata;
  }
  hidden(secret,response.body.len-1);
  ++challenges;
}

static void uncertain(CountTransport via, int reference) {
  static const char error[] =
    "{\"error\":{\"kind\":\"settlement_unresolved\",\"message\":\"Settlement was not confirmed\"}}";
  const char *proof = reference ? pending : NULL;
  McpSpan secret = LITERAL("{\"internal\":\"never-return-this\"}");
  context(via,MCP_CHECK);
  flow.output = FLOW_UNCERTAIN;
  flow.paid = flow.submitted = flow.halt = 1;
  if (proof) receipt(proof);
  CHECK(serve_response(&flow,&id,secret,bytes,sizeof bytes,&response));
  CHECK(response.body.data == bytes && response.body.len<sizeof bytes);
  if (via == COUNT_DIRECT) {
    CHECK(head_matches("502 Bad Gateway",NULL,proof,NULL,NULL));
    CHECK(response.body.len == sizeof error-1 && !memcmp(bytes,error,sizeof error-1));
  } else {
    CHECK(head_matches("200 OK",NULL,NULL,NULL,NULL));
    CHECK(result_matches(via,error,1,proof));
    if (proof) ++metadata;
  }
  ++breaks;
}

static void challenge_cases(void) {
  const CountTransport via[] = {COUNT_DIRECT,COUNT_MODERN,COUNT_LEGACY};
  const ServeOfferReason all[] = {OFFER_UNPAID,OFFER_VERIFY_DENIED,OFFER_SETTLE_DENIED};
  for (unsigned i=0; i<ITEMS(via); ++i) {
    for (unsigned j=0; j<5; ++j)
      for (unsigned k=0; k<ITEMS(all); ++k) challenge(via[i],(McpTool)j,all[k]);
    uncertain(via[i],0);
    uncertain(via[i],1);
  }
  CHECK(challenges == 45 && metadata == 30 && withheld == 258 && breaks == 6);
}
