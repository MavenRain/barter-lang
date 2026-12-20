static Verdict pending_call(Reader *r, Span *body) {
  Reader cursor = *r;
  Span head;
  READ(take(&cursor,JOURNAL_REQUEST,&head));
  READ(take(&cursor,JOURNAL_REQUEST,body));
  if (r->hop != DIRECT)
    NEED(begins(*body,r->hop == LEGACY ? "{\"jsonrpc\":\"2.0\",\"id\":-0," :
                                         "{\"jsonrpc\":\"2.0\",\"id\":\"a\\u0000\\\"\\\\\","),REQUEST);
  else NEED(literal(*body,r->spec->marker),REQUEST);
  return tool_request(r,1);
}

static Verdict verified_only(Lifetime *x) {
  Reader *r = &x->r;
  Span post, reply;
  char who[41], accepted[112], http[256];
  int n;
  READ(plan(r,1));
  READ(pending_call(r,&x->second));
  READ(price(r,1));
  READ(price_event(r,1));
  READ(heard(r));
  READ(take(r,JOURNAL_GATE,&x->silent));
  NEED(literal(x->silent,"before-release-silent"),CHANNEL);
  READ(ledger_line(x,r->hop,"fmt","received","- -"));
  READ(ledger_line(x,r->hop,"fmt","verify","6 1"));
  READ(proved_prefix(x,0));
  READ(peer(r,STUB_CONTINUE,1,0,0));
  READ(peer(r,STUB_FINISHED,0,1,1));
  READ(take(r,JOURNAL_STUB,&post));
  NEED(!has_argument(r,post) && !has(post,"arguments") &&
       !has(post,"upstream-private-sentinel"),MARKER);
  NEED(!crosses(x,post) && !has(post,"MCP-Session-Id"),SESSION);
  NEED(begins(post,"POST /verify HTTP/1.1\r\n") && !memchr(post.p,0,post.n) &&
       has(post,"\r\n\r\n{\"x402Version\":2,\"paymentPayload\":") &&
       has(post,"\"paymentRequirements\":") && has(post,"\"amount\":\"10000\"") &&
       has(post,"\"network\":\"eip155:84532\"") &&
       has(post,"\"tool\":\"fmt\"") && post.p[post.n-1] == '}',BODY);
  r->sites.post = post;
  READ(take(r,JOURNAL_STUB,&reply));
  for (unsigned i=0; i<20; ++i)
    NEED(snprintf(who+2*i,3,"%02x",(unsigned)r->ticket.payer[i]) == 2,BODY);
  n = snprintf(accepted,sizeof accepted,"{\"isValid\":true,\"payer\":\"0x%s\"}",who);
  NEED(n > 0 && (size_t)n < sizeof accepted,BODY);
  n = snprintf(http,sizeof http,"HTTP/1.1 200 OK\r\nConnection: close\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
               strlen(accepted),accepted);
  NEED(n > 0 && (size_t)n < sizeof http && literal(reply,http),BODY);
  x->primary = reply;
  return GOOD;
}

static Verdict close_peer(Lifetime *x) {
  Reader *r = &x->r;
  unsigned char *before;
  READ(quiet(r));
  READ(peer(r,STUB_STOP,1,0,0));
  before = r->rest.p;
  READ(peer(r,STUB_CLOSED,0,1,1));
  x->closed = (Span){before+12,sizeof(StubMessage)};
  READ(reaped(r,0,r->peer));
  READ(gate(r,"price-quiet"));
  NEED(!r->rest.n,FRAME);
  return GOOD;
}
