#include "public_input.inc"
#include "public_mutations.inc"

static Verdict public_verify(PublicRead *x, Span original) {
  static const char prefix[] = "{\"x402Version\":2,\"paymentPayload\":";
  static const char denied[] =
    "{\"isValid\":false,\"invalidReason\":\"invalid_exact_evm_payload_signature\"}";
  Reader *r = &x->r;
  Span f;
  READ(step(r,WATCH_VERIFY,r->peer));
  READ(denial_event(x,STUB_REQUEST,0,0));
  READ(denial_event(x,STUB_FINISHED,0,1));
  ++x->denied;
  READ(take(r,JOURNAL_STUB,&f));
  size_t k = offset_of(f,"\r\n\r\n",4);
  NEED(k<f.n && k+4<=TEST_HEADER && f.n-k-4<=TEST_BODY &&
       begins(f,"POST /verify HTTP/1.1\r\n") && !memchr(f.p,0,f.n) &&
       !has(f,"MCP-Session-Id") && !has_session(r,f) && !has_argument(r,f),BODY);
  Span b = {f.p+k+4,f.n-k-4};
  size_t end = sizeof prefix-1+original.n;
  NEED(b.n>end && begins(b,prefix) &&
       !memcmp(b.p+sizeof prefix-1,original.p,original.n),BODY);
  Span requirements = {b.p+end,b.n-end};
  NEED(begins(requirements,",\"paymentRequirements\":") &&
       has(requirements,"\"amount\":\"10000\"") &&
       has(requirements,"\"network\":\"eip155:84532\"") &&
       matches_hex(requirements,"\"payTo\":\"0x",r->ticket.payee,20),BODY);
  r->sites.post = f;
  READ(take(r,JOURNAL_STUB,&f));
  char exact[384];
  int n = snprintf(exact,sizeof exact,"HTTP/1.1 200 OK\r\nConnection: close\r\n"
                   "Content-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
                   sizeof denied-1,denied);
  NEED(n>0 && (size_t)n<sizeof exact && literal(f,exact),BODY);
  x->denial = f.p+f.n-1;
  return GOOD;
}

static Verdict malformed_payments(PublicRead *x, PublicPayment seen[7]) {
  Reader *r = &x->r;
  int field = x->which==PAY_FIELD;
  for (unsigned i=0;i<(r->hop==DIRECT ? 6u : 7u);++i) {
    Span name, response_head, body;
    int mixed = field ? i==5 : i==6;
    READ(take(r,JOURNAL_CASE,&name));
    if (mixed) NEED(literal(name,"mixed-carriers"),CASE);
    else if (field) NEED(name.n==sizeof i && !memcmp(name.p,&i,sizeof i),CASE);
    else NEED(literal(name,edits[i].label),CASE);
    READ(pair_request(r,r->hop==DIRECT ? "POST /list-base " : "POST /mcp ",
                      &seen[i].head,&seen[i].body));
    NEED(!!has_session(r,seen[i].head)==(r->hop==LEGACY) &&
         !!has(seen[i].head,"\r\nPAYMENT-SIGNATURE: ")==(mixed || r->hop==DIRECT),REQUEST);
    READ(public_reply(r,400,&response_head,&body));
    if (r->hop!=DIRECT && i==5) NEED(has(body,"\"code\":-32600"),ANSWER_BYTES);
    else NEED(!body.n,ANSWER_BYTES);
    NEED(!has(response_head,"PAYMENT-REQUIRED:"),ANSWER_BYTES);
    READ(delivered(r));
    READ(three_rows(x,r->hop!=DIRECT && i>=5 ? "unknown" : carriers[r->hop],"malformed"));
    READ(no_activity(x));
  }
  return GOOD;
}

static Verdict payment_series(PublicRead *x) {
  Reader *r = &x->r;
  Hop h = x->which==PAY_CURRENT ? MODERN : x->which==PAY_LEGACY ? LEGACY : DIRECT;
  PublicPayment seen[7];
  unsigned char decoded[12288];
  Span f, head, body, clean;
  size_t n = 0;
  READ(simple_offer(x,h));
  READ(malformed_payments(x,seen));
  READ(take(r,JOURNAL_CASE,&f));
  NEED(literal(f,"restored"),CASE);
  READ(denial_event(x,STUB_PLAN,1,0));
  READ(denial_event(x,STUB_ARMED,0,0));
  READ(pair_request(r,h==DIRECT ? "POST /list-base " : "POST /mcp ",&head,&body));
  NEED(!!has_session(r,head)==(h==LEGACY) &&
       (h==DIRECT ? literal(body,"{}") : !has(head,"PAYMENT-SIGNATURE:")),REQUEST);
  READ(payload_span(head,body,h,&clean,decoded,sizeof decoded,&n));
  Span original = {decoded,n};
  READ(public_inputs(x,seen,original,clean));
  READ(public_row(x,carriers[h],"list-base","received","- -"));
  READ(public_price(r,first_terms));
  READ(watched_price(r,first_terms));
  READ(public_row(x,carriers[h],"list-base","verify","3 1"));
  READ(public_verify(x,original));
  READ(public_row(x,carriers[h],"list-base","verify-denied","3 1"));
  READ(public_price(r,last_terms));
  READ(watched_price(r,last_terms));
  READ(quote_reply(x,h,1));
  READ(public_row(x,carriers[h],"list-base","challenge","5 1"));
  READ(public_row(x,carriers[h],"list-base","delivered","5 1"));
  READ(delivered(r));
  return no_activity(x);
}
