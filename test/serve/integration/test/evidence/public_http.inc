static Verdict pair_request(Reader *r, const char *method, Span *head, Span *body) {
  char length[64];
  READ(take(r,JOURNAL_REQUEST,head));
  READ(take(r,JOURNAL_REQUEST,body));
  int n = snprintf(length,sizeof length,"\r\nContent-Length: %zu\r\n\r\n",body->n);
  NEED(n>0 && (size_t)n<sizeof length && begins(*head,method) &&
       has(*head,"\r\nHost: author.invalid\r\nOrigin: https://author.invalid\r\n") &&
       has(*head,length) && !memchr(head->p,0,head->n) &&
       !memchr(body->p,0,body->n),REQUEST);
  return GOOD;
}

static Verdict public_reply(Reader *r, unsigned status, Span *head, Span *body) {
  Span f;
  char line[80];
  READ(take(r,JOURNAL_RESPONSE,&f));
  int n = snprintf(line,sizeof line,"HTTP/1.1 %u ",status);
  size_t split = offset_of(f,"\r\n\r\n",4);
  NEED(n>0 && (size_t)n<sizeof line && begins(f,line) && split<f.n &&
       split+4<=98304 && f.n<=262144 && !memchr(f.p,0,f.n),ANSWER_BYTES);
  *head = (Span){f.p,split+4};
  *body = (Span){f.p+split+4,f.n-split-4};
  n = snprintf(line,sizeof line,"\r\nContent-Length: %zu\r\n",body->n);
  NEED(n>0 && (size_t)n<sizeof line && has(*head,line) &&
       has(*head,"\r\nConnection: close\r\nCache-Control: no-store\r\n") &&
       !!has(*head,"\r\nContent-Type: application/json\r\n")==!!body->n &&
       !has(*head,"PAYMENT-RESPONSE:") && !has(*body,"\"x402/payment-response\"") &&
       !has(*head,"MCP-Session-Id:") && !has_session(r,f),ANSWER_BYTES);
  return GOOD;
}

static Verdict empty_reply(Reader *r, unsigned status, const char *allow) {
  Span h, body;
  READ(public_reply(r,status,&h,&body));
  NEED(!body.n && !has(h,"PAYMENT-REQUIRED:") &&
       (allow ? has(h,allow) : !has(h,"\r\nAllow: ")),ANSWER_BYTES);
  return GOOD;
}

static Verdict public_price(Reader *r, const char *expected) {
  Span f;
  READ(take(r,JOURNAL_PRICE,&f));
  NEED(literal(f,"price\n"),PRICE);
  READ(take(r,JOURNAL_PRICE,&f));
  NEED(literal(f,expected),PRICE);
  if (!r->totals.prices++) r->sites.price = f;
  return GOOD;
}

static Verdict watched_price(Reader *r, const char *expected) {
  Span f;
  WatchEvent e;
  READ(notice(r,WATCH_PRICE,&e,&f));
  if (!r->source) r->source = e.value;
  NEED(e.value==r->source && e.value>=1024 && e.value<=65535 &&
       e.value!=r->peer && e.value!=r->port && e.bytes==strlen(expected) &&
       !memcmp(e.data,expected,e.bytes),PRICE);
  return GOOD;
}

static Verdict quote_reply(PublicRead *x, Hop h, int declined) {
  Reader *r = &x->r;
  Span fields, body;
  int base = x->which==ORDINARY;
  READ(public_reply(r,h==DIRECT ? 402 : 200,&fields,&body));
  NEED(!!has(fields,"\r\nPAYMENT-REQUIRED: ")==(h==DIRECT) &&
       has(body,"\"x402Version\":2") && has(body,"\"tool\":\"list-base\"") &&
       has(body,h==DIRECT ? "https://author.invalid/list-base" : "mcp://tool/list-base") &&
       has(body,base ? "\"network\":\"eip155:8453\"" : "\"network\":\"eip155:84532\"") &&
       has(body,base ? "\"name\":\"USD Coin\"" : "\"name\":\"USDC\"") &&
       has(body,base ? "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" :
                       "0x036CbD53842c5426634e7929541eC2318f3dCF7e") &&
       has(body,base ? "\"amount\":\"30000\"" : "\"amount\":\"10000\"") &&
       has(body,base ? "\"height\":\"71\",\"cents\":3" :
                declined ? "\"height\":\"5\",\"cents\":1" : "\"height\":\"3\",\"cents\":1") &&
       !!has(body,"\"error\":\"Verification failed\"")==declined &&
       !has(body,"\"arguments\"") && !has(body,"invalid_exact_evm"),ANSWER_BYTES);
  if (h!=DIRECT)
    NEED(has(body,"\"isError\":true,\"structuredContent\":") &&
         has(body,h==MODERN ? "\"id\":\"a\\u0000\\\"\\\\\"" : "\"id\":-0,") &&
         !!has(body,"\"resultType\":\"complete\"")==(h==MODERN),ANSWER_BYTES);
  ++x->offers;
  return gate(r,base ? "ordinary-base-offer" : declined ? "decline-control" : "offer-control");
}

static Verdict simple_offer(PublicRead *x, Hop h) {
  Reader *r = &x->r;
  r->hop = h;
  READ(tool_request(r,0));
  READ(public_price(r,x->which==ORDINARY ? live_terms : first_terms));
  READ(quote_reply(x,h,0));
  if (x->which!=ORDINARY) {
    READ(watched_price(r,first_terms));
    READ(delivered(r));
  }
  READ(three_rows(x,carriers[h],"challenge"));
  READ(public_book(x,0));
  return x->which==ORDINARY ? gate(r,"price-quiet") : quiet(r);
}
