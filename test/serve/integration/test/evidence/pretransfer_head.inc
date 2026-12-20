static Verdict withdraw(Inspection *x) {
  NEED(!x->offline && disconnected(x->s),PRICE);
  READ(gate(&x->r,"price-quiet"));
  READ(gate(&x->r,"price-refusing-connections"));
  ++x->offline;
  return GOOD;
}

static Verdict offer_seen(Inspection *x, Span f, const Feed *terms) {
  char context[120], amount[64];
  int a, n;
  NEED(terms && terms->terms && terms->amount,PRICE);
  a = snprintf(amount,sizeof amount,"\"amount\":\"%s\"",terms->amount);
  n = snprintf(context,sizeof context,
               "\"barter-price\":{\"info\":{\"height\":\"%c\",\"cents\":%c,\"tool\":\"%s\"}",
               terms->terms[0],terms->terms[2],x->r.spec->tool);
  NEED(a > 0 && (size_t)a < sizeof amount && n > 0 && (size_t)n < sizeof context &&
       has(f,amount) && has(f,context),PRICE);
  return GOOD;
}

static Verdict client_answer(Inspection *x, int initial_offer) {
  Reader *r = &x->r;
  int direct = r->hop == DIRECT;
  int refused = !initial_offer && x->s->outcome == DENIED;
  const Feed *quote = initial_offer ? x->before : x->replacement;
  int absent = disconnected(x->s) || x->s->fault == DROP;
  int timeout = x->s->fault == UNTIL_EOF;
  const char *status = !direct ? "HTTP/1.1 200 OK\r\n" :
                       quote ? "HTTP/1.1 402 Payment Required\r\n" :
                       timeout ? "HTTP/1.1 504 Gateway Timeout\r\n" :
                       absent ? "HTTP/1.1 503 Service Unavailable\r\n" :
                       "HTTP/1.1 502 Bad Gateway\r\n";
  Span f;
  READ(take(r,JOURNAL_RESPONSE,&f));
  NEED(!has_argument(r,f) && !has(f,secret_text),MARKER);
  NEED(!has_session(r,f),SESSION);
  NEED(begins(f,status) && !memchr(f.p,0,f.n) &&
       has(f,"\r\nPAYMENT-REQUIRED: ") == (direct && quote) &&
       !has(f,"\r\nPAYMENT-RESPONSE: ") && !has(f,"\"x402/payment-response\":") &&
       has(f,"\"isError\":true") == !direct &&
       has(f,"Verification failed") == refused,ANSWER_BYTES);
  if (quote) {
    READ(offer_seen(x,f,quote));
    READ(gate(r,refused ? "decline-control" : "offer-control"));
  } else {
    const char *message = absent ? "\"kind\":\"unavailable\",\"message\":\"Service unavailable\"" :
                          timeout ? "\"kind\":\"timeout\",\"message\":\"Operation timed out\"" :
                          "\"kind\":\"upstream_unavailable\",\"message\":\"Upstream response unusable\"";
    NEED(has(f,message) && !has(f,"\"barter-price\""),ANSWER_BYTES);
  }
  if (!initial_offer) x->reply = f;
  return GOOD;
}

static Verdict price_observed(Inspection *x, const Feed *input, int first) {
  Reader *r = &x->r;
  Span raw;
  WatchEvent event;
  NEED((input == NULL) == (x->offline != 0),PRICE);
  if (input) {
    READ(take(r,JOURNAL_PRICE,&raw));
    NEED(literal(raw,"price\n"),PRICE);
    READ(take(r,JOURNAL_PRICE,&raw));
    NEED(literal(raw,input->wire),PRICE);
    ++r->totals.prices;
    x->raw_price = raw;
  }
  if (first) READ(client_answer(x,1));
  READ(notice(r,WATCH_PRICE,&event,&raw));
  if (first) r->source = event.value;
  NEED(event.value == r->source && r->source >= 1024 && r->source <= 65535 &&
       r->source != r->port && r->source != r->peer,PRICE);
  if (!input) NEED(!event.bytes,PRICE);
  else NEED(event.bytes == strlen(input->wire) &&
            !memcmp(event.data,input->wire,event.bytes),PRICE);
  r->sites.price = raw;
  return GOOD;
}
