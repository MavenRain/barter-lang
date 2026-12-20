static Verdict competing_response(Comparison *x, int busy) {
  Reader *r = &x->r;
  int direct = x->record->next == DIRECT;
  Span f;
  READ(take(r,JOURNAL_RESPONSE,&f));
  NEED(!has_argument(r,f) && !has_session(r,f) && !memchr(f.p,0,f.n),MARKER);
  NEED(begins(f,direct ? "HTTP/1.1 503 Service Unavailable\r\n" : "HTTP/1.1 200 OK\r\n") &&
       !has(f,"PAYMENT-RESPONSE: ") && !has(f,"\"x402/payment-response\":") &&
       has(f,"\"isError\":true") == !direct,ANSWER_BYTES);
  if (busy && direct) NEED(offset_of(f,"\r\n\r\n",4)+4 == f.n,ANSWER_BYTES);
  else NEED(has(f,busy ? "\"kind\":\"busy\"" : "\"kind\":\"duplicate_payment\""),ANSWER_BYTES);
  if (busy) ++x->rivals;
  else ++x->duplicates;
  return delivered(r);
}

static Verdict other_counts(Comparison *x, const char *at) {
  READ(rival_row(x,"received","- -"));
  READ(rival_row(x,"unavailable",at));
  return rival_row(x,"delivered",at);
}

static Verdict held_control(Comparison *x, int settling) {
  Reader *r = &x->r;
  READ(gate(r,settling ? "held-after-consumption" : "held-after-verify"));
  READ(gate(r,"before-release-silent"));
  READ(check_rows(x,0));
  READ(input_identity(x,0,1,0,settling ? &x->handoff : &x->pending));
  READ(competing_response(x,1));
  if (!settling) READ(other_counts(x,"- -"));
  READ(check_rows(x,0));
  READ(gate(r,"before-release-silent"));
  return gate(r,"price-quiet");
}

static Verdict follow_peer(Comparison *x) {
  Reader *r = &x->r;
  Span f, b;
  size_t end;
  int settling = r->phase == 2;
  READ(peer(r,STUB_CONTINUE,1,0,0));
  READ(peer(r,STUB_FINISHED,0,r->phase,r->phase));
  READ(take(r,JOURNAL_STUB,&f));
  NEED(!has_argument(r,f) && !has(f,"upstream-private-sentinel"),MARKER);
  NEED(!has_session(r,f) && !has(f,"MCP-Session-Id"),SESSION);
  NEED(begins(f,settling ? "POST /settle HTTP/1.1\r\n" : "POST /verify HTTP/1.1\r\n") &&
       !memchr(f.p,0,f.n),BODY);
  end = offset_of(f,"\r\n\r\n",4);
  NEED(end < f.n && end+4 <= TEST_HEADER && f.n-end > 4,BODY);
  b = (Span){f.p+end+4,f.n-end-4};
  NEED(b.n <= TEST_BODY && begins(b,"{\"x402Version\":2,\"paymentPayload\":") &&
       has(b,network_text) && has(b,"\"paymentRequirements\":") &&
       offset_of(b,x->source,x->encoded) < b.n,BODY);
  if (settling) NEED(same(b,r->exchange),BODY);
  else r->exchange = b;
  r->sites.post = f;
  READ(take(r,JOURNAL_STUB,&f));
  NEED(begins(f,"HTTP/1.1 200 OK\r\n") && !memchr(f.p,0,f.n) &&
       matches_hex(f,"\"payer\":\"0x",r->ticket.payer,20),BODY);
  if (settling) {
    NEED(has(f,"\r\n\r\n{\"success\":true,\"transaction\":\"0x74") &&
         has(f,"\"amount\":\"10000\"") && has(f,network_text),BODY);
    x->receipt = f;
  } else {
    NEED(has(f,"\r\n\r\n{\"isValid\":true,\"payer\":"),BODY);
    x->primary = f;
  }
  return GOOD;
}

static Verdict verify_first(Comparison *x) {
  Reader *r = &x->r;
  READ(gate(r,"price-quiet"));
  READ(plan(r,1));
  READ(input_identity(x,1,0,0,&x->raw_input));
  READ(quote_step(x,1));
  READ(heard(r));
  READ(main_row(x,"received","- -"));
  READ(main_row(x,"verify",x->record->kind == CONTEST ? "6 1" : "3 1"));
  if (x->record->kind == CONTEST) READ(held_control(x,0));
  else READ(gate(r,"before-release-silent"));
  READ(follow_peer(x));
  READ(worker(r));
  READ(main_row(x,"complete",x->record->kind == CONTEST ? "6 1" : "3 1"));
  READ(take(r,JOURNAL_GATE,&x->release));
  NEED(literal(x->release,"before-release-silent"),CHANNEL);
  return GOOD;
}

static Verdict settle_first(Comparison *x) {
  Reader *r = &x->r;
  WatchEvent e;
  unsigned char *ptr;
  READ(plan(r,2));
  READ(quote_step(x,2));
  READ(notice(r,WATCH_DURABLE,&e,&x->durable));
  NEED(e.value == 1 && !e.bytes,WATCH);
  READ(step(r,WATCH_SETTLE,r->peer));
  READ(peer(r,STUB_REQUEST,0,1,1));
  ptr = r->rest.p;
  READ(peer(r,STUB_HEADERS,0,2,1));
  x->consumed = (Span){ptr+12,sizeof(StubMessage)};
  READ(main_row(x,"submit",last_terms(x)));
  if (x->record->kind == CONTEST) READ(held_control(x,1));
  else {
    READ(check_rows(x,0));
    READ(gate(r,"before-release-silent"));
    if (x->record->kind == NEW_HEAD) {
      READ(gate(r,"price-quiet"));
      READ(gate(r,"new-controlled-head"));
      READ(take(r,JOURNAL_PRICE,&x->higher));
      NEED(literal(x->higher,changed_price[3]),PRICE);
    }
  }
  READ(follow_peer(x));
  READ(step(r,WATCH_CONFIRMED,1));
  READ(main_row(x,"confirmed",last_terms(x)));
  if (x->record->kind == CONTEST) READ(other_counts(x,"- -"));
  r->paid = 1;
  ptr = r->rest.p;
  READ(tool_response(r,1));
  x->result = (Span){ptr+12,read_be(ptr+8)};
  READ(delivered(r));
  READ(main_row(x,"delivered",last_terms(x)));
  READ(check_rows(x,0));
  if (x->record->kind != NEW_HEAD) {
    READ(gate(r,"price-quiet"));
    READ(quiet(r));
  }
  return GOOD;
}
