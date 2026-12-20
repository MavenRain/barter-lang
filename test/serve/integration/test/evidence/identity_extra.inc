static Verdict retained_request(Comparison *x, int upper) {
  Reader *r = &x->r;
  if (x->record->kind == CONTEST)
    READ(gate(r,upper ? "retained-upper" : "retained-lower"));
  READ(input_identity(x,0,upper,0,upper ? &x->retained : &x->alternate));
  READ(quote_step(x,2));
  READ(competing_response(x,0));
  READ(other_counts(x,last_terms(x)));
  READ(check_rows(x,0));
  if (x->record->kind == CONTEST) READ(gate(r,"price-quiet"));
  return quiet(r);
}

static Verdict account_two(Comparison *x, StubAction action, int command, unsigned decided) {
  Reader *r = &x->r;
  Span f;
  StubMessage m;
  READ(take(r,JOURNAL_STUB,&f));
  NEED(f.n == sizeof m,PEER);
  memcpy(&m,f.p,sizeof m);
  NEED(m.port == r->peer && m.serial == 2 && m.step == DO_VERIFY &&
       m.mode == REJECT && m.action == action,PEER);
  if (command) {
    NEED(m.now > 0,PEER);
    if (action == STUB_PLAN) {
      Ticket *t = &m.ticket, *p = &r->ticket;
      NEED(t->tool == p->tool && t->height == p->height && t->cents == p->cents &&
           t->carrier == (x->record->next == DIRECT ? VIA_DIRECT : VIA_MCP) &&
           t->after == p->after && t->before == p->before &&
           t->after <= m.now && t->before > m.now &&
           !t->omit_method && !t->omit_resource && !t->omit_flow &&
           !memcmp(t->payer,p->payer,sizeof p->payer) &&
           !memcmp(t->payee,p->payee,sizeof p->payee) &&
           !memcmp(t->dummy,p->dummy,sizeof p->dummy) &&
           !memcmp(t->nonce,p->nonce,31) && (t->nonce[31]^p->nonce[31]) == 1,PEER);
    }
  } else {
    StubTotals *o = &m.totals;
    NEED(!m.now && o->verifies == decided && o->denied == decided &&
         o->replies == decided && !o->accepted && !o->consumed && !o->submissions &&
         !o->dropped && !o->invalid && !o->framing_errors && !o->different,TOTAL);
    if (action == STUB_FINISHED) {
      x->denied = f;
      ++x->second_check;
    }
  }
  return GOOD;
}

static Verdict second_quiet(Comparison *x) {
  READ(account_two(x,STUB_TIME,1,1));
  return account_two(x,STUB_TIME,0,1);
}

static Verdict different_identity(Comparison *x) {
  Reader *r = &x->r;
  int direct = x->record->next == DIRECT;
  Span f;
  size_t want;
  READ(gate(r,"one-new-nonce-digit"));
  READ(account_two(x,STUB_PLAN,1,0));
  READ(account_two(x,STUB_ARMED,0,0));
  READ(input_identity(x,0,0,1,&x->distinct));
  READ(quote_step(x,2));
  READ(step(r,WATCH_VERIFY,r->peer));
  READ(account_two(x,STUB_REQUEST,0,0));
  READ(account_two(x,STUB_FINISHED,0,1));
  READ(take(r,JOURNAL_STUB,&f));
  NEED(!has_session(r,f) && !has_argument(r,f) && !has(f,"MCP-Session-Id"),MARKER);
  READ(expected_body(x,0,1,&want));
  NEED(begins(f,"POST /verify HTTP/1.1\r\n") && has(f,"\"paymentRequirements\":") &&
       offset_of(f,x->expected,want) < f.n,BODY);
  READ(take(r,JOURNAL_STUB,&f));
  NEED(begins(f,"HTTP/1.1 200 OK\r\n") &&
       has(f,"\r\n\r\n{\"isValid\":false,\"invalidReason\":\"invalid_exact_evm_payload_signature\"}"),
       BODY);
  READ(quote_step(x,2));
  READ(take(r,JOURNAL_RESPONSE,&f));
  NEED(begins(f,direct ? "HTTP/1.1 402 Payment Required\r\n" : "HTTP/1.1 200 OK\r\n") &&
       has(f,"\r\nPAYMENT-REQUIRED: ") == direct &&
       has(f,"\"isError\":true") == !direct &&
       has(f,"Verification failed") && has(f,"\"height\":\"9\",\"cents\":1") &&
       !has(f,"PAYMENT-RESPONSE: ") && !has(f,"\"x402/payment-response\":") &&
       !has_argument(r,f) && !has_session(r,f),ANSWER_BYTES);
  x->decision = f;
  READ(gate(r,"decline-control"));
  READ(delivered(r));
  READ(rival_row(x,"received","- -"));
  READ(rival_row(x,"verify","9 1"));
  READ(rival_row(x,"verify-denied","9 1"));
  READ(rival_row(x,"challenge","9 1"));
  READ(rival_row(x,"delivered","9 1"));
  READ(check_rows(x,0));
  READ(gate(r,"price-quiet"));
  return second_quiet(x);
}
