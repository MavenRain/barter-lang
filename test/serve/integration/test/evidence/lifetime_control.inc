/* Both sessions stay live until the request with numeric ID 0 cancels
   the pending integer -0 in the owning session. */
static Verdict second_session(Lifetime *x, int opening) {
  Reader *r = &x->r;
  Span saved = r->session;
  r->session = x->other;
  if (opening) {
    READ(control_request(r,0));
    x->other = r->session;
    NEED(x->other.n == 32 && !same(saved,x->other),SESSION);
    READ(legacy_done(x,1));
    READ(control_request(r,1));
  } else READ(control_request(r,2));
  r->session = saved;
  r->sites.session = saved;
  return legacy_done(x,1);
}

static Verdict cancellation(Lifetime *x, int foreign, int as_text, Span *site) {
  static const char numeric[] =
    "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":0}}";
  static const char string[] =
    "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":\"0\"}}";
  Reader *r = &x->r;
  Span h, body, f;
  READ(take(r,JOURNAL_REQUEST,&h));
  NEED(begins(h,"POST /mcp HTTP/1.1\r\n") &&
       has(h,"\r\nMCP-Protocol-Version: 2025-11-25\r\nMCP-Session-Id: "),REQUEST);
  NEED(has_session(r,h) == !foreign &&
       (offset_of(h,x->other.p,x->other.n) < h.n) == foreign,SESSION);
  READ(take(r,JOURNAL_REQUEST,&body));
  NEED(literal(body,as_text ? string : numeric),REQUEST);
  *site = as_text ? body : h;
  READ(take(r,JOURNAL_RESPONSE,&f));
  NEED(begins(f,"HTTP/1.1 202 Accepted\r\n") && !crosses(x,f) &&
       f.n == offset_of(f,"\r\n\r\n",4)+4,ANSWER_BYTES);
  return legacy_done(x,1);
}

static Verdict rival(Lifetime *x, int second) {
  Reader *r = &x->r;
  Hop original = r->hop;
  Hop via = second ? LEGACY : original == DIRECT ? MODERN : DIRECT;
  Span owner = r->session;
  Span f, rival_body;
  r->hop = via;
  if (second) r->session = x->other;
  READ(pending_call(r,&rival_body));
  if (second) NEED(same(rival_body,x->second),REQUEST);
  r->hop = original;
  r->session = owner;
  READ(take(r,JOURNAL_RESPONSE,&f));
  NEED(!crosses(x,f) && !has_argument(r,f) &&
       !has(f,"PAYMENT-RESPONSE: ") && !has(f,"\"x402/payment-response\":"),MARKER);
  if (via == DIRECT)
    NEED(begins(f,"HTTP/1.1 503 Service Unavailable\r\n") &&
         offset_of(f,"\r\n\r\n",4)+4 == f.n,ANSWER_BYTES);
  else {
    NEED(begins(f,"HTTP/1.1 200 OK\r\n") && has(f,"\"isError\":true") &&
         has(f,"\"kind\":\"busy\",\"message\":\"A tool is already running\"") &&
         has(f,via == LEGACY ? "\"id\":-0," : "\"id\":\"a\\u0000\\\"\\\\\",") &&
         f.p[f.n-1] == '\n',ANSWER_BYTES);
  }
  x->conflict = f;
  READ(delivered(r));
  READ(ledger_line(x,via,"fmt","received","- -"));
  READ(ledger_line(x,via,"fmt","unavailable","- -"));
  READ(ledger_line(x,via,"fmt","delivered","- -"));
  READ(proved_prefix(x,0));
  READ(gate(r,"before-release-silent"));
  if (second) {
    READ(quiet(r));
    return gate(r,"price-quiet");
  }
  READ(gate(r,"price-quiet"));
  return quiet(r);
}

static Verdict interrupted(Lifetime *x) {
  Reader *r = &x->r;
  if (x->fault->reason == MATCHED) {
    READ(cancellation(x,1,0,&x->foreign));
    READ(gate(r,"before-release-silent"));
    READ(cancellation(x,0,1,&x->typed));
    READ(gate(r,"before-release-silent"));
    READ(rival(x,1));
    return cancellation(x,0,0,&x->match);
  }
  if (x->fault->reason == COMPETING) READ(rival(x,0));
  if (stopping(x->fault)) {
    READ(gate(r,"before-release-silent"));
    READ(take(r,JOURNAL_GATE,&x->stop));
    NEED(literal(x->stop,"terminate-owned-service"),CHANNEL);
  }
  return GOOD;
}
