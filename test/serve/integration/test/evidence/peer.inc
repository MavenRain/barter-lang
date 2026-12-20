/* phase is zero at startup, one during verify, two during settlement.
   The request event precedes a decision. The headers event follows it.
   Its reply is incomplete until the client releases the body. */
static Verdict peer(Reader *r, StubAction action, int outbound, unsigned decisions,
                    unsigned replies) {
  StubMessage m;
  Span f;
  READ(take(r,JOURNAL_STUB,&f));
  NEED(f.n == sizeof m,PEER);
  memcpy(&m,f.p,sizeof m);
  if (action == STUB_READY) r->peer = m.port;
  NEED(m.action == action && m.port == r->peer && m.port >= 1024 &&
       m.port <= 65535 && m.serial == (unsigned)(r->phase != 0) &&
       (unsigned)m.step == r->phase && m.mode == (r->phase ? HOLD_BODY : PLAIN),PEER);
  if (outbound) {
    NEED(m.now > 0,PEER);
    if (action == STUB_PLAN) {
      const Ticket *t = &m.ticket;
      NEED(t->height == 3 && t->cents == 1 && t->after <= m.now && t->before > m.now &&
           t->tool == r->spec->subject &&
           t->carrier == (r->hop == DIRECT ? VIA_DIRECT : VIA_MCP) &&
           !t->omit_resource && !t->omit_method && !t->omit_flow,PEER);
      if (r->phase == 1) r->ticket = *t;
      else NEED(t->after == r->ticket.after && t->before == r->ticket.before &&
                !memcmp(t->payer,r->ticket.payer,sizeof t->payer) &&
                !memcmp(t->payee,r->ticket.payee,sizeof t->payee) &&
                !memcmp(t->nonce,r->ticket.nonce,sizeof t->nonce) &&
                !memcmp(t->dummy,r->ticket.dummy,sizeof t->dummy),PEER);
    }
    return GOOD;
  }
  NEED(!m.now && m.totals.verifies == (unsigned)(decisions > 0) &&
       m.totals.submissions == (unsigned)(decisions == 2) &&
       m.totals.consumed == (unsigned)(decisions == 2) &&
       m.totals.accepted == decisions && m.totals.replies == replies &&
       !m.totals.denied && !m.totals.framing_errors && !m.totals.different &&
       !m.totals.invalid && !m.totals.dropped,TOTAL);
  if (action == STUB_FINISHED) {
    r->sites.stub = f;
    r->totals.verifies = m.totals.verifies;
    r->totals.consumes = m.totals.consumed;
  }
  return GOOD;
}

static Verdict quiet(Reader *r) {
  READ(peer(r,STUB_TIME,1,0,0));
  return peer(r,STUB_TIME,0,r->phase,r->phase);
}

static Verdict plan(Reader *r, unsigned next) {
  NEED(next == r->phase+1 && next <= 2,PEER);
  r->phase = next;
  READ(peer(r,STUB_PLAN,1,0,0));
  return peer(r,STUB_ARMED,0,next-1,next-1);
}

static Verdict heard(Reader *r) {
  unsigned n = r->phase;
  READ(step(r,n == 1 ? WATCH_VERIFY : WATCH_SETTLE,r->peer));
  READ(peer(r,STUB_REQUEST,0,n-1,n-1));
  return peer(r,STUB_HEADERS,0,n,n-1);
}

static Verdict returned(Reader *r) {
  Span raw, body, reply;
  size_t at;
  unsigned n = r->phase;
  READ(gate(r,"before-release-silent"));
  READ(peer(r,STUB_CONTINUE,1,0,0));
  READ(peer(r,STUB_FINISHED,0,n,n));
  READ(take(r,JOURNAL_STUB,&raw));
  NEED(!has_argument(r,raw),MARKER);
  NEED(!has_session(r,raw) && !has(raw,"MCP-Session-Id"),SESSION);
  NEED(!memchr(raw.p,0,raw.n) &&
       begins(raw,n == 1 ? "POST /verify HTTP/1.1\r\n" : "POST /settle HTTP/1.1\r\n"),BODY);
  at = offset_of(raw,"\r\n\r\n",4);
  NEED(at < raw.n && at+4 <= TEST_HEADER && raw.n-at > 4,BODY);
  body.p = raw.p+at+4;
  body.n = raw.n-at-4;
  NEED(body.n <= TEST_BODY && begins(body,"{\"x402Version\":2,\"paymentPayload\":") &&
       has(body,"\"paymentRequirements\":") &&
       has(body,"\"network\":\"eip155:84532\"") && has(body,"\"amount\":\"10000\""),BODY);
  if (n == 1) r->exchange = body;
  else NEED(same(body,r->exchange),BODY);
  r->sites.post = raw;
  READ(take(r,JOURNAL_STUB,&reply));
  NEED(begins(reply,"HTTP/1.1 200 OK\r\n") && !memchr(reply.p,0,reply.n) &&
       has(reply,n == 1 ? "\r\n\r\n{\"isValid\":true,\"payer\":\"0x" :
                          "\r\n\r\n{\"success\":true,\"transaction\":\"0x74"),BODY);
  return GOOD;
}
