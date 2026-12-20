/* Stub input arrival is distinct from a decision. A dropped response
   is also distinct from a missing decision. Keep all three observations. */
static Verdict decision(Examination *x, StubAction action, int command, int decided) {
  Reader *r = &x->stream;
  const Incident *s = x->incident;
  Span raw;
  StubMessage m;
  unsigned reached, consumed, denied, dropped, replies;
  READ(take(r,JOURNAL_STUB,&raw));
  NEED(raw.n == sizeof m,PEER);
  memcpy(&m,raw.p,sizeof m);
  NEED(m.action == action && m.port == r->peer && m.serial == 1 &&
       m.step == DO_SETTLE && m.mode == s->mode,PEER);
  if (command) {
    NEED(m.now > 0,PEER);
    if (action == STUB_PLAN) {
      const Ticket *a = &m.ticket, *b = &r->ticket;
      NEED(a->height == b->height && a->cents == b->cents &&
           a->after == b->after && a->before == b->before &&
           a->after <= m.now && m.now < a->before &&
           a->tool == b->tool && a->carrier == b->carrier &&
           !a->omit_resource && !a->omit_method && !a->omit_flow &&
           !memcmp(a->payer,b->payer,sizeof a->payer) &&
           !memcmp(a->payee,b->payee,sizeof a->payee) &&
           !memcmp(a->nonce,b->nonce,sizeof a->nonce) &&
           !memcmp(a->dummy,b->dummy,sizeof a->dummy),PEER);
    }
    return GOOD;
  }
  reached = decided && s->mode != DISCONNECT_BEFORE;
  denied = reached && s->end == REFUSED_TRANSFER;
  consumed = reached && !denied;
  dropped = decided && no_reply(s->mode);
  replies = 1u+(decided && !dropped && action != STUB_HEADERS);
  NEED(!m.now && m.totals.verifies == 1 && m.totals.submissions == reached &&
       m.totals.accepted == 1+consumed && m.totals.consumed == consumed &&
       m.totals.denied == denied && m.totals.replies == replies &&
       m.totals.dropped == dropped && !m.totals.invalid &&
       !m.totals.different && !m.totals.framing_errors,TOTAL);
  if (action == STUB_FINISHED) {
    r->sites.stub = raw;
    x->decisions = m.totals.submissions;
    r->totals.consumes = m.totals.consumed;
  }
  if (action == STUB_REQUEST) x->request = raw;
  return GOOD;
}

static Verdict raw_reply(Examination *x, Span f) {
  ReplyMode m = x->incident->mode;
  const char *status = m == REDIRECT ? "HTTP/1.1 307 Temporary Redirect\r\n" :
                       m == MISLEADING_STATUS ? "HTTP/1.1 503 Service Unavailable\r\n" :
                       "HTTP/1.1 200 OK\r\n";
  size_t at;
  Span body;
  if (no_reply(m)) {
    NEED(!f.n,BODY);
    return GOOD;
  }
  NEED(begins(f,status) && !memchr(f.p,0,f.n) && !has_session(&x->stream,f) &&
       has(f,leakage) == (m == UPSTREAM_SECRET) &&
       has(f,"Content-Type: text/plain\r\n") == (m == WRONG_MEDIA) &&
       has(f,"Content-Type: application/json\r\n") == (m != WRONG_MEDIA) &&
       has(f,"Location: http://127.0.0.1:") == (m == REDIRECT),BODY);
  at = offset_of(f,"\r\n\r\n",4);
  NEED(at < f.n && f.n-at > 4,BODY);
  body = (Span){f.p+at+4,f.n-at-4};
  if (m == BAD_JSON) {
    NEED(literal(body,"{"),BODY);
    return GOOD;
  }
  NEED(begins(body,(m == PENDING || x->incident->end == REFUSED_TRANSFER) ?
              "{\"success\":false," : "{\"success\":true,"),BODY);
  NEED(has(body,"\"errorReason\":\"settlement_pending\"") == (m == PENDING) &&
       has(body,"\"errorReason\":\"denied\"") == (m == CONTRADICT) &&
       has(body,"invalid_exact_evm_payload_signature") ==
         (x->incident->end == REFUSED_TRANSFER) &&
       has(body,"\"amount\":\"10001\"") == (m == WRONG_AMOUNT) &&
       has(body,"\"network\":\"eip155:99999999\"") == (m == WRONG_NETWORK) &&
       has(body,"\"transaction\":\"\"") ==
          (m == MISSING_TRANSACTION || x->incident->end == REFUSED_TRANSFER) &&
       has(body,"\"success\":true,\"success\":true") == (m == REPEATED_MEMBER) &&
       has(body,"}{}") == (m == TRAILING_JSON) &&
       (body.p[body.n-1] != '}') == (m == TRUNCATE),BODY);
  if (m != PENDING && x->incident->end != REFUSED_TRANSFER) {
    static const char hex[] = "0123456789abcdef";
    char check[54] = "\"payer\":\"0x";
    size_t len = strlen(check);
    for (size_t i=0; i<20; ++i) {
      unsigned b = x->stream.ticket.payer[i];
      if (i == 19 && m == WRONG_PAYER) b ^= 1;
      check[len++] = hex[b>>4];
      check[len++] = hex[b&15];
    }
    check[len++] = '"';
    check[len] = 0;
    NEED(has(body,check),BODY);
  }
  return GOOD;
}

static Verdict finish_transfer(Examination *x) {
  Reader *r = &x->stream;
  Span raw, reply;
  size_t at;
  READ(decision(x,STUB_FINISHED,0,1));
  READ(take(r,JOURNAL_STUB,&raw));
  NEED(!has_argument(r,raw) && !has(raw,leakage),MARKER);
  NEED(!has_session(r,raw) && !has(raw,"MCP-Session-Id"),SESSION);
  NEED(begins(raw,"POST /settle HTTP/1.1\r\n") && !memchr(raw.p,0,raw.n),BODY);
  at = offset_of(raw,"\r\n\r\n",4);
  NEED(at < raw.n && at+4 <= TEST_HEADER && raw.n-at > 4 &&
       same((Span){raw.p+at+4,raw.n-at-4},r->exchange),BODY);
  r->sites.post = raw;
  READ(take(r,JOURNAL_STUB,&reply));
  return raw_reply(x,reply);
}

static Verdict stable(Examination *x) {
  READ(decision(x,STUB_TIME,1,1));
  return decision(x,STUB_TIME,0,1);
}
