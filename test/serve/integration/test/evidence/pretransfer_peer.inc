/* A decision can precede the observed HTTP response. Even a timeout
   can have an accepted verification. Neither is a settlement. */
static Verdict exchange(Inspection *x, StubAction action, int outgoing, int decided) {
  Reader *r = &x->r;
  ReplyMode mode = planned(x->s);
  Step step_want = verifies(x->s) ? DO_VERIFY : (Step)0;
  Span f;
  StubMessage m;
  unsigned denied = decided && x->s->outcome == DENIED;
  unsigned dropped = decided && (mode == DROP || mode == UNTIL_EOF);
  unsigned replied = decided && !dropped && action != STUB_HEADERS;
  READ(take(r,JOURNAL_STUB,&f));
  NEED(f.n == sizeof m,PEER);
  memcpy(&m,f.p,sizeof m);
  NEED(m.action == action && m.port == r->peer && m.serial == (unsigned)verifies(x->s) &&
       m.mode == mode && m.step == step_want,PEER);
  if (outgoing) {
    NEED(m.now > 0,PEER);
    if (action == STUB_PLAN) {
      Ticket *t = &m.ticket;
      NEED(t->height == 3 && t->cents == 1+x->s->decreasing &&
           t->after <= m.now && t->before > m.now && t->before-m.now <= 60 &&
           t->tool == r->spec->subject &&
           t->carrier == (r->hop == DIRECT ? VIA_DIRECT : VIA_MCP) &&
           !t->omit_resource && !t->omit_method && !t->omit_flow,PEER);
      r->ticket = *t;
    }
  } else {
    const StubTotals *tot = &m.totals;
    NEED(!m.now && tot->verifies == (unsigned)decided &&
         tot->accepted == (unsigned)decided-denied && tot->denied == denied &&
         tot->dropped == dropped && tot->replies == replied &&
         !tot->submissions && !tot->consumed && !tot->invalid &&
         !tot->different && !tot->framing_errors,TOTAL);
    if (action == STUB_FINISHED) {
      r->totals.verifies = tot->verifies;
      r->sites.stub = f;
    }
    if (action == STUB_CLOSED) x->last = f;
  }
  return GOOD;
}

static int verifier_image(const Inspection *x, Span raw) {
  ReplyMode m = planned(x->s);
  const char *status = m == REDIRECT ? "307 Temporary Redirect" :
                       m == MISLEADING_STATUS ? "503 Service Unavailable" : "200 OK";
  char payer[41], redirect[100] = {0}, body[256], bytes[640];
  int n;
  if (m == DROP || m == UNTIL_EOF) return !raw.n;
  if (m == REDIRECT) {
    n = snprintf(redirect,sizeof redirect,"Location: http://127.0.0.1:%u/must-not-follow\r\n",
                 x->r.peer);
    if (n < 1 || (size_t)n >= sizeof redirect) return 0;
  }
  if (m == BAD_JSON) n = snprintf(body,sizeof body,"{");
  else if (x->s->outcome == DENIED)
    n = snprintf(body,sizeof body,
        "{\"isValid\":false,\"invalidReason\":\"invalid_exact_evm_payload_signature\"%s}",
        m == UPSTREAM_SECRET ? ",\"invalidMessage\":\"upstream-private-sentinel\"" : "");
  else {
    for (unsigned i=0; i<20; ++i) {
      unsigned octet = x->r.ticket.payer[i];
      if (m == WRONG_PAYER && i == 19) octet ^= 1;
      if (snprintf(payer+2*i,3,"%02x",octet) != 2) return 0;
    }
    n = snprintf(body,sizeof body,"{\"isValid\":true,%s\"payer\":\"0x%s\"%s}",
                 m == REPEATED_MEMBER ? "\"isValid\":true," : "",payer,
                 m == CONTRADICT ? ",\"invalidReason\":\"denied\"" : "");
  }
  if (n < 1 || (size_t)n >= sizeof body) return 0;
  n = snprintf(bytes,sizeof bytes,"HTTP/1.1 %s\r\nConnection: close\r\n"
               "Content-Type: %s\r\nContent-Length: %zu\r\n%s\r\n%s",status,
               m == WRONG_MEDIA ? "text/plain" : "application/json",
               strlen(body),redirect,body);
  return n > 0 && (size_t)n < sizeof bytes && literal(raw,bytes);
}

static Verdict request_and_reply(Inspection *x) {
  Reader *r = &x->r;
  Span f, body;
  size_t end;
  READ(exchange(x,STUB_FINISHED,0,1));
  READ(take(r,JOURNAL_STUB,&f));
  NEED(!has_argument(r,f) && !has(f,secret_text),MARKER);
  NEED(!has_session(r,f) && !has(f,"MCP-Session-Id"),SESSION);
  NEED(begins(f,"POST /verify HTTP/1.1\r\n") && !memchr(f.p,0,f.n),BODY);
  end = offset_of(f,"\r\n\r\n",4);
  NEED(end < f.n && end+4 <= TEST_HEADER && f.n-end > 4,BODY);
  body = (Span){f.p+end+4,f.n-end-4};
  NEED(body.n <= TEST_BODY && begins(body,"{\"x402Version\":2,\"paymentPayload\":") &&
       has(body,"\"paymentRequirements\":") && has(body,"\"network\":\"eip155:84532\"") &&
       has(body,x->s->decreasing ? "\"amount\":\"20000\"" : "\"amount\":\"10000\"") &&
       body.p[body.n-1] == '}',BODY);
  r->sites.post = f;
  READ(take(r,JOURNAL_STUB,&x->post_image));
  NEED(verifier_image(x,x->post_image),BODY);
  return GOOD;
}
