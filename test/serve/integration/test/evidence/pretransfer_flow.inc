static Verdict verify_exchange(Inspection *x) {
  Reader *r = &x->r;
  READ(step(r,WATCH_VERIFY,r->peer));
  READ(exchange(x,STUB_REQUEST,0,0));
  if (works(x->s)) {
    READ(exchange(x,STUB_HEADERS,0,1));
    READ(take(r,JOURNAL_GATE,&x->barrier));
    NEED(literal(x->barrier,"before-release-silent"),CHANNEL);
    if (disconnected(x->s)) READ(withdraw(x));
    READ(exchange(x,STUB_CONTINUE,1,1));
  }
  READ(request_and_reply(x));
  if (works(x->s)) READ(worker(r));
  if (x->s->outcome == LAST_MISSING)
    READ(price_observed(x,x->offline ? NULL : &broken,0));
  else if (x->replacement) READ(price_observed(x,x->replacement,0));
  return GOOD;
}

static Verdict zero_end(Inspection *x) {
  Reader *r = &x->r;
  int verified = verifies(x->s);
  const char *quiet_state = x->offline ? "price-still-offline" : "price-quiet";
  READ(gate(r,quiet_state));
  READ(control_request(r,2));
  READ(delivered(r));
  READ(compare_counts(x,x->n,0));
  READ(reaped(r,1,r->port));
  READ(step(r,WATCH_TERMINAL,0));
  READ(compare_counts(x,x->n,1));
  READ(exchange(x,STUB_TIME,1,verified));
  READ(exchange(x,STUB_TIME,0,verified));
  READ(exchange(x,STUB_STOP,1,verified));
  READ(exchange(x,STUB_CLOSED,0,verified));
  READ(reaped(r,0,r->peer));
  READ(gate(r,quiet_state));
  NEED(!r->rest.n,FRAME);
  return GOOD;
}

static PaidExample chosen(const Scenario *s) {
  return s->outcome == LAST_CHANGE ? UNFINISHED : ALL_BASE;
}

static Verdict inspect_attempt(Inspection *x, const Trial *t, const Scenario *s) {
  Reader *r = &x->r;
  Span f;
  const Feed *paid;
  NEED((unsigned)t->hop < 3 && t->example == chosen(s) && s->decreasing <= 1,CASE);
  memset(x,0,sizeof *x);
  x->s = s;
  x->before = initial+s->decreasing;
  if (s->outcome == FIRST_CHANGE || s->outcome == LAST_CHANGE)
    x->replacement = revised+s->decreasing;
  else if (s->outcome == DENIED) x->replacement = &renewed;
  r->rest = t->frames;
  r->book = t->book;
  r->spec = cases+t->example;
  r->hop = t->hop;
  READ(predict(x));
  READ(take(r,JOURNAL_CASE,&f));
  NEED(literal(f,s->key),CASE);
  READ(take(r,JOURNAL_CASE,&f));
  NEED(f.n == sizeof r->hop && !memcmp(f.p,&r->hop,f.n),CASE);
  READ(peer(r,STUB_READY,0,0,0));
  READ(launch(r));
  READ(compare_counts(x,0,0));
  READ(quiet(r));
  READ(control_request(r,0));
  READ(control_request(r,1));
  READ(delivered(r));
  READ(delivered(r));
  READ(compare_counts(x,6,0));
  READ(quiet(r));
  READ(tool_request(r,0));
  READ(price_observed(x,x->before,1));
  READ(delivered(r));
  READ(compare_counts(x,9,0));
  READ(quiet(r));
  READ(gate(r,"price-quiet"));

  if (s->outcome == FIRST_MISSING && disconnected(s)) READ(withdraw(x));
  if (verifies(s)) {
    READ(exchange(x,STUB_PLAN,1,0));
    READ(exchange(x,STUB_ARMED,0,0));
  }
  READ(tool_request(r,1));
  paid = s->outcome == FIRST_CHANGE ? x->replacement : x->before;
  if (s->outcome == FIRST_MISSING) paid = x->offline ? NULL : &broken;
  READ(price_observed(x,paid,0));
  if (verifies(s)) READ(verify_exchange(x));
  READ(client_answer(x,0));
  READ(delivered(r));
  READ(compare_counts(x,x->n-3,0));
  READ(zero_end(x));
  NEED(x->offline == (unsigned)disconnected(s) &&
       r->totals.prices+x->offline == 2u+works(s)+(s->outcome == DENIED) &&
       r->totals.verifies == (unsigned)verifies(s) &&
       r->totals.workers == (unsigned)works(s),TOTAL);
  return GOOD;
}
