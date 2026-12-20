static Verdict unavailable_exit(Audit *a, int restart) {
  Reader *r = &a->r;
  Span f, diagnostic;
  unsigned port;
  READ(step(r,WATCH_TERMINAL,1));
  f = r->rest;
  NEED(f.n >= 12 && read_be(f.p+8) <= f.n-12,FRAME);
  NEED(read_be(f.p) == ++r->ordinal && read_be(f.p+4) == JOURNAL_CHILD_STREAM,ORDER);
  diagnostic = (Span){f.p+12,read_be(f.p+8)};
  NEED(literal(diagnostic,"langc serve unavailable\n") && !has_session(r,diagnostic) &&
       !has_argument(r,diagnostic),DIAGNOSTIC_BYTES);
  if (restart) a->second = diagnostic;
  else a->diagnostic = diagnostic;
  r->rest.p += 12+diagnostic.n;
  r->rest.n -= 12+diagnostic.n;
  READ(take(r,JOURNAL_REAP,&f));
  NEED(f.n == 16 && read_be(f.p) == 1 && read_be(f.p+4) && read_be(f.p+12) == 256,REAP);
  port = read_be(f.p+8);
  NEED(port >= 1024 && port <= 65535 && port != r->source && port != r->peer &&
       (restart || port == r->port),REAP);
  r->child = read_be(f.p+4);
  r->sites.child = f;
  ++a->failed;
  READ(match_book(a,restart || a->s->effect != CONFIRM_FULL));
  READ(quiet(r));
  return gate(r,"price-quiet");
}

static Verdict refusal_on_restart(Audit *a) {
  Reader *r = &a->r;
  LocalSetup setup;
  Span f;
  r->watch = 0;
  READ(take(r,JOURNAL_GATE,&f));
  NEED(f.n == sizeof setup,CHANNEL);
  memcpy(&setup,f.p,sizeof setup);
  NEED(setup.size == sizeof setup && setup.assigned_port == r->peer,CHANNEL);
  READ(step(r,WATCH_CURL,1));
  READ(step(r,WATCH_BOOK,0));
  ++a->restarts;
  return unavailable_exit(a,1);
}

static Verdict final_book(Audit *a) {
  Reader *r = &a->r;
  Condition c = a->s->effect;
  if (blocked_case(c)) {
    READ(unavailable_exit(a,0));
    if (c == CONFIRM_FULL) READ(refusal_on_restart(a));
  } else {
    if (c == SHUT_PENDING) {
      READ(step(r,WATCH_TERMINAL,0));
      READ(reaped(r,1,r->port));
    } else {
      READ(control_request(r,2));
      READ(delivered(r));
      READ(book_control(a));
      READ(match_book(a,0));
      READ(reaped(r,1,r->port));
      READ(step(r,WATCH_TERMINAL,0));
    }
    READ(match_book(a,1));
  }
  READ(quiet(r));
  READ(peer(r,STUB_STOP,1,0,0));
  READ(peer(r,STUB_CLOSED,0,r->phase,r->phase));
  READ(reaped(r,0,r->peer));
  READ(gate(r,"price-quiet"));
  NEED(!r->rest.n,FRAME);
  return GOOD;
}
