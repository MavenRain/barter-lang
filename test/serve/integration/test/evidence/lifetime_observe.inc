static Verdict released_slot(Lifetime *x) {
  Reader *r = &x->r;
  if (stopping(x->fault)) {
    READ(step(r,WATCH_TERMINAL,0));
    READ(reaped(r,1,r->port));
  } else {
    READ(proved_prefix(x,0));
    if (x->fault->reason == MATCHED) READ(second_session(x,0));
    READ(offer_event(x));
    ++x->recovered;
    READ(control_request(r,2));
    READ(legacy_done(x,1));
    READ(reaped(r,1,r->port));
    READ(step(r,WATCH_TERMINAL,0));
  }
  READ(proved_prefix(x,1));
  return close_peer(x);
}

static Verdict trace_lifetime(Lifetime *x, const Trial *t, const Fault *fault) {
  Reader *r = &x->r;
  Span f;
  int n;
  NEED((unsigned)t->hop < 3 && t->example == UNFINISHED &&
       (fault->reason != MATCHED || t->hop == LEGACY),CASE);
  memset(x,0,sizeof *x);
  x->fault = fault;
  n = snprintf(x->argument,sizeof x->argument,"{\"source\":\"%s\"}",fault->input);
  NEED(n > 0 && (size_t)n < sizeof x->argument,CASE);
  x->subject = (Spec){fault->name,"fmt",x->argument,"unavailable",EXAMPLE_FMT};
  r->rest = t->frames;
  r->book = t->book;
  r->spec = &x->subject;
  r->hop = t->hop;
  READ(take(r,JOURNAL_CASE,&f));
  NEED(literal(f,fault->name),CASE);
  READ(take(r,JOURNAL_CASE,&f));
  NEED(f.n == sizeof r->hop && !memcmp(f.p,&r->hop,f.n),CASE);
  READ(peer(r,STUB_READY,0,0,0));
  READ(launch(r));
  READ(proved_prefix(x,0));
  READ(quiet(r));
  READ(control_request(r,0));
  READ(control_request(r,1));
  READ(legacy_done(x,0));
  READ(legacy_done(x,1));
  READ(quiet(r));
  if (fault->reason == MATCHED) READ(second_session(x,1));
  READ(offer_event(x));
  READ(verified_only(x));
  READ(terminal_worker(x));
  READ(observed_failure(x));
  READ(released_slot(x));
  NEED(r->totals.prices == 2+x->recovered && r->totals.verifies == 1 &&
       r->totals.workers == 1 && !r->totals.consumes &&
       x->recovered == (unsigned)!stopping(fault),TOTAL);
  return GOOD;
}
