static Verdict inspect_incident(Examination *x, const Trial *t, const Incident *s) {
  Reader *r = &x->stream;
  WatchEvent durability;
  Span f;
  NEED((unsigned)t->hop < 3 && t->example == ALL_BASE,CASE);
  memset(x,0,sizeof *x);
  x->incident = s;
  r->spec = cases+ALL_BASE;
  r->hop = t->hop;
  r->rest = t->frames;
  r->book = t->book;
  READ(take(r,JOURNAL_CASE,&f));
  NEED(literal(f,s->name),CASE);
  READ(take(r,JOURNAL_CASE,&f));
  NEED(f.n == sizeof r->hop && !memcmp(f.p,&r->hop,f.n),CASE);
  READ(peer(r,STUB_READY,0,0,0));
  READ(launch(r));
  READ(position(x,0,0));
  READ(quiet(r));
  READ(control_request(r,0));
  READ(control_request(r,1));
  READ(delivered(r));
  READ(delivered(r));
  READ(position(x,6,0));
  READ(quiet(r));
  READ(tool_request(r,0));
  READ(quotation(r,0));
  READ(tool_response(r,0));
  READ(inspected(r,0));
  READ(delivered(r));
  READ(position(x,9,0));
  READ(quiet(r));
  READ(gate(r,"price-quiet"));

  READ(plan(r,1));
  READ(tool_request(r,1));
  READ(quotation(r,1));
  READ(inspected(r,1));
  READ(heard(r));
  READ(returned(r));
  READ(worker(r));
  READ(take(r,JOURNAL_GATE,&x->barrier));
  NEED(literal(x->barrier,"before-release-silent"),CHANNEL);

  r->phase = 2;
  READ(decision(x,STUB_PLAN,1,0));
  READ(decision(x,STUB_ARMED,0,0));
  READ(quotation(r,2));
  READ(inspected(r,2));
  READ(notice(r,WATCH_DURABLE,&durability,&x->durable));
  NEED(durability.value == 1 && !durability.bytes,WATCH);
  READ(step(r,WATCH_SETTLE,r->peer));
  READ(decision(x,STUB_REQUEST,0,0));
  if (s->end == PAID_UNDELIVERED) {
    READ(decision(x,STUB_HEADERS,0,1));
    READ(position(x,13,0));
    READ(gate(r,"before-release-silent"));
    READ(gate(r,"caller-reset-during-settlement"));
    READ(step(r,WATCH_LOST,1));
    READ(decision(x,STUB_CONTINUE,1,1));
  }
  READ(finish_transfer(x));
  READ(final_response(x));
  READ(finish_service(x));
  NEED(r->totals.prices == 3u+(s->end == REFUSED_TRANSFER) &&
       r->totals.verifies == 1 && r->totals.workers == 1 && r->totals.submits == 1 &&
       x->decisions == (unsigned)(s->mode != DISCONNECT_BEFORE) &&
       r->totals.consumes == x->decisions-x->refused &&
       r->totals.paid == x->failed && r->totals.paid == r->totals.cents &&
       x->refused+x->unclear+r->totals.paid == 1 && x->stops == 2*x->unclear,TOTAL);
  return GOOD;
}
