static Verdict reconcile(Reader *r, Span records, Span log, Hop hop, PaidExample index) {
  Span f;
  unsigned paid, stop;
  NEED((unsigned)hop < sizeof carriers/sizeof *carriers &&
       (unsigned)index < sizeof cases/sizeof *cases,CASE);
  memset(r,0,sizeof *r);
  r->rest = records;
  r->book = log;
  r->hop = hop;
  r->spec = cases+index;
  r->paid = index != NO_HINT && index != NO_LAW;
  paid = (unsigned)r->paid;
  stop = paid ? 18u : 16u;
  READ(take(r,JOURNAL_CASE,&f));
  NEED(f.n == sizeof hop && !memcmp(f.p,&hop,f.n),CASE);
  READ(take(r,JOURNAL_CASE,&f));
  NEED(f.n == sizeof index && !memcmp(f.p,&index,f.n),CASE);

  READ(peer(r,STUB_READY,0,0,0));
  READ(launch(r));
  READ(snapshot(r,0,0));
  READ(quiet(r));
  READ(control_request(r,0));
  READ(control_request(r,1));
  READ(delivered(r));
  READ(delivered(r));
  READ(snapshot(r,6,0));
  READ(quiet(r));

  READ(tool_request(r,0));
  READ(price(r,0));
  READ(tool_response(r,0));
  READ(price_event(r,0));
  READ(delivered(r));
  READ(snapshot(r,9,0));
  READ(quiet(r));
  READ(gate(r,"price-quiet"));

  READ(plan(r,1));
  READ(tool_request(r,1));
  READ(price(r,1));
  READ(price_event(r,1));
  READ(heard(r));
  READ(returned(r));
  READ(worker(r));
  if (paid) {
    READ(gate(r,"before-release-silent"));
    READ(plan(r,2));
    READ(price(r,2));
    READ(price_event(r,2));
    READ(step(r,WATCH_DURABLE,1));
    READ(heard(r));
    READ(snapshot(r,13,0));
    READ(returned(r));
    READ(step(r,WATCH_CONFIRMED,1));
  }
  READ(tool_response(r,1));
  READ(delivered(r));
  READ(snapshot(r,stop-3,0));
  READ(quiet(r));
  READ(gate(r,"price-quiet"));

  READ(control_request(r,2));
  READ(delivered(r));
  READ(snapshot(r,stop,0));
  READ(reaped(r,1,r->port));
  READ(step(r,WATCH_TERMINAL,0));
  READ(snapshot(r,stop,1));
  READ(quiet(r));
  READ(peer(r,STUB_STOP,1,0,0));
  READ(peer(r,STUB_CLOSED,0,r->phase,r->phase));
  READ(reaped(r,0,r->peer));
  READ(gate(r,"price-quiet"));
  NEED(!r->rest.n,FRAME);
  NEED(r->totals.prices == 2+paid && r->totals.verifies == 1 &&
       r->totals.workers == 1 && r->totals.submits == paid &&
       r->totals.consumes == paid && r->totals.paid == paid &&
       r->totals.cents == paid,TOTAL);
  return GOOD;
}
