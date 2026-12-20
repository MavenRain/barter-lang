/* The generic example reader rejects any diagnostic. Only the two
   unsuccessful shutdowns permit this one exact child stream. */
static Verdict failed_service(Examination *x, int restart) {
  Reader *r = &x->stream;
  Span f, message;
  unsigned port;
  READ(step(r,WATCH_TERMINAL,1));
  f = r->rest;
  NEED(f.n >= 12 && read_be(f.p+8) <= f.n-12,FRAME);
  NEED(read_be(f.p) == ++r->ordinal &&
       read_be(f.p+4) == JOURNAL_CHILD_STREAM,ORDER);
  message = (Span){f.p+12,read_be(f.p+8)};
  NEED(!has_session(r,message) && !has_argument(r,message) &&
       !has(message,leakage) && literal(message,"langc serve unavailable\n"),
       DIAGNOSTIC_BYTES);
  x->diagnose = message;
  r->rest.p += 12+message.n;
  r->rest.n -= 12+message.n;
  READ(take(r,JOURNAL_REAP,&f));
  NEED(f.n == 16 && read_be(f.p) == 1 && read_be(f.p+4) &&
       read_be(f.p+12) == 256,REAP);
  port = read_be(f.p+8);
  NEED(port >= 1024 && port <= 65535 && port != r->peer && port != r->source &&
       (restart || port == r->port),REAP);
  r->child = read_be(f.p+4);
  r->sites.child = f;
  ++x->stops;
  READ(position(x,14,restart));
  READ(stable(x));
  return gate(r,"price-quiet");
}

static Verdict restart_blocked(Examination *x) {
  Reader *r = &x->stream;
  LocalSetup setup;
  Span f;
  READ(failed_service(x,0));
  r->watch = 0;
  READ(take(r,JOURNAL_GATE,&f));
  NEED(f.n == sizeof setup,CHANNEL);
  memcpy(&setup,f.p,sizeof setup);
  NEED(setup.size == sizeof setup && setup.assigned_port == r->peer,CHANNEL);
  READ(step(r,WATCH_CURL,1));
  READ(step(r,WATCH_BOOK,0));
  return failed_service(x,1);
}

static Verdict finish_service(Examination *x) {
  Reader *r = &x->stream;
  if (x->incident->end == LOST_DECISION) {
    READ(restart_blocked(x));
  } else {
    unsigned rows = x->incident->end == PAID_UNDELIVERED ? 18 : 19;
    READ(gate(r,"price-quiet"));
    READ(control_request(r,2));
    READ(delivered(r));
    READ(position(x,rows,0));
    READ(reaped(r,1,r->port));
    READ(step(r,WATCH_TERMINAL,0));
    READ(position(x,rows,1));
  }
  READ(stable(x));
  READ(decision(x,STUB_STOP,1,1));
  READ(decision(x,STUB_CLOSED,0,1));
  READ(reaped(r,0,r->peer));
  READ(gate(r,"price-quiet"));
  NEED(!r->rest.n,FRAME);
  return GOOD;
}

static Verdict final_response(Examination *x) {
  Reader *r = &x->stream;
  Span f;
  int direct = r->hop == DIRECT;
  int refused = x->incident->end == REFUSED_TRANSFER;
  int receipt = refused || x->incident->mode == PENDING;
  const char *status = !direct ? "HTTP/1.1 200 OK\r\n" :
                       refused ? "HTTP/1.1 402 Payment Required\r\n" :
                                 "HTTP/1.1 502 Bad Gateway\r\n";
  if (x->incident->end == PAID_UNDELIVERED) {
    READ(step(r,WATCH_CONFIRMED,1));
    READ(step(r,WATCH_FINISH,0));
    return position(x,15,0);
  }
  if (refused) {
    READ(quotation(r,3));
    READ(inspected(r,3));
  }
  READ(take(r,JOURNAL_RESPONSE,&f));
  NEED(!has(f,leakage) && !has_argument(r,f),MARKER);
  NEED(!has_session(r,f),SESSION);
  NEED(begins(f,status) && !memchr(f.p,0,f.n) &&
       has(f,"\r\nPAYMENT-REQUIRED: ") == (direct && refused) &&
       has(f,"\r\nPAYMENT-RESPONSE: ") == (direct && receipt) &&
       has(f,"\"x402/payment-response\":") == (!direct && receipt) &&
       has(f,"\"isError\":true") == !direct &&
       has(f,refused ? "Settlement failed" : "settlement_unresolved"),ANSWER_BYTES);
  x->result = f;
  if (refused) READ(gate(r,"decline-control"));
  READ(delivered(r));
  if (refused) READ(position(x,16,0));
  return GOOD;
}
