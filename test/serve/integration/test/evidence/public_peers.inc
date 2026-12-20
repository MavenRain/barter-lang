/* The paid controls have one rejected verification. A later time
   exchange must retain its exact counters and must never settle. */
static Verdict denial_event(PublicRead *x, StubAction action, int outbound,
                            unsigned done) {
  Reader *r = &x->r;
  StubMessage m;
  Span raw;
  READ(take(r,JOURNAL_STUB,&raw));
  NEED(raw.n==sizeof m,PEER);
  memcpy(&m,raw.p,sizeof m);
  NEED(m.action==action && m.port==r->peer && m.serial==1 &&
       m.step==DO_VERIFY && m.mode==REJECT,PEER);
  if (outbound) {
    NEED(m.now,PEER);
    if (action==STUB_PLAN) {
      Ticket t = m.ticket;
      NEED(t.carrier==(r->hop==DIRECT ? VIA_DIRECT : VIA_MCP) &&
           t.tool==EXAMPLE_LIST && t.cents==1 && t.height==3 &&
           t.after<m.now && m.now<t.before && t.before-m.now<=60 &&
           !t.omit_method && !t.omit_resource && !t.omit_flow,PEER);
      r->ticket = t;
    }
  } else {
    StubTotals t = m.totals;
    NEED(!m.now && t.verifies==done && t.denied==done && t.replies==done &&
         !t.accepted && !t.invalid && !t.dropped && !t.different &&
         !t.framing_errors && !t.submissions && !t.consumed,TOTAL);
  }
  return GOOD;
}

static Verdict public_quiet(PublicRead *x) {
  if (!x->denied) return quiet(&x->r);
  READ(denial_event(x,STUB_TIME,1,1));
  return denial_event(x,STUB_TIME,0,1);
}

static Verdict public_stop(PublicRead *x) {
  Reader *r = &x->r;
  READ(public_quiet(x));
  if (x->denied) READ(denial_event(x,STUB_STOP,1,1));
  else READ(peer(r,STUB_STOP,1,0,0));
  unsigned char *p = r->rest.p;
  if (x->denied) READ(denial_event(x,STUB_CLOSED,0,1));
  else READ(peer(r,STUB_CLOSED,0,0,0));
  x->diagnostic = p+12+offsetof(StubMessage,totals)+offsetof(StubTotals,consumed);
  READ(reaped(r,0,r->peer));
  return gate(r,"price-quiet");
}

static Verdict no_activity(PublicRead *x) {
  READ(public_book(x,0));
  READ(gate(&x->r,"price-quiet"));
  return public_quiet(x);
}

/* The ordinary path is the only one to expect output on the child
   diagnostic stream. Match the entire frame, including its final LF. */
static Verdict public_message(PublicRead *x, const char *text) {
  Reader *r = &x->r;
  Span f = r->rest;
  size_t n = strlen(text);
  NEED(f.n>=12 && read_be(f.p+8)<=f.n-12,FRAME);
  NEED(read_be(f.p)==++r->ordinal,ORDER);
  NEED(read_be(f.p+4)==JOURNAL_CHILD_STREAM && read_be(f.p+8)==n &&
       !memcmp(f.p+12,text,n),DIAGNOSTIC_BYTES);
  if (!x->diagnostic) x->diagnostic = f.p+12;
  r->rest = (Span){f.p+12+n,f.n-12-n};
  return GOOD;
}

static Verdict public_exit(PublicRead *x, unsigned status) {
  Span f;
  READ(take(&x->r,JOURNAL_REAP,&f));
  NEED(f.n==16 && !read_be(f.p) && read_be(f.p+4) && !read_be(f.p+8) &&
       read_be(f.p+12)==status,REAP);
  x->r.sites.child = f;
  return gate(&x->r,"input-untouched");
}

static Verdict ordinary_service(PublicRead *x) {
  for (unsigned i=0;i<3;++i) {
    READ(public_message(x,"langc serve unavailable\n"));
    READ(public_exit(x,256));
    READ(public_book(x,0));
    READ(gate(&x->r,"price-quiet"));
  }
  READ(public_message(x,"langc serve ready\n"));
  READ(public_book(x,0));
  READ(gate(&x->r,"price-quiet"));
  READ(public_start(x));
  READ(gate(&x->r,"price-quiet"));
  for (unsigned h=0;h<3;++h) READ(simple_offer(x,(Hop)h));
  READ(public_requests(x,2));
  READ(public_exit(x,0));
  READ(public_book(x,1));
  return gate(&x->r,"price-quiet");
}
