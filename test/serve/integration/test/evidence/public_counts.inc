/* Reconstruct every row from the request path and its expected event.
   Neither the captured log nor its prefixes supply any expected values. */
static Verdict public_row(PublicRead *x, const char *via, const char *tool,
                          const char *event, const char *terms) {
  size_t room = sizeof x->lines-x->used;
  int n = snprintf(x->lines+x->used,room,"B1 %u %s %s %s %s\n",
                   ++x->r.totals.rows,via,tool,event,terms);
  NEED(n>0 && (size_t)n<room,COUNTS);
  x->used += (size_t)n;
  return GOOD;
}

static Verdict three_rows(PublicRead *x, const char *via, const char *event) {
  int challenge = !strcmp(event,"challenge");
  const char *tool = challenge || !strcmp(event,"unavailable") ? "list-base" : "none";
  const char *terms = !challenge ? "- -" : x->which==ORDINARY ? "71 3" : "3 1";
  READ(public_row(x,via,tool,"received","- -"));
  READ(public_row(x,via,tool,event,terms));
  return public_row(x,via,tool,"delivered",terms);
}

static Verdict public_book(PublicRead *x, int final) {
  Reader *r = &x->r;
  Span frame;
  READ(take(r,JOURNAL_COUNTS,&frame));
  NEED(frame.n==x->used && !memcmp(frame.p,x->lines,frame.n),COUNTS);
  if (x->used && !r->sites.count.n) r->sites.count = frame;
  if (final) NEED(same(frame,r->book),FILE_BYTES);
  return GOOD;
}

static Verdict public_requests(PublicRead *x, unsigned i) {
  Reader *r = &x->r;
  if (!i) {
    Span scan = r->rest;
    NEED(scan.n>=12,FRAME);
    x->first_method = scan.p+12;
    for (unsigned j=0;j<2;++j) {
      NEED(scan.n>=12 && read_be(scan.p+8)<=scan.n-12,FRAME);
      size_t n = 12+(size_t)read_be(scan.p+8);
      scan.p += n;
      scan.n -= n;
    }
    NEED(scan.n>12,FRAME);
    x->first_status = scan.p+12;
  }
  READ(control_request(r,i));
  return three_rows(x,"legacy","control");
}

static Verdict public_start(PublicRead *x) {
  READ(public_requests(x,0));
  READ(public_requests(x,1));
  if (x->which!=ORDINARY) {
    READ(delivered(&x->r));
    READ(delivered(&x->r));
  }
  return public_book(x,0);
}
