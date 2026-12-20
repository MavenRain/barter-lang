static Verdict ledger_line(Lifetime *x, Hop h, const char *tool, const char *event,
                           const char *terms) {
  Reader *r = &x->r;
  size_t size = sizeof x->record-x->recorded;
  int n;
  NEED((unsigned)h < 3 && r->totals.rows < 40,COUNTS);
  n = snprintf(x->record+x->recorded,size,"B1 %u %s %s %s %s\n",
               r->totals.rows+1,carriers[h],tool,event,terms);
  NEED(n > 0 && n < 128 && (size_t)n < size,COUNTS);
  ++r->totals.rows;
  x->recorded += (size_t)n;
  return GOOD;
}

static int crosses(Lifetime *x, Span raw) {
  return has_session(&x->r,raw) || offset_of(raw,x->other.p,x->other.n) < raw.n;
}

static Verdict proved_prefix(Lifetime *x, int last) {
  Reader *r = &x->r;
  Span f;
  READ(take(r,JOURNAL_COUNTS,&f));
  NEED(!has_argument(r,f) && !has(f,"upstream-private-sentinel"),MARKER);
  NEED(!crosses(x,f),SESSION);
  NEED(f.n == x->recorded && !memcmp(f.p,x->record,f.n),COUNTS);
  if (last) {
    NEED(r->totals.rows == (unsigned)rows_expected(x->fault),TOTAL);
    NEED(same(f,r->book),FILE_BYTES);
    r->sites.count = f;
  }
  return GOOD;
}

static Verdict legacy_done(Lifetime *x, int observe) {
  READ(delivered(&x->r));
  for (unsigned i=0; i<3; ++i)
    READ(ledger_line(x,LEGACY,"none",control[i].event,control[i].terms));
  if (observe) READ(proved_prefix(x,0));
  return GOOD;
}

static Verdict offer_event(Lifetime *x) {
  Reader *r = &x->r;
  Span packet, answer, raw;
  WatchEvent seen;
  READ(tool_request(r,0));
  READ(take(r,JOURNAL_PRICE,&packet));
  NEED(literal(packet,"price\n"),PRICE);
  READ(take(r,JOURNAL_PRICE,&answer));
  NEED(literal(answer,heads[0]),PRICE);
  READ(tool_response(r,0));
  READ(notice(r,WATCH_PRICE,&seen,&raw));
  if (!r->totals.prices) {
    r->source = seen.value;
    r->sites.price = answer;
  }
  NEED(r->source >= 1024 && r->source <= 65535 &&
       r->source != r->port && r->source != r->peer &&
       seen.value == r->source && answer.n == seen.bytes &&
       !memcmp(answer.p,seen.data,answer.n),PRICE);
  ++r->totals.prices;
  READ(delivered(r));
  for (unsigned i=0; i<3; ++i)
    READ(ledger_line(x,r->hop,"fmt",offer[i].event,offer[i].terms));
  READ(proved_prefix(x,0));
  return quiet(r);
}
