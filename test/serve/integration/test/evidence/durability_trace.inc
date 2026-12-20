static Verdict header_for_case(Audit *a) {
  Reader *r = &a->r;
  const Scenario *s = a->s;
  Span f;
  READ(take(r,JOURNAL_CASE,&f));
  if (delivery_case(s->effect)) {
    NEED(literal(f,s->name),CASE);
  } else if (s->effect == FITS || s->effect == NO_ROOM || s->effect == OWNER_GONE) {
    NEED(literal(f,carriers[r->hop]),CASE);
    READ(take(r,JOURNAL_CASE,&f));
    NEED(literal(f,s->name),CASE);
  } else {
    NEED(f.n == sizeof r->hop && !memcmp(f.p,&r->hop,f.n),CASE);
    READ(take(r,JOURNAL_CASE,&f));
    NEED(f.n == sizeof s->effect && !memcmp(f.p,&s->effect,f.n),CASE);
  }
  return GOOD;
}

static Verdict audit_book(Audit *a, const Trial *t, const Scenario *s) {
  Reader *r = &a->r;
  Condition c = s->effect;
  unsigned paid = (unsigned)submitted_case(c);
  NEED((unsigned)t->hop < 3 && t->example == s->example && eligible(t->hop,c),CASE);
  memset(a,0,sizeof *a);
  a->s = s;
  r->rest = t->frames;
  r->book = t->book;
  r->hop = t->hop;
  a->fixture = cases[s->example];
  if (c == OWNER_GONE) a->fixture.marker = "{\"source\":\"hold\"}";
  if (delivery_case(c)) a->fixture.marker = "{\"source\":\"";
  r->spec = &a->fixture;
  READ(header_for_case(a));
  READ(peer(r,STUB_READY,0,0,0));
  READ(launch(r));
  READ(match_book(a,0));
  READ(quiet(r));
  READ(control_request(r,0));
  READ(control_request(r,1));
  READ(delivered(r));
  READ(delivered(r));
  READ(book_control(a));
  READ(book_control(a));
  READ(match_book(a,0));
  READ(quiet(r));

  READ(offer_request(a,0));
  READ(before_retry(a));
  if (paid) {
    READ(submit_once(a));
    READ(after_confirmation(a));
  } else READ(no_submission(a));
  READ(final_book(a));
  NEED(r->totals.prices == 2u+(c != NO_ROOM && c != OWNER_GONE)+delivery_case(c) &&
       r->totals.verifies == 1 && r->totals.workers == 1 && r->totals.submits == paid &&
       r->totals.consumes == paid && a->confirmations == paid &&
       a->saved+a->restarts == paid && a->sent+a->incomplete == paid &&
       a->incomplete == (unsigned)(c == STALLED) && a->restarts == (unsigned)(c == CONFIRM_FULL) &&
       a->failed == (unsigned)blocked_case(c)+a->restarts,TOTAL);
  return GOOD;
}
