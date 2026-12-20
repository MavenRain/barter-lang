static Verdict public_group(PublicRead *x) {
  switch (x->which) {
    case HEADER_LIMITS:
    case MIXED_FIELDS: return header_series(x);
    case SEGMENTS: return body_series(x);
    case SESSION_AGE:
    case SESSION_USE:
    case CURRENT:
      READ(no_activity(x));
      return x->which==CURRENT ? modern_controls(x) : legacy_controls(x);
    case PAY_DIRECT:
    case PAY_FIELD:
    case PAY_LEGACY:
    case PAY_CURRENT: return payment_series(x);
    case ORDINARY: return CASE;
    case BODY_STALL:
    case HEADER_STALL: return stalled_request(x);
    case FRAMING: return framing_series(x);
    case CREDIT: return rate_series(x);
    case CAPACITY: return capacity_series(x);
  }
  return CASE;
}

static Verdict public_record(PublicRead *x, const Trial *test, PublicCase which) {
  Reader *r = &x->r;
  NEED((unsigned)which<sizeof public_cases/sizeof *public_cases,CASE);
  const ExpectedPublic *want = &public_cases[which];
  memset(x,0,sizeof *x);
  x->which = which;
  r->rest = test->frames;
  r->book = test->book;
  r->spec = cases+ALL_BASE;
  if (which==ORDINARY) {
    READ(ordinary_service(x));
  } else {
    Span key;
    const char *sep = strchr(want->label,'-');
    int pressure = which>=BODY_STALL;
    READ(take(r,pressure ? JOURNAL_CASE : JOURNAL_BRANCH,&key));
    NEED(sep && literal(key,sep+1),CASE);
    READ(peer(r,STUB_READY,0,0,0));
    READ(launch(r));
    READ(public_book(x,0));
    READ(quiet(r));
    READ(public_start(x));
    READ(quiet(r));
    READ(public_group(x));
    if (pressure) {
      READ(quiet(r));
      READ(gate(r,"price-quiet"));
    }
    READ(public_requests(x,2));
    READ(delivered(r));
    READ(public_book(x,0));
    READ(reaped(r,1,r->port));
    READ(step(r,WATCH_TERMINAL,0));
    READ(public_book(x,1));
    READ(public_stop(x));
  }
  NEED(!r->rest.n,FRAME);
  NEED(r->totals.rows==want->rows && r->totals.prices==want->prices &&
       x->offers==want->offers && x->denied==want->denied,TOTAL);
  return GOOD;
}
