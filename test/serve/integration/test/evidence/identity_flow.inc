static Verdict start_record(Comparison *x) {
  Reader *r = &x->r;
  Span f;
  READ(take(r,JOURNAL_CASE,&f));
  if (x->record->kind == CONTEST) {
    NEED(f.n == sizeof r->hop && !memcmp(f.p,&r->hop,f.n),CASE);
    READ(take(r,JOURNAL_CASE,&f));
    NEED(f.n == sizeof x->record->next && !memcmp(f.p,&x->record->next,f.n),CASE);
  } else {
    NEED(literal(f,x->record->suffix),CASE);
    READ(take(r,JOURNAL_CASE,&f));
    NEED(f.n == sizeof r->hop && !memcmp(f.p,&r->hop,f.n),CASE);
  }
  READ(peer(r,STUB_READY,0,0,0));
  READ(launch(r));
  READ(check_rows(x,0));
  READ(quiet(r));
  READ(control_request(r,0));
  READ(control_request(r,1));
  READ(delivered(r));
  READ(delivered(r));
  READ(control_rows(x));
  READ(control_rows(x));
  READ(check_rows(x,0));
  READ(quiet(r));
  return offered(x,0);
}

static Verdict finish_record(Comparison *x) {
  Reader *r = &x->r;
  if (x->record->kind != CONTEST) READ(gate(r,"price-quiet"));
  READ(control_request(r,2));
  READ(delivered(r));
  READ(control_rows(x));
  READ(check_rows(x,0));
  READ(reaped(r,1,r->port));
  READ(step(r,WATCH_TERMINAL,0));
  READ(check_rows(x,1));
  if (x->record->kind == CONTEST) {
    READ(second_quiet(x));
    READ(account_two(x,STUB_STOP,1,1));
    READ(account_two(x,STUB_CLOSED,0,1));
  } else {
    READ(quiet(r));
    READ(peer(r,STUB_STOP,1,0,0));
    READ(peer(r,STUB_CLOSED,0,2,2));
  }
  READ(reaped(r,0,r->peer));
  READ(gate(r,"price-quiet"));
  NEED(!r->rest.n,FRAME);
  return GOOD;
}

static Verdict compare_identity(Comparison *x, const Trial *trial, const Record *rec) {
  Reader *r = &x->r;
  int pair = rec->kind == CONTEST;
  NEED(trial->example == ALL_BASE && (unsigned)trial->hop < 3 &&
       (unsigned)rec->next < 3 && rec->next != trial->hop,CASE);
  memset(x,0,sizeof *x);
  x->record = rec;
  r->spec = cases+ALL_BASE;
  r->rest = trial->frames;
  r->book = trial->book;
  r->hop = trial->hop;
  READ(start_record(x));
  READ(verify_first(x));
  READ(settle_first(x));
  if (rec->kind == NEW_HEAD) READ(offered(x,1));
  else {
    READ(retained_request(x,1));
    if (pair) {
      READ(retained_request(x,0));
      READ(different_identity(x));
    }
  }
  READ(finish_record(x));
  NEED(r->totals.verifies == 1 && r->totals.workers == 1 &&
       r->totals.consumes == 1 && r->totals.prices == (pair ? 7u : 4u) &&
       x->rivals == (pair ? 2u : 0u) && x->second_check == (unsigned)pair &&
       x->later_offer == (unsigned)(rec->kind == NEW_HEAD) &&
       x->duplicates == (pair ? 2u : (unsigned)(rec->kind == OTHER_HOP)),TOTAL);
  return GOOD;
}
