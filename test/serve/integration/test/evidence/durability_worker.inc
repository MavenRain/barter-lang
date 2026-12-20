static Verdict owner_lost(Audit *a) {
  Reader *r = &a->r;
  WatchEvent e;
  Span raw;
  uint32_t status;
  READ(notice(r,WATCH_START,&e,&raw));
  NEED(e.value && !e.bytes,WORKER);
  r->worker = e.value;
  READ(step(r,WATCH_PARENT_LOSS,r->worker));
  READ(notice(r,WATCH_REAP,&e,&r->sites.worker));
  NEED(e.value == r->worker && e.bytes == sizeof status,WORKER);
  memcpy(&status,e.data,sizeof status);
  {
    int wait_status = (int)status;
    NEED(WIFSIGNALED(wait_status) && WTERMSIG(wait_status) == SIGKILL,WORKER);
  }
  READ(take(r,JOURNAL_WORKER,&raw));
  NEED(same(raw,r->sites.worker),WORKER);
  ++r->totals.workers;
  return GOOD;
}

static Verdict before_retry(Audit *a) {
  Reader *r = &a->r;
  Condition c = a->s->effect;
  READ(plan(r,1));
  READ(tool_request(r,1));
  READ(price(r,1));
  READ(price_event(r,1));
  READ(heard(r));
  READ(take(r,JOURNAL_GATE,&a->release));
  NEED(literal(a->release,"before-release-silent"),CHANNEL);
  READ(add_count(a,0,"received","- -"));
  READ(add_count(a,0,"verify","6 1"));
  READ(match_book(a,0));
  READ(unpause(a));
  if (c == OWNER_GONE) READ(owner_lost(a));
  else READ(worker(r));
  if (c == FITS || c == NO_ROOM) READ(step(r,WATCH_ROOM,c == FITS));
  if (c == OWNER_GONE || c == NO_ROOM) return GOOD;
  READ(add_count(a,0,"complete","6 1"));
  if (c != FITS) READ(gate(r,"before-release-silent"));
  if (submitted_case(c)) READ(plan(r,2));
  READ(price(r,2));
  READ(price_event(r,2));
  return GOOD;
}

static Verdict full_destination(Audit *a, const char *event) {
  WatchEvent e;
  READ(notice(&a->r,WATCH_COUNT_FAULT,&e,&a->boundary));
  NEED(e.value == ENOSPC && e.bytes == strlen(event) &&
       !memcmp(e.data,event,e.bytes),WATCH);
  return GOOD;
}

static Verdict no_submission(Audit *a) {
  Reader *r = &a->r;
  Condition c = a->s->effect;
  int internal = c == NO_ROOM || c == OWNER_GONE;
  int direct = r->hop == DIRECT;
  const char *http = !direct ? "HTTP/1.1 200 OK\r\n" :
                     internal ? "HTTP/1.1 500 Internal Server Error\r\n" :
                                "HTTP/1.1 503 Service Unavailable\r\n";
  const char *msg = internal ? "Internal error" :
                    c == TOO_LATE ? "Payment expired" : "Service unavailable";
  Span f;
  if (c == TOO_LATE) READ(step(r,WATCH_CLOCK_EXPIRED,1));
  if (c == SUBMIT_FULL) READ(full_destination(a,"submit"));
  READ(take(r,JOURNAL_RESPONSE,&f));
  NEED(!has_argument(r,f) && !has(f,"upstream-private-sentinel"),MARKER);
  NEED(!has_session(r,f),SESSION);
  NEED(begins(f,http) && has(f,msg) && !memchr(f.p,0,f.n) &&
       !has(f,"PAYMENT-RESPONSE: ") && !has(f,"\"x402/payment-response\":") &&
       !has(f,"PAYMENT-REQUIRED: ") && !has(f,"\"isError\":false"),ANSWER_BYTES);
  size_t end = offset_of(f,"\r\n\r\n",4);
  NEED(end < f.n && f.n-end > 4 &&
       expected_entity(a,(Span){f.p+end+4,f.n-end-4},0),ANSWER_BYTES);
  a->image = f;
  READ(delivered(r));
  if (c != SUBMIT_FULL) {
    const char *at = internal ? "6 1" : "9 1";
    READ(add_count(a,0,"unavailable",at));
    READ(add_count(a,0,"delivered",at));
  }
  if (internal) {
    READ(quiet(r));
    READ(gate(r,"price-quiet"));
  }
  if (!blocked_case(c)) READ(match_book(a,0));
  return GOOD;
}
