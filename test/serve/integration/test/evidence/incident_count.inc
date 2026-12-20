/* Reconstruct every prefix without consulting the run summary, the
   client count builder or a list of events copied from the service. */
static Verdict position(Examination *x, unsigned rows, int final) {
  static const Entry first[] = {
    {"received","- -"},{"verify","3 1"},{"complete","3 1"},{"submit","4 1"}
  };
  static const Entry declined[] = {
    {"declined","4 1"},{"challenge","5 2"},{"delivered","5 2"}
  };
  static const Entry paid[] = {
    {"confirmed","4 1"},{"delivery-failed","4 1"}
  };
  static const Entry unclear = {"unresolved","4 1"};
  Reader *r = &x->stream;
  Resolution end = x->incident->end;
  unsigned top = end == LOST_DECISION ? 14 : end == REFUSED_TRANSFER ? 19 : 18;
  Span raw, f;
  NEED(rows <= top && (!final || rows == top),COUNTS);
  READ(take(r,JOURNAL_COUNTS,&raw));
  NEED(!has_argument(r,raw) && !has(raw,leakage),MARKER);
  NEED(!has_session(r,raw),SESSION);
  f = raw;
  for (unsigned i = 0; i < rows; ++i) {
    char line[128];
    int n, lifecycle = i < 6 || (end != LOST_DECISION && i >= top-3);
    const Entry *item;
    if (i < 6) item = control+i%3;
    else if (lifecycle) item = control+(i-(top-3));
    else if (i < 9) item = offer+(i-6);
    else if (i < 13) item = first+(i-9);
    else if (end == LOST_DECISION) item = &unclear;
    else if (end == REFUSED_TRANSFER) item = declined+(i-13);
    else item = paid+(i-13);
    n = snprintf(line,sizeof line,"B1 %u %s %s %s %s\n",i+1,
                 lifecycle ? "legacy" : carriers[r->hop],
                 lifecycle ? "none" : "list-base",item->event,item->terms);
    NEED(n > 0 && (size_t)n < sizeof line && begins(f,line),COUNTS);
    if (final && i == 12) ++r->totals.submits;
    if (final && i == 13) {
      x->disposition = (Span){f.p,(size_t)n};
      if (end == PAID_UNDELIVERED) {
        ++r->totals.paid;
        r->totals.cents += (unsigned)f.p[n-2]-'0';
      } else if (end == REFUSED_TRANSFER) ++x->refused;
      else ++x->unclear;
    }
    if (final && end == PAID_UNDELIVERED && i == 14) ++x->failed;
    f.p += n;
    f.n -= (size_t)n;
  }
  NEED(!f.n,COUNTS);
  if (rows == top) NEED(same(r->book,raw),FILE_BYTES);
  if (final) {
    r->totals.rows = rows;
    r->sites.count = raw;
  }
  return GOOD;
}

static Verdict quotation(Reader *r, unsigned index) {
  Span answer;
  NEED(index < 4 && index == r->totals.prices,PRICE);
  READ(take(r,JOURNAL_PRICE,&answer));
  NEED(literal(answer,"price\n"),PRICE);
  READ(take(r,JOURNAL_PRICE,&answer));
  NEED(literal(answer,observations[index]),PRICE);
  ++r->totals.prices;
  r->sites.price = answer;
  return GOOD;
}

static Verdict inspected(Reader *r, unsigned index) {
  WatchEvent event;
  Span raw;
  READ(notice(r,WATCH_PRICE,&event,&raw));
  if (!index) r->source = event.value;
  NEED(index < 4 && index+1 == r->totals.prices &&
       event.value == r->source && event.value >= 1024 && event.value <= 65535 &&
       event.value != r->port && event.value != r->peer &&
       event.bytes == strlen(observations[index]) &&
       !memcmp(event.data,observations[index],event.bytes),PRICE);
  return GOOD;
}
