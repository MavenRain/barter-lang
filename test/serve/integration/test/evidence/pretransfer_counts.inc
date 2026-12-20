static int append_expected(Inspection *x, const char *event, const char *terms) {
  if (!terms || x->n == sizeof x->expected/sizeof *x->expected) return 0;
  x->expected[x->n++] = (Entry){event,terms};
  return 1;
}

static Verdict predict(Inspection *x) {
  const Scenario *s = x->s;
  const char *old = x->before->terms;
  const char *last = old;
  for (unsigned i=0; i<6; ++i) x->expected[x->n++] = control[i%3];
  NEED(append_expected(x,"received","- -") &&
       append_expected(x,"challenge",old) && append_expected(x,"delivered",old) &&
       append_expected(x,"received","- -"),COUNTS);
  if (verifies(s)) NEED(append_expected(x,"verify",old),COUNTS);
  if (works(s)) NEED(append_expected(x,x->r.spec->event,old),COUNTS);
  if (x->replacement) {
    last = x->replacement->terms;
    if (s->outcome == DENIED) NEED(append_expected(x,"verify-denied",old),COUNTS);
    else NEED(append_expected(x,"reprice",last),COUNTS);
    NEED(append_expected(x,"challenge",last),COUNTS);
  } else {
    if (s->outcome == FIRST_MISSING) last = "- -";
    NEED(append_expected(x,"unavailable",last),COUNTS);
  }
  NEED(append_expected(x,"delivered",last),COUNTS);
  for (unsigned i=0; i<3; ++i)
    NEED(append_expected(x,control[i].event,control[i].terms),COUNTS);
  return GOOD;
}

static Verdict compare_counts(Inspection *x, unsigned rows, int last) {
  Reader *r = &x->r;
  Span f, original;
  NEED(rows <= x->n && (!last || rows == x->n),COUNTS);
  READ(take(r,JOURNAL_COUNTS,&original));
  NEED(!has_argument(r,original) && !has(original,secret_text),MARKER);
  NEED(!has_session(r,original),SESSION);
  f = original;
  for (unsigned i=0; i<rows; ++i) {
    char line[128];
    int admin = i < 6 || i >= x->n-3;
    const Entry *item = x->expected+i;
    int n = snprintf(line,sizeof line,"B1 %u %s %s %s %s\n",i+1,
                     admin ? "legacy" : carriers[r->hop],
                     admin ? "none" : r->spec->tool,item->event,item->terms);
    NEED(n > 0 && (size_t)n < sizeof line && begins(f,line),COUNTS);
    if (last && i == x->n-5) x->decision = (Span){f.p,(size_t)n};
    f.p += n;
    f.n -= (size_t)n;
  }
  NEED(!f.n,COUNTS);
  if (rows == x->n) NEED(same(r->book,original),FILE_BYTES);
  if (last) {
    r->totals.rows = rows;
    r->sites.count = original;
  }
  return GOOD;
}
