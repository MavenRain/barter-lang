/* Fixed transcripts derived from the public count vocabulary and the
   three controlled heads. A prefix is a complete record boundary. */
typedef struct { const char *event, *terms; } Entry;
static const Entry control[] = {
  {"received","- -"}, {"control","- -"}, {"delivered","- -"}
};
static const Entry offer[] = {
  {"received","- -"}, {"challenge","3 1"}, {"delivered","3 1"}
};
static const Entry paid_call[] = {
  {"received","- -"}, {"verify","6 1"}, {NULL,"6 1"},
  {"submit","9 1"}, {"confirmed","9 1"}, {"delivered","9 1"}
};
static const Entry free_call[] = {
  {"received","- -"}, {"verify","6 1"}, {"miss","6 1"}, {"delivered","6 1"}
};

static Verdict snapshot(Reader *r, unsigned rows, int final) {
  unsigned total = r->paid ? 18u : 16u;
  Span f, original;
  READ(take(r,JOURNAL_COUNTS,&f));
  NEED(!has_argument(r,f),MARKER);
  NEED(!has_session(r,f),SESSION);
  NEED(rows <= total && (!final || rows == total),COUNTS);
  original = f;
  for (unsigned i = 0; i < rows; ++i) {
    char line[128];
    const Entry *entry;
    int housekeeping = i < 6 || i >= total-3;
    if (housekeeping) entry = control + (i < 6 ? i%3 : i-(total-3));
    else if (i < 9) entry = offer+(i-6);
    else entry = (r->paid ? paid_call : free_call)+(i-9);
    int n = snprintf(line,sizeof line,"B1 %u %s %s %s %s\n",i+1,
                     housekeeping ? "legacy" : carriers[r->hop],
                     housekeeping ? "none" : r->spec->tool,
                     entry->event ? entry->event : r->spec->event,entry->terms);
    NEED(n > 0 && (size_t)n < sizeof line && (size_t)n <= f.n && begins(f,line),COUNTS);
    if (final && entry->event) {
      if (!strcmp(entry->event,"submit")) ++r->totals.submits;
      if (!strcmp(entry->event,"confirmed")) {
        NEED(f.p[n-2] == '1' && r->totals.submits == 1,COUNTS);
        ++r->totals.paid;
        r->totals.cents += f.p[n-2]-'0';
      }
    }
    f.p += n;
    f.n -= (size_t)n;
  }
  NEED(!f.n,COUNTS);
  if (final) {
    NEED(same(r->book,original),FILE_BYTES);
    r->totals.rows = rows;
    r->sites.count = original;
  }
  return GOOD;
}
