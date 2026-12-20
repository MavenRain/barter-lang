/* Two session controls, twelve unpaid calls and a final DELETE. Every
   snapshot is a fresh comparison from ordinal one, including both full
   views bracketing service shutdown. */
static Verdict replay_count(Reader *r, Sequence branch, unsigned rows, int complete) {
  Span raw, f;
  READ(take(r,JOURNAL_COUNTS,&raw));
  NEED(rows <= 45 && (!complete || rows == 45),COUNTS);
  NEED(!has_argument(r,raw),MARKER);
  NEED(!has_session(r,raw),SESSION);
  f = raw;
  for (unsigned i = 0; i < rows; ++i) {
    unsigned call = i/3, item = i%3;
    int housekeeping = call < 2 || call == 14;
    const char *via = "legacy", *tool = "none";
    const char *event = control[item].event, *terms = "- -";
    char line[96];
    int n;
    if (!housekeeping) {
      const Head *price_row = expected_head(branch,(call-2)/3);
      via = carriers[(call-2)%3];
      tool = "list-base";
      if (item == 1) event = price_row->cents ? "challenge" : "unavailable";
      if (item) terms = price_row->terms;
    }
    n = snprintf(line,sizeof line,"B1 %u %s %s %s %s\n",
                 i+1,via,tool,event,terms);
    NEED(n > 0 && (size_t)n < sizeof line && begins(f,line),COUNTS);
    f.p += n;
    f.n -= (size_t)n;
  }
  NEED(!f.n,COUNTS);
  if (complete) {
    NEED(same(raw,r->book),FILE_BYTES);
    r->sites.count = raw;
    r->totals.rows = rows;
  }
  return GOOD;
}
