static Verdict advertisement(Playback *w) {
  static const char prefix[] = "barterd: serve 127.0.0.1 ";
  unsigned port = 0;
  Span f;
  READ(take(&w->reader,JOURNAL_BANNER,&f));
  NEED(begins(f,prefix) && f.n >= sizeof prefix+4 && f.n <= sizeof prefix+5 &&
       f.p[sizeof prefix-1] != '0' && f.p[f.n-1] == '\n',CHANNEL);
  for (size_t i = sizeof prefix-1; i+1 < f.n; ++i) {
    NEED(f.p[i] >= '0' && f.p[i] <= '9',CHANNEL);
    port = port*10+(f.p[i]-'0');
  }
  NEED(port >= 1024 && port <= 65535,CHANNEL);
  w->reader.source = port;
  w->banner = f;
  return GOOD;
}

static Verdict replay_reap(Playback *w, unsigned slot, unsigned port) {
  Span f;
  uint32_t pid;
  READ(take(&w->reader,JOURNAL_REAP,&f));
  NEED(slot < 3 && f.n == 16 && read_be(f.p) == slot &&
       read_be(f.p+8) == port && !read_be(f.p+12),REAP);
  pid = read_be(f.p+4);
  NEED(pid && pid <= INT32_MAX && !w->pid[slot],REAP);
  for (unsigned i = 0; i < 3; ++i) NEED(w->pid[i] != pid,REAP);
  w->pid[slot] = pid;
  w->child[slot] = f;
  return GOOD;
}

static Verdict match_append(Reader *r, Span expected, size_t pos, size_t n, Span *raw) {
  READ(take(r,JOURNAL_APPEND,raw));
  NEED(pos <= expected.n && n <= expected.n-pos && n == raw->n &&
       !memcmp(raw->p,expected.p+pos,n),FILE_BYTES);
  return GOOD;
}

static Verdict replay_read(Playback *w, const ReplayInput *in, const Copies *copies) {
  Reader *r = &w->reader;
  Sequence branch = in->branch;
  Span f, choice;
  NEED((unsigned)branch < 3,CASE);
  memset(w,0,sizeof *w);
  r->spec = &listing;
  r->rest = in->stream;
  r->book = in->counts;
  choice = branch == AMEND ? copies->amend :
           branch == BAD_HIGH ? copies->high : copies->low;
  READ(take(r,JOURNAL_BRANCH,&f));
  NEED(literal(f,branches[branch]),CASE);
  READ(match_append(r,copies->genesis,0,GENESIS_BYTES,&f));
  READ(advertisement(w));
  READ(peer(r,STUB_READY,0,0,0));
  READ(launch(r));
  NEED(r->source != r->port && r->source != r->peer,CHANNEL);
  READ(replay_count(r,branch,0,0));
  READ(quiet(r));
  READ(control_request(r,0));
  READ(control_request(r,1));
  READ(delivered(r));
  READ(delivered(r));
  READ(replay_count(r,branch,6,0));
  READ(quiet(r));
  for (unsigned stage = 0; stage < 4; ++stage) {
    if (stage == 1)
      READ(match_append(r,choice,GENESIS_BYTES,FOUR_LINES-GENESIS_BYTES,&w->first_update));
    if (stage == 2 && branch == AMEND)
      READ(match_append(r,copies->active,FOUR_LINES,PART,&f));
    if (stage == 3) {
      size_t start = FOUR_LINES+(branch == AMEND ? PART : 0);
      READ(match_append(r,copies->active,start,FIVE_LINES-start,&w->last_update));
    }
    READ(take(r,JOURNAL_PRICE,&f));
    NEED(literal(f,expected_head(branch,stage)->line),PRICE);
    w->observation = f;
    for (unsigned i = 0; i < 3; ++i)
      READ(replay_call(w,branch,stage,(Hop)i));
  }
  READ(control_request(r,2));
  READ(delivered(r));
  READ(replay_count(r,branch,45,0));
  READ(replay_reap(w,2,r->port));
  READ(step(r,WATCH_TERMINAL,0));
  READ(replay_count(r,branch,45,1));
  READ(quiet(r));
  READ(peer(r,STUB_STOP,1,0,0));
  w->close_event = r->rest;
  READ(peer(r,STUB_CLOSED,0,0,0));
  w->close_event.p += 12;
  w->close_event.n = sizeof(StubMessage);
  READ(replay_reap(w,1,r->peer));
  READ(replay_reap(w,0,r->source));
  NEED(!r->rest.n && r->ordinal == (branch == AMEND ? 179u : 169u),FRAME);
  NEED(in->actual.n == FIVE_LINES &&
       !memcmp(in->actual.p,choice.p,FOUR_LINES) &&
       !memcmp(in->actual.p+FOUR_LINES,copies->active.p+FOUR_LINES,
               FIVE_LINES-FOUR_LINES),FILE_BYTES);
  NEED(r->totals.prices == 12 && r->totals.rows == 45 &&
       w->offers == (branch == AMEND ? 12u : 3u) &&
       w->unavailable == (branch == AMEND ? 0u : 9u),TOTAL);
  return GOOD;
}
