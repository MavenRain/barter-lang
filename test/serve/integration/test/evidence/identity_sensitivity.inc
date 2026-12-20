static int comparison_reject(Trial *t, const Record *rec, Verdict why) {
  Comparison changed;
  if (compare_identity(&changed,t,rec) != why) return 0;
  ++t->rejected;
  return 1;
}

static int invert_site(Trial *t, const Record *rec, Span f, size_t offset, Verdict why) {
  int ok;
  if (offset >= f.n) return 0;
  f.p[offset] ^= 1;
  ok = comparison_reject(t,rec,why);
  f.p[offset] ^= 1;
  return ok;
}

static int crossover(Trial *t, const Record *rec, Span f, Span insert, Verdict why) {
  unsigned char saved[64], *last;
  int ok;
  if (!insert.n || insert.n > sizeof saved || insert.n > f.n) return 0;
  last = f.p+f.n-insert.n;
  memcpy(saved,last,insert.n);
  memcpy(last,insert.p,insert.n);
  ok = comparison_reject(t,rec,why);
  memcpy(last,saved,insert.n);
  return ok;
}

static int changes_detected(Trial *t, const Comparison *x) {
  Comparison restored;
  const Record *rec = x->record;
  size_t totals = offsetof(StubMessage,totals);
  Targets s = x->r.sites;
  unsigned extra;
  unsigned char args[] = "\"arguments\"";
  int ok;
  if (!t->frames.n || !t->book.n || !invert_site(t,rec,t->frames,3,ORDER)) return 0;
  --t->frames.n;
  ok = comparison_reject(t,rec,FRAME);
  ++t->frames.n;
  if (!ok) return 0;
  --t->book.n;
  ok = comparison_reject(t,rec,FILE_BYTES);
  ++t->book.n;
  if (!ok || !invert_site(t,rec,s.count,offset_of(s.count,"submit",6),COUNTS) ||
      !invert_site(t,rec,s.count,offset_of(s.count,"confirmed",9),COUNTS) ||
      !invert_site(t,rec,s.worker,offsetof(WatchEvent,value),WORKER) ||
      !invert_site(t,rec,s.child,15,REAP) ||
      !invert_site(t,rec,s.price,6,PRICE) ||
      !invert_site(t,rec,x->durable,offsetof(WatchEvent,value),WATCH) ||
      !invert_site(t,rec,x->consumed,totals+offsetof(StubTotals,consumed),TOTAL) ||
      !invert_site(t,rec,s.stub,totals+offsetof(StubTotals,submissions),TOTAL) ||
      !invert_site(t,rec,x->release,0,CHANNEL) ||
      !invert_site(t,rec,x->raw_input,0,BODY) ||
      !invert_site(t,rec,x->primary,0,BODY) ||
      !invert_site(t,rec,x->receipt,0,BODY) ||
      !invert_site(t,rec,x->result,0,ANSWER_BYTES) ||
      !crossover(t,rec,s.post,s.session,SESSION) ||
      !crossover(t,rec,s.post,(Span){args,sizeof args-1},MARKER)) return 0;
  if (rec->kind == NEW_HEAD) {
    size_t at = offset_of(x->decision,"\"amount\":\"20000\"",16);
    if (!invert_site(t,rec,x->higher,6,PRICE) || !invert_site(t,rec,x->decision,at,PRICE))
      return 0;
    extra = 2;
  } else {
    if (!invert_site(t,rec,x->retained,0,BODY)) return 0;
    extra = 1;
    if (rec->kind == CONTEST) {
      if (!invert_site(t,rec,x->pending,0,BODY) ||
          !invert_site(t,rec,x->handoff,0,BODY) ||
          !invert_site(t,rec,x->alternate,0,BODY) ||
          !invert_site(t,rec,x->distinct,0,BODY) ||
          !invert_site(t,rec,x->denied,totals+offsetof(StubTotals,denied),TOTAL) ||
          !invert_site(t,rec,x->decision,0,ANSWER_BYTES)) return 0;
      extra += 6;
    }
  }
  return t->rejected == 18+extra && compare_identity(&restored,t,rec) == GOOD;
}
