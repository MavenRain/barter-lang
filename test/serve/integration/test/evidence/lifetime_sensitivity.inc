static int reject_lifetime(Trial *t, const Fault *fault, Verdict category) {
  Lifetime check;
  if (trace_lifetime(&check,t,fault) != category) return 0;
  ++t->rejected;
  return 1;
}

static int change_lifetime(Trial *t, const Fault *fault, Span site, size_t offset,
                           Verdict category) {
  int ok;
  if (offset >= site.n) return 0;
  site.p[offset] ^= 1;
  ok = reject_lifetime(t,fault,category);
  site.p[offset] ^= 1;
  return ok;
}

static int reveal_lifetime(Trial *t, const Fault *fault, Span dst,
                           const void *data, size_t n, Verdict category) {
  unsigned char copy[64], *end;
  int ok;
  if (!n || n > sizeof copy || n > dst.n) return 0;
  end = dst.p+dst.n-n;
  memcpy(copy,end,n);
  memcpy(end,data,n);
  ok = reject_lifetime(t,fault,category);
  memcpy(end,copy,n);
  return ok;
}

static int lifetime_controls(Trial *t, const Lifetime *x) {
  const Fault *s = x->fault;
  Lifetime copy;
  Targets a = x->r.sites;
  size_t totals = offsetof(StubMessage,totals);
  int ok;
  if (!t->book.n || !t->frames.n || !change_lifetime(t,s,t->frames,3,ORDER)) return 0;
  --t->frames.n;
  ok = reject_lifetime(t,s,FRAME);
  ++t->frames.n;
  if (!ok) return 0;
  --t->book.n;
  ok = reject_lifetime(t,s,FILE_BYTES);
  ++t->book.n;
  if (!ok || !change_lifetime(t,s,x->start,offsetof(WatchEvent,value),WORKER) ||
      !change_lifetime(t,s,a.worker,offsetof(WatchEvent,data),WORKER) ||
      !change_lifetime(t,s,x->worker_status,offsetof(WatchEvent,data),WORKER) ||
      !change_lifetime(t,s,a.child,15,REAP) ||
      !change_lifetime(t,s,a.price,6,PRICE) ||
      !change_lifetime(t,s,a.stub,totals+offsetof(StubTotals,verifies),TOTAL) ||
      !change_lifetime(t,s,x->closed,totals+offsetof(StubTotals,submissions),TOTAL) ||
      !change_lifetime(t,s,x->closed,totals+offsetof(StubTotals,consumed),TOTAL) ||
      !change_lifetime(t,s,a.count,offset_of(a.count,"verify",6),COUNTS) ||
      !change_lifetime(t,s,x->result,0,ANSWER_BYTES) ||
      !change_lifetime(t,s,x->silent,0,CHANNEL) ||
      !change_lifetime(t,s,a.post,0,BODY) ||
      !change_lifetime(t,s,x->primary,x->primary.n-1,BODY) ||
      !reveal_lifetime(t,s,a.post,"\"arguments\"",11,MARKER) ||
      !reveal_lifetime(t,s,a.post,a.session.p,a.session.n,SESSION) ||
      !reveal_lifetime(t,s,a.count,a.session.p,a.session.n,SESSION) ||
      !reveal_lifetime(t,s,x->result,"\"source\"",8,MARKER)) return 0;
  if (stopping(s) && !change_lifetime(t,s,x->stop,0,CHANNEL)) return 0;
  if ((s->reason == COMPETING || s->reason == MATCHED) &&
      !change_lifetime(t,s,x->conflict,0,ANSWER_BYTES)) return 0;
  if (s->reason == MATCHED) {
    size_t other = offset_of(x->foreign,x->other.p,x->other.n);
    size_t own = offset_of(x->match,a.session.p,a.session.n);
    if (!change_lifetime(t,s,x->foreign,other,SESSION) ||
        !change_lifetime(t,s,x->typed,offset_of(x->typed,"\"0\"",3),REQUEST) ||
        !change_lifetime(t,s,x->match,own,SESSION) ||
        !change_lifetime(t,s,x->second,0,REQUEST)) return 0;
  }
  return t->rejected == 20u+stopping(s)+(s->reason == COMPETING)+
                        5u*(s->reason == MATCHED) &&
         trace_lifetime(&copy,t,s) == GOOD;
}
