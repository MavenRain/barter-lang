/* Change only a bounded, accepted frame in memory. Check the specific
   failure category, restore it and repeat the complete comparison. */
static int caught(Trial *t, const Scenario *s, Verdict want) {
  Inspection other;
  if (inspect_attempt(&other,t,s) != want) return 0;
  ++t->rejected;
  return 1;
}

static int flip_at(Trial *t, const Scenario *s, Span f, size_t i, Verdict want) {
  int ok;
  if (i >= f.n) return 0;
  f.p[i] ^= 1;
  ok = caught(t,s,want);
  f.p[i] ^= 1;
  return ok;
}

static int disclose(Trial *t, const Scenario *s, Span f, const void *p, size_t n,
                    Verdict want) {
  unsigned char original[64], *dst;
  int ok;
  if (!n || n > sizeof original || f.n < n) return 0;
  dst = f.p+f.n-n;
  memcpy(original,dst,n);
  memcpy(dst,p,n);
  ok = caught(t,s,want);
  memcpy(dst,original,n);
  return ok;
}

static int exercise(Trial *t, const Inspection *x) {
  Inspection restored;
  const Scenario *s = x->s;
  Targets a = x->r.sites;
  size_t totals = offsetof(StubMessage,totals);
  size_t n = sizeof secret_text-1;
  int ok;
  if (!t->frames.n || !t->book.n || !flip_at(t,s,t->frames,3,ORDER)) return 0;
  --t->frames.n;
  ok = caught(t,s,FRAME);
  ++t->frames.n;
  if (!ok) return 0;
  --t->book.n;
  ok = caught(t,s,FILE_BYTES);
  ++t->book.n;
  if (!ok || !flip_at(t,s,x->decision,0,COUNTS) ||
      !flip_at(t,s,x->raw_price,6,PRICE) ||
      !flip_at(t,s,a.price,offsetof(WatchEvent,value),PRICE) ||
      !flip_at(t,s,a.child,15,REAP) ||
      !flip_at(t,s,x->last,totals+offsetof(StubTotals,submissions),TOTAL) ||
      !flip_at(t,s,x->last,totals+offsetof(StubTotals,consumed),TOTAL) ||
      !flip_at(t,s,x->last,totals+offsetof(StubTotals,verifies),TOTAL) ||
      !flip_at(t,s,x->reply,0,ANSWER_BYTES) ||
      !disclose(t,s,a.count,secret_text,n,MARKER) ||
      !disclose(t,s,x->reply,secret_text,n,MARKER) ||
      !disclose(t,s,x->reply,a.session.p,a.session.n,SESSION) ||
      !disclose(t,s,a.count,a.session.p,a.session.n,SESSION)) return 0;

  if (verifies(s)) {
    Span image = x->post_image;
    /* For silence, change the big-endian length from zero to one.
       The next frame supplies a byte, so framing succeeds at this site. */
    if (!image.n) {
      if (!image.p || image.p <= t->frames.p || image.p >= t->frames.p+t->frames.n)
        return 0;
      image = (Span){image.p-1,1};
    }
    if (!flip_at(t,s,a.stub,totals+offsetof(StubTotals,accepted),TOTAL) ||
        !flip_at(t,s,a.stub,totals+offsetof(StubTotals,denied),TOTAL) ||
        !flip_at(t,s,a.post,a.post.n-1,BODY) ||
        !disclose(t,s,a.post,"\"arguments\"",11,MARKER) ||
        !disclose(t,s,a.post,a.session.p,a.session.n,SESSION) ||
        !flip_at(t,s,image,image.n-1,BODY)) return 0;
  }
  if (works(s) && (!flip_at(t,s,a.worker,offsetof(WatchEvent,data),WORKER) ||
                   !flip_at(t,s,x->barrier,0,CHANNEL))) return 0;
  return t->rejected == 15u+6u*verifies(s)+2u*works(s) &&
         inspect_attempt(&restored,t,s) == GOOD;
}
