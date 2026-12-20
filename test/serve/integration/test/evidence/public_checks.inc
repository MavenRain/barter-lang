/* Test one observed byte or boundary at a time and require the exact
   failure class. Only the private in-memory copy is ever changed. */
static int public_rejects(Trial *t, PublicCase which, Verdict reason) {
  PublicRead check;
  if (public_record(&check,t,which)!=reason) return 0;
  ++t->rejected;
  return 1;
}

static int public_flip(Trial *t, PublicCase which, unsigned char *byte,
                       unsigned char mask, Verdict expected) {
  if (!byte || !mask) return 0;
  *byte ^= mask;
  int ok = public_rejects(t,which,expected);
  *byte ^= mask;
  return ok;
}

static int public_controls(Trial *t, PublicRead *x) {
  Targets s = x->r.sites;
  PublicCase k = x->which;
  PublicRead check;
  if (!t->book.n || t->frames.n<12 || t->frames.n>=sizeof journal ||
      !s.count.n || s.session.n!=32 || s.child.n!=16) return 0;
  --t->frames.n;
  int ok = public_rejects(t,k,FRAME);
  ++t->frames.n;
  if (!ok) return 0;
  unsigned char save = t->frames.p[t->frames.n];
  t->frames.p[t->frames.n++] = 0;
  ok = public_rejects(t,k,FRAME);
  t->frames.p[--t->frames.n] = save;
  if (!ok || !public_flip(t,k,t->frames.p+3,1,ORDER) ||
      !public_flip(t,k,x->first_method,1,REQUEST) ||
      !public_flip(t,k,x->first_status,1,ANSWER_BYTES) ||
      !public_flip(t,k,s.session.p,*s.session.p,SESSION) ||
      !public_flip(t,k,s.count.p,1,COUNTS) ||
      !public_flip(t,k,t->book.p+t->book.n-1,1,FILE_BYTES) ||
      !public_flip(t,k,s.child.p+15,1,REAP) ||
      !public_flip(t,k,x->diagnostic,1,k==ORDINARY ? DIAGNOSTIC_BYTES : TOTAL)) return 0;
  if (x->r.totals.prices && !public_flip(t,k,s.price.p,1,PRICE)) return 0;
  if (x->denied && (!public_flip(t,k,s.post.p,1,BODY) ||
                    !public_flip(t,k,x->denial,1,BODY))) return 0;
  if (k==CREDIT && !public_flip(t,k,x->special,1,WATCH)) return 0;
  if (k==SEGMENTS && !public_flip(t,k,x->special,1,REQUEST)) return 0;
  return t->rejected==public_cases[k].controls && public_record(&check,t,k)==GOOD;
}
