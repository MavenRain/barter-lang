/* Every trial starts with an accepted journal. Targets refer to wholly
   parsed frames. Restore even when a control fails. */
typedef struct {
  Span frames, book;
  Hop hop;
  PaidExample example;
  unsigned rejected;
} Trial;

static int refused(Trial *t, Verdict reason) {
  Reader r;
  if (reconcile(&r,t->frames,t->book,t->hop,t->example) != reason) return 0;
  ++t->rejected;
  return 1;
}

static int altered(Trial *t, Span f, size_t at, Verdict reason) {
  int ok;
  if (at >= f.n) return 0;
  f.p[at] ^= 1;
  ok = refused(t,reason);
  f.p[at] ^= 1;
  return ok;
}

static int inserted(Trial *t, Span f, const void *data, size_t n, Verdict reason) {
  unsigned char backup[64];
  int ok;
  if (!n || n > sizeof backup || f.n < n) return 0;
  memcpy(backup,f.p+f.n-n,n);
  memcpy(f.p+f.n-n,data,n);
  ok = refused(t,reason);
  memcpy(f.p+f.n-n,backup,n);
  return ok;
}

static int sensitive(Trial *t, Reader *accepted) {
  Targets s = accepted->sites;
  const char *marker = accepted->spec->marker;
  Reader check;
  unsigned char stream[80] = {'o','k',0};
  Span diagnostic = {stream,3};
  size_t n;
  int ok;
  if (!marker) marker = "\"arguments\"";
  n = strlen(marker);
  if (!t->frames.n || !t->book.n || n > sizeof stream-3) return 0;
  if (!altered(t,t->frames,3,ORDER)) return 0;
  --t->frames.n;
  ok = refused(t,FRAME);
  ++t->frames.n;
  if (!ok) return 0;
  --t->book.n;
  ok = refused(t,FILE_BYTES);
  ++t->book.n;
  if (!ok) return 0;
  if (!altered(t,s.count,offset_of(s.count,"challenge",9),COUNTS) ||
      !altered(t,s.worker,offsetof(WatchEvent,data),WORKER) ||
      !altered(t,s.child,15,REAP) ||
      !altered(t,s.stub,offsetof(StubMessage,totals)+offsetof(StubTotals,consumed),TOTAL) ||
      !altered(t,s.price,6,PRICE) ||
      !inserted(t,s.count,marker,n,MARKER) ||
      !inserted(t,s.post,marker,n,MARKER) ||
      !inserted(t,s.post,s.session.p,s.session.n,SESSION)) return 0;
  if (diagnostics(accepted,diagnostic) != CHANNEL) return 0;
  memcpy(stream+3,marker,n);
  diagnostic.n += n;
  if (diagnostics(accepted,diagnostic) != DIAGNOSTIC_BYTES) return 0;
  ++t->rejected;
  return t->rejected == 12 &&
         reconcile(&check,t->frames,t->book,t->hop,t->example) == GOOD;
}
