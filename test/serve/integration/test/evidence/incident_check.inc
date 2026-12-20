/* Mutate one accepted span at a time. No test data is written to disk.
   The final replay of the restored bytes must succeed independently. */
static int fault(Trial *t, const Incident *s, Verdict want) {
  Examination x;
  if (inspect_incident(&x,t,s) != want) return 0;
  ++t->rejected;
  return 1;
}

static int difference(Trial *t, const Incident *s, Span raw, size_t at, Verdict want) {
  int ok;
  if (at >= raw.n) return 0;
  raw.p[at] ^= 1;
  ok = fault(t,s,want);
  raw.p[at] ^= 1;
  return ok;
}

static int expose(Trial *t, const Incident *s, Span raw, const void *p, size_t n,
                  Verdict want) {
  unsigned char copy[64], *last;
  int ok;
  if (!n || n > sizeof copy || raw.n < n) return 0;
  last = raw.p+raw.n-n;
  memcpy(copy,last,n);
  memcpy(last,p,n);
  ok = fault(t,s,want);
  memcpy(last,copy,n);
  return ok;
}

static int controls_hold(Trial *t, const Examination *x) {
  const Incident *s = x->incident;
  const Reader *r = &x->stream;
  Targets a = r->sites;
  size_t totals = offsetof(StubMessage,totals);
  Examination restored;
  int ok;
  if (!t->frames.n || !t->book.n || !difference(t,s,t->frames,3,ORDER)) return 0;
  --t->frames.n;
  ok = fault(t,s,FRAME);
  ++t->frames.n;
  if (!ok) return 0;
  --t->book.n;
  ok = fault(t,s,FILE_BYTES);
  ++t->book.n;
  if (!ok || !difference(t,s,x->disposition,0,COUNTS) ||
      !difference(t,s,a.stub,totals+offsetof(StubTotals,consumed),TOTAL) ||
      !difference(t,s,a.stub,totals+offsetof(StubTotals,submissions),TOTAL) ||
      !difference(t,s,a.worker,offsetof(WatchEvent,data),WORKER) ||
      !difference(t,s,a.child,15,REAP) || !difference(t,s,a.price,6,PRICE) ||
      !difference(t,s,x->request,offsetof(StubMessage,action),PEER) ||
      !difference(t,s,x->durable,offsetof(WatchEvent,value),WATCH) ||
      !difference(t,s,x->barrier,0,CHANNEL) ||
      !difference(t,s,a.post,a.post.n-1,BODY) ||
      !expose(t,s,a.post,leakage,sizeof leakage-1,MARKER) ||
      !expose(t,s,a.post,a.session.p,a.session.n,SESSION) ||
      !expose(t,s,a.count,leakage,sizeof leakage-1,MARKER)) return 0;
  if (s->end == LOST_DECISION)
    ok = expose(t,s,x->diagnose,"\"arguments\"",11,DIAGNOSTIC_BYTES);
  else if (s->end == REFUSED_TRANSFER)
    ok = expose(t,s,x->result,leakage,sizeof leakage-1,MARKER);
  else
    ok = difference(t,s,a.count,offset_of(a.count,"delivery-failed",15),COUNTS);
  return ok && t->rejected == 17 && inspect_incident(&restored,t,s) == GOOD;
}

typedef struct {
  Totals flow;
  unsigned examined, decisions, refused, unclear, failed, controls;
  unsigned wire_controls;
} Summary;

static int read_incident(int dir, Hop h, const Incident *s, Summary *sum) {
  Trial t = {{NULL,0},{NULL,0},h,ALL_BASE,0};
  Examination x;
  Totals *a = &x.stream.totals;
  char bin[48], counts[48];
  int i = snprintf(bin,sizeof bin,"%s.bin",s->name);
  int j = snprintf(counts,sizeof counts,"%s.counts",s->name);
  if (i <= 0 || j <= 0 || (size_t)i >= sizeof bin || (size_t)j >= sizeof counts ||
      !fetch(dir,&t,bin,&t.frames,journal,sizeof journal) ||
      !fetch(dir,&t,counts,&t.book,logbytes,sizeof logbytes) ||
      inspect_incident(&x,&t,s) != GOOD || !controls_hold(&t,&x) ||
      !frames_exact(&x,&t,&sum->wire_controls)) return 0;
  ++sum->examined;
  sum->flow.rows += a->rows;
  sum->flow.prices += a->prices;
  sum->flow.verifies += a->verifies;
  sum->flow.workers += a->workers;
  sum->flow.submits += a->submits;
  sum->flow.consumes += a->consumes;
  sum->flow.paid += a->paid;
  sum->flow.cents += a->cents;
  sum->decisions += x.decisions;
  sum->unclear += x.unclear;
  sum->refused += x.refused;
  sum->failed += x.failed;
  sum->controls += t.rejected;
  return 1;
}

int main(int argc, char **argv) {
  Summary sum = {0};
  Totals *a = &sum.flow;
  struct stat st;
  int dir, ok;
  (void)argv;
  if (argc != 1 || sizeof incidents/sizeof *incidents != 19) return 2;
  dir = open("../proof",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
  if (dir < 0) return 1;
  ok = !fstat(dir,&st) && S_ISDIR(st.st_mode) && st.st_uid == geteuid() &&
       (st.st_mode & 07777) == 0700;
  for (unsigned h = 0; h < 3 && ok; ++h) {
    unsigned k = h+1;
    for (unsigned i = 0; i < 19 && ok; ++i)
      ok = read_incident(dir,(Hop)h,&incidents[i],&sum);
    ok = ok && sum.examined == 19*k && a->rows == 280*k && a->prices == 59*k &&
         a->verifies == 19*k && a->workers == 19*k && a->submits == 19*k &&
         sum.decisions == 18*k && a->consumes == 16*k && sum.unclear == 16*k &&
         sum.refused == 2*k && a->paid == k && a->cents == k &&
         sum.failed == k && sum.controls == 323*k && sum.wire_controls == 57*k;
  }
  if (close(dir) || !ok) return 1;
  return printf("outcomes %u rows %u prices %u verifies %u workers %u submits %u "
                "decisions %u consumes %u unresolved %u declined %u paid %u "
                "cents %u failed-deliveries %u controls %u\n",sum.examined,
                a->rows,a->prices,a->verifies,a->workers,a->submits,sum.decisions,
                a->consumes,sum.unclear,sum.refused,a->paid,a->cents,sum.failed,
                sum.controls) > 0 && !fflush(stdout) ? 0 : 1;
}
