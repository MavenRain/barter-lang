static int rejected_book(Trial *t, const Scenario *s, Verdict why) {
  Audit rerun;
  if (audit_book(&rerun,t,s) != why) return 0;
  ++t->rejected;
  return 1;
}

static int altered_byte(Trial *t, const Scenario *s, Span f, size_t i, Verdict why) {
  int ok;
  if (i >= f.n) return 0;
  f.p[i] ^= 1;
  ok = rejected_book(t,s,why);
  f.p[i] ^= 1;
  return ok;
}

static int altered_text(Trial *t, const Scenario *s, Span f, const void *p, size_t n,
                        Verdict why) {
  unsigned char bytes[64], *place;
  int ok;
  if (!n || n > sizeof bytes || f.n < n) return 0;
  place = f.p+f.n-n;
  memcpy(bytes,place,n);
  memcpy(place,p,n);
  ok = rejected_book(t,s,why);
  memcpy(place,bytes,n);
  return ok;
}

static int altered_proof(Trial *t, const Audit *a) {
  const char *label = a->r.hop == DIRECT ? "\r\nPAYMENT-RESPONSE: " : "\"x402/payment-response\":";
  size_t at = offset_of(a->image,label,strlen(label));
  return at < a->image.n &&
         altered_byte(t,a->s,a->image,at+strlen(label),ANSWER_BYTES);
}

static int negative_books(Trial *t, const Audit *a) {
  Audit restored;
  Targets p = a->r.sites;
  const Scenario *s = a->s;
  size_t totals = offsetof(StubMessage,totals);
  int ok;
  if (!t->frames.n || !t->book.n || !altered_byte(t,s,t->frames,3,ORDER)) return 0;
  --t->frames.n;
  ok = rejected_book(t,s,FRAME);
  ++t->frames.n;
  if (!ok) return 0;
  --t->book.n;
  ok = rejected_book(t,s,FILE_BYTES);
  ++t->book.n;
  if (!ok || !altered_byte(t,s,p.price,6,PRICE) ||
      !altered_byte(t,s,a->verified,a->verified.n-1,BODY) ||
      !altered_byte(t,s,p.worker,offsetof(WatchEvent,value),WORKER) ||
      !altered_byte(t,s,p.child,15,REAP) ||
      !altered_byte(t,s,p.stub,totals+offsetof(StubTotals,verifies),TOTAL) ||
      !altered_byte(t,s,p.stub,totals+offsetof(StubTotals,consumed),TOTAL) ||
      !altered_byte(t,s,p.stub,totals+offsetof(StubTotals,submissions),TOTAL) ||
      !altered_byte(t,s,p.post,0,BODY) ||
      !altered_byte(t,s,a->release,0,CHANNEL) ||
      !altered_byte(t,s,p.count,offset_of(p.count,"verify",6),COUNTS) ||
      !altered_byte(t,s,a->image,0,ANSWER_BYTES) ||
      !altered_text(t,s,p.post,"\"arguments\"",11,MARKER) ||
      !altered_text(t,s,a->image,p.session.p,p.session.n,SESSION) ||
      !altered_text(t,s,p.count,"\"source\"",8,MARKER)) return 0;
  if (submitted_case(s->effect) &&
      (!altered_byte(t,s,a->work,offsetof(WatchEvent,value),WATCH) ||
       !altered_byte(t,s,a->consumer,totals+offsetof(StubTotals,consumed),TOTAL) ||
       !altered_byte(t,s,a->submitted,1,COUNTS) ||
       !altered_byte(t,s,a->settlement,a->settlement.n-1,BODY) ||
       !altered_proof(t,a))) return 0;
  if (a->saved && !altered_byte(t,s,a->disposition,1,COUNTS)) return 0;
  if (a->boundary.n && !altered_byte(t,s,a->boundary,offsetof(WatchEvent,value),WATCH)) return 0;
  if (a->failed && !altered_byte(t,s,a->diagnostic,0,DIAGNOSTIC_BYTES)) return 0;
  if (a->restarts && !altered_byte(t,s,a->second,0,DIAGNOSTIC_BYTES)) return 0;
  if (s->effect == CANCEL_PENDING && !altered_byte(t,s,a->control,0,REQUEST)) return 0;
  return t->rejected == 17u+5u*a->confirmations+a->saved+(a->boundary.n != 0)+
                        a->failed+(s->effect == CANCEL_PENDING) &&
         audit_book(&restored,t,s) == GOOD;
}

/* Additional exact-entity controls retain the existing 497 results.
   Change a character in the selected data, keeping all lengths fixed. */
static int body_controls(const Trial *trial, const Audit *a, unsigned *objects, unsigned *texts) {
  Trial t = *trial;
  Audit restored;
  Condition c = a->s->effect;
  const char *token;
  int copy;
  if (delivery_case(c)) return 1;
  if (c == NO_ROOM || c == OWNER_GONE)
    token = t.hop == DIRECT ? "internal" : "32603";
  else if (c == TOO_LATE) token = "payment_expired";
  else if (c == SUBMIT_FULL) token = "unavailable";
  else if (c == FITS) token = "Use open";
  else token = "Amount";
  t.rejected = 0;
  if (!altered_byte(&t,a->s,a->payload,offset_of(a->payload,token,strlen(token)),ANSWER_BYTES))
    return 0;
  ++*objects;
  copy = t.hop != DIRECT && c != NO_ROOM && c != OWNER_GONE;
  if ((a->repeated.n != 0) != copy) return 0;
  if (copy) {
    if (!altered_byte(&t,a->s,a->repeated,offset_of(a->repeated,token,strlen(token)),ANSWER_BYTES))
      return 0;
    ++*texts;
  }
  return t.rejected == 1u+copy && audit_book(&restored,&t,a->s) == GOOD;
}
