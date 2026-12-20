static Verdict append_event(Comparison *x, Hop h, const char *tool, const char *event,
                            const char *terms) {
  size_t space = sizeof x->book-x->length;
  int n;
  NEED((unsigned)h < 3 && x->r.totals.rows < 35,COUNTS);
  n = snprintf(x->book+x->length,space,"B1 %u %s %s %s %s\n",
               x->r.totals.rows+1,carriers[h],tool,event,terms);
  NEED(n > 0 && (size_t)n < space && n < 128,COUNTS);
  x->length += (size_t)n;
  ++x->r.totals.rows;
  return GOOD;
}

static Verdict control_rows(Comparison *x) {
  for (unsigned i=0; i<3; ++i)
    READ(append_event(x,LEGACY,"none",control[i].event,control[i].terms));
  return GOOD;
}

static Verdict main_row(Comparison *x, const char *what, const char *terms) {
  return append_event(x,x->r.hop,"list-base",what,terms);
}

static Verdict rival_row(Comparison *x, const char *what, const char *terms) {
  return append_event(x,x->record->next,"list-base",what,terms);
}

static Verdict check_rows(Comparison *x, int last) {
  Reader *r = &x->r;
  Span f;
  READ(take(r,JOURNAL_COUNTS,&f));
  NEED(!has_argument(r,f) && !has(f,"\"signature\"") && !has(f,"\"nonce\""),MARKER);
  NEED(!has_session(r,f),SESSION);
  NEED(f.n == x->length && !memcmp(f.p,x->book,f.n),COUNTS);
  if (last) {
    NEED(same(r->book,f),FILE_BYTES);
    NEED(r->totals.rows == (x->record->kind == CONTEST ? 35u : 21u),TOTAL);
    r->sites.count = f;
  }
  return GOOD;
}

static const char *last_terms(Comparison *x) {
  return x->record->kind == CONTEST ? "9 1" : "4 1";
}

static Verdict head_bytes(Comparison *x, const char *required) {
  Reader *r = &x->r;
  Span f;
  READ(take(r,JOURNAL_PRICE,&f));
  NEED(literal(f,"price\n"),PRICE);
  READ(take(r,JOURNAL_PRICE,&f));
  NEED(literal(f,required),PRICE);
  r->sites.price = f;
  ++r->totals.prices;
  return GOOD;
}

static Verdict watch_bytes(Comparison *x) {
  Reader *r = &x->r;
  Span f, s = r->sites.price;
  WatchEvent e;
  READ(notice(r,WATCH_PRICE,&e,&f));
  if (r->totals.prices == 1) r->source = e.value;
  NEED(e.value == r->source && r->source >= 1024 && r->source <= 65535 &&
       r->source != r->peer && r->source != r->port &&
       s.n == e.bytes && !memcmp(s.p,e.data,s.n),PRICE);
  return GOOD;
}

static Verdict quote_step(Comparison *x, unsigned i) {
  NEED(i < 3,PRICE);
  READ(head_bytes(x,x->record->kind == CONTEST ? heads[i] : changed_price[i]));
  return watch_bytes(x);
}

static Verdict offered(Comparison *x, int newer) {
  Reader *r = &x->r;
  Reader peek;
  Span f;
  const char *terms = newer ? "5 2" : "3 1";
  READ(tool_request(r,0));
  READ(head_bytes(x,newer ? changed_price[3] : heads[0]));
  peek = *r;
  READ(take(&peek,JOURNAL_RESPONSE,&f));
  NEED(has(f,newer ? "\"height\":\"5\",\"cents\":2" : "\"height\":\"3\",\"cents\":1") &&
       has(f,newer ? "\"amount\":\"20000\"" : "\"amount\":\"10000\""),PRICE);
  if (newer) {
    ++x->later_offer;
    x->decision = f;
  }
  READ(tool_response(r,0));
  READ(watch_bytes(x));
  READ(delivered(r));
  READ(main_row(x,"received","- -"));
  READ(main_row(x,"challenge",terms));
  READ(main_row(x,"delivered",terms));
  READ(check_rows(x,0));
  return quiet(r);
}
