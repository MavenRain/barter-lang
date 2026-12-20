static Verdict add_count(Audit *a, int admin, const char *event, const char *terms) {
  Reader *r = &a->r;
  size_t left = sizeof a->book-a->len;
  int n = snprintf(a->book+a->len,left,"B1 %u %s %s %s %s\n",r->totals.rows+1,
                   admin ? "legacy" : carriers[r->hop],admin ? "none" : r->spec->tool,
                   event,terms);
  NEED(n > 0 && n < 128 && (size_t)n < left && r->totals.rows < a->s->rows,COUNTS);
  a->len += (size_t)n;
  ++r->totals.rows;
  return GOOD;
}

static Verdict book_control(Audit *a) {
  for (unsigned i=0; i<3; ++i)
    READ(add_count(a,1,control[i].event,control[i].terms));
  return GOOD;
}

static Verdict match_book(Audit *a, int last) {
  Reader *r = &a->r;
  Span f;
  READ(take(r,JOURNAL_COUNTS,&f));
  NEED(!has(f,"\"source\"") && !has(f,"\"arguments\"") &&
       !has(f,"upstream-private-sentinel") && !has(f,"paidAt") &&
       !has(f,"REFUSE_OPEN") && !has(f,"signature"),MARKER);
  NEED(!has_session(r,f),SESSION);
  NEED(f.n == a->len && !memcmp(f.p,a->book,f.n),COUNTS);
  if (r->totals.rows == a->s->rows) NEED(same(f,r->book),FILE_BYTES);
  if (last) {
    const char submit[] = " submit 9 1\n";
    const char confirmed[] = " confirmed 9 1\n";
    size_t mark = offset_of(f,submit,sizeof submit-1);
    size_t done = offset_of(f,confirmed,sizeof confirmed-1);
    NEED(r->totals.rows == a->s->rows,TOTAL);
    if (mark < f.n) {
      a->submitted = (Span){f.p+mark,sizeof submit-1};
      ++r->totals.submits;
    }
    if (done < f.n) {
      NEED(mark < done,COUNTS);
      a->disposition = (Span){f.p+done,sizeof confirmed-1};
      ++a->saved;
    }
    if (a->s->effect == CONFIRM_FULL) NEED(mark < f.n && mark+sizeof submit-1 == f.n,COUNTS);
    r->sites.count = f;
  }
  return GOOD;
}

static Verdict offer_request(Audit *a, int again) {
  Reader *r = &a->r;
  Span f;
  WatchEvent e;
  READ(tool_request(r,0));
  READ(take(r,JOURNAL_PRICE,&f));
  NEED(literal(f,"price\n"),PRICE);
  READ(take(r,JOURNAL_PRICE,&f));
  NEED(literal(f,heads[0]),PRICE);
  READ(tool_response(r,0));
  READ(notice(r,WATCH_PRICE,&e,&a->last));
  if (!again) {
    r->source = e.value;
    r->sites.price = f;
  }
  NEED(e.value == r->source && r->source >= 1024 && r->source <= 65535 &&
       r->source != r->peer && r->source != r->port &&
       e.bytes == f.n && !memcmp(e.data,f.p,f.n),PRICE);
  ++r->totals.prices;
  READ(delivered(r));
  for (unsigned i=0; i<3; ++i)
    READ(add_count(a,0,offer[i].event,offer[i].terms));
  READ(match_book(a,0));
  return quiet(r);
}
