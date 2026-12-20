static Verdict cancel_message(PublicRead *x) {
  Span h, body;
  READ(pair_request(&x->r,"POST /mcp ",&h,&body));
  NEED(has_session(&x->r,h) && literal(body,"{\"jsonrpc\":\"2.0\","
       "\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":\"0\"}}"),REQUEST);
  READ(empty_reply(&x->r,202,NULL));
  READ(delivered(&x->r));
  READ(three_rows(x,"legacy","control"));
  return public_book(x,0);
}

static Verdict rate_series(PublicRead *x) {
  static const Hop attempts[] = {
    MODERN,DIRECT,LEGACY,DIRECT,MODERN,LEGACY,DIRECT,MODERN,
    DIRECT,LEGACY,MODERN,LEGACY,DIRECT
  };
  static const unsigned balances[] = {1750,1500,1250,1000,750,500,250,0,249,249,249,0,0};
  Reader *r = &x->r;
  for (unsigned i=0;i<13;++i) {
    Span raw;
    WatchEvent event;
    Hop h = attempts[i];
    r->hop = h;
    READ(tool_request(r,0));
    READ(notice(r,WATCH_DEBIT,&event,&raw));
    NEED(!event.bytes && event.value==balances[i],WATCH);
    if (!i) x->special = raw.p+offsetof(WatchEvent,value);
    if (i<8 || i==11) {
      READ(decided(x,h));
      READ(public_book(x,0));
    } else {
      if (h==DIRECT) READ(empty_reply(r,429,NULL));
      else {
        Span header, body;
        READ(public_reply(r,200,&header,&body));
        NEED(has(body,"\"kind\":\"rate_limit\"") && has(body,"\"isError\":true") &&
             !!has(body,"\"resultType\":\"complete\"")==(h==MODERN),ANSWER_BYTES);
      }
      READ(delivered(r));
      READ(three_rows(x,carriers[h],"unavailable"));
      READ(no_activity(x));
    }
  }
  return cancel_message(x);
}

static Verdict capacity_series(PublicRead *x) {
  Reader *r = &x->r;
  Span f;
  for (unsigned i=1;i<=7;++i) {
    READ(take(r,JOURNAL_REQUEST,&f));
    NEED(literal(f,"POST /fmt HT"),REQUEST);
    READ(step(r,WATCH_PARTIAL,i));
    READ(gate(r,"before-release-silent"));
  }
  READ(public_book(x,0));
  r->hop = DIRECT;
  READ(tool_request(r,0));
  READ(empty_reply(r,503,NULL));
  READ(delivered(r));
  READ(three_rows(x,"direct","unavailable"));
  READ(no_activity(x));
  READ(cancel_message(x));
  for (unsigned i=0;i<7;++i) {
    READ(gate(r,"before-release-silent"));
    READ(take(r,JOURNAL_REQUEST,&f));
    NEED(literal(f,"TP/1.1\r\nHost: wrong.invalid\r\n\r\n"),REQUEST);
    READ(refused_frame(x,400,NULL));
  }
  return simple_offer(x,DIRECT);
}

static Verdict framing_series(PublicRead *x) {
  static const unsigned codes[] = {
    403,400,400,400,400,415,415,406,417,411,413,405,405,404,400,400
  };
  static const char *const marks[] = {
    "wrong.invalid","other.invalid","Host: author.invalid\r\nHost:",
    "Content-Length: 2\r\nContent-Length:","Transfer-Encoding: chunked",
    "Content-Encoding: gzip","Content-Type: text/plain","Accept: text/plain",
    "Expect: 100-continue","Content-Type: application/json\r\n\r\n",
    "8388609","GET /fmt ","GET /mcp ","POST /missing ","\r\n\r\n{","{}POST /list-base "
  };
  for (unsigned i=0;i<16;++i) {
    Span f;
    READ(take(&x->r,JOURNAL_REQUEST,&f));
    NEED(has(f,marks[i]) && (i!=14 || f.p[f.n-1]=='{'),REQUEST);
    READ(refused_frame(x,codes[i],i==11 ? "\r\nAllow: POST\r\n" :
                                  i==12 ? "\r\nAllow: POST, DELETE\r\n" : NULL));
  }
  return simple_offer(x,MODERN);
}

static Verdict stalled_request(PublicRead *x) {
  Span f;
  READ(take(&x->r,JOURNAL_REQUEST,&f));
  NEED(literal(f,x->which==BODY_STALL ?
         "POST /list-base HTTP/1.1\r\nHost: author.invalid\r\n"
         "Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{" :
         "POST /list-base HTTP/1.1\r\nHost: author.invalid\r\n"),REQUEST);
  READ(gate(&x->r,"before-release-silent"));
  READ(refused_frame(x,408,NULL));
  return simple_offer(x,LEGACY);
}
