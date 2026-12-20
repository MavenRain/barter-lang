static Verdict cancel_after_submit(Audit *a) {
  Reader *r = &a->r;
  Span h, body, reply;
  READ(take(r,JOURNAL_REQUEST,&h));
  READ(take(r,JOURNAL_REQUEST,&body));
  NEED(r->hop == LEGACY && begins(h,"POST /mcp HTTP/1.1\r\n") && has_session(r,h),SESSION);
  NEED(literal(body,"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\","
                    "\"params\":{\"requestId\":0}}"),REQUEST);
  a->control = body;
  READ(take(r,JOURNAL_RESPONSE,&reply));
  NEED(begins(reply,"HTTP/1.1 202 Accepted\r\n") &&
       offset_of(reply,"\r\n\r\n",4)+4 == reply.n && !has_session(r,reply),ANSWER_BYTES);
  READ(delivered(r));
  return match_book(a,0);
}

static Verdict submit_once(Audit *a) {
  Reader *r = &a->r;
  Condition c = a->s->effect;
  WatchEvent e;
  unsigned char *start;
  READ(notice(r,WATCH_DURABLE,&e,&a->work));
  NEED(e.value == 1 && !e.bytes,WATCH);
  READ(step(r,WATCH_SETTLE,r->peer));
  READ(peer(r,STUB_REQUEST,0,1,1));
  start = r->rest.p;
  READ(peer(r,STUB_HEADERS,0,2,1));
  a->consumer = (Span){start+12,sizeof(StubMessage)};
  READ(add_count(a,0,"submit","9 1"));
  READ(match_book(a,0));
  READ(gate(r,"before-release-silent"));
  if (c == CANCEL_PENDING) READ(cancel_after_submit(a));
  if (c == SHUT_PENDING) {
    READ(step(r,WATCH_DRAIN,1));
    READ(match_book(a,0));
  }
  if (c == CANCEL_PENDING || c == SHUT_PENDING || c == CONFIRM_FULL) {
    READ(gate(r,"price-quiet"));
    READ(gate(r,"before-release-silent"));
  }
  READ(unpause(a));
  READ(step(r,WATCH_CONFIRMED,1));
  ++a->confirmations;
  if (c == CONFIRM_FULL) READ(full_destination(a,"confirmed"));
  else READ(add_count(a,0,"confirmed","9 1"));
  if (c == CANCEL_PENDING) READ(book_control(a));
  return GOOD;
}
