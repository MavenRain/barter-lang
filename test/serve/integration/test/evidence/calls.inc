static Verdict tool_request(Reader *r, int retry) {
  char route[80], tag[80];
  Span h, body;
  int n;
  READ(take(r,JOURNAL_REQUEST,&h));
  READ(take(r,JOURNAL_REQUEST,&body));
  n = snprintf(route,sizeof route,"POST /%s HTTP/1.1\r\n",
               r->hop == DIRECT ? r->spec->tool : "mcp");
  NEED(n > 0 && (size_t)n < sizeof route && begins(h,route) &&
       has(h,"\r\nHost: author.invalid\r\n") &&
       has(h,"\r\nOrigin: https://author.invalid\r\n"),REQUEST);
  NEED(!has_argument(r,h),MARKER);
  NEED(has_session(r,h) == (r->hop == LEGACY),SESSION);
  NEED(has(h,"\r\nPAYMENT-SIGNATURE: ") == (retry && r->hop == DIRECT) &&
       has(body,"\"x402/payment\":") == (retry && r->hop != DIRECT),REQUEST);
  if (r->hop != DIRECT) {
    n = snprintf(tag,sizeof tag,"\"name\":\"%s\",\"arguments\":",r->spec->tool);
    NEED(n > 0 && (size_t)n < sizeof tag && has(body,tag),REQUEST);
    NEED(has(h,"\r\nMCP-Method: tools/call\r\n") == (r->hop == MODERN),REQUEST);
  }
  if (r->spec->marker) NEED(has(body,r->spec->marker),MARKER);
  else NEED(r->hop == DIRECT ? literal(body,"{}") : has(body,"\"arguments\":{}"),REQUEST);
  return GOOD;
}

static Verdict tool_response(Reader *r, int result) {
  int direct = r->hop == DIRECT;
  Span reply;
  READ(take(r,JOURNAL_RESPONSE,&reply));
  NEED(begins(reply,direct && !result ? "HTTP/1.1 402 Payment Required\r\n" :
                                       "HTTP/1.1 200 OK\r\n"),ANSWER_BYTES);
  NEED(has(reply,"\r\nPAYMENT-REQUIRED: ") == (direct && !result) &&
       has(reply,"\r\nPAYMENT-RESPONSE: ") == (result && r->paid && direct) &&
       has(reply,"\"x402/payment-response\":") == (result && r->paid && !direct),
       ANSWER_BYTES);
  NEED(!has_session(r,reply),SESSION);
  if (!result) NEED(!has_argument(r,reply),MARKER);
  return gate(r,result ? "object-control" : "offer-control");
}
