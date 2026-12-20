static Verdict accepted_reply(Audit *a, Span raw) {
  Reader *r = &a->r;
  static const char lead[] = "{\"success\":true,\"transaction\":\"0x74";
  char address[41], reference[63], expected[256], full[512];
  size_t offset;
  int n;
  for (unsigned i=0; i<20; ++i)
    NEED(snprintf(address+2*i,3,"%02x",(unsigned)r->ticket.payer[i]) == 2,BODY);
  if (r->phase == 1) {
    n = snprintf(expected,sizeof expected,"{\"isValid\":true,\"payer\":\"0x%s\"}",address);
    a->verified = raw;
  } else {
    offset = offset_of(raw,lead,sizeof lead-1);
    NEED(offset < raw.n && raw.n-offset >= sizeof lead-1+62,BODY);
    for (unsigned i=0; i<62; ++i) {
      unsigned d = raw.p[offset+sizeof lead-1+i];
      NEED((d >= '0' && d <= '9') || (d >= 'a' && d <= 'f'),BODY);
      reference[i] = (char)d;
    }
    reference[62] = 0;
    n = snprintf(expected,sizeof expected,"%s%s\",\"network\":\"eip155:84532\","
                 "\"payer\":\"0x%s\",\"amount\":\"10000\"}",lead,reference,address);
    a->settlement = raw;
    a->receipt = (Span){raw.p+offset,raw.n-offset};
  }
  NEED(n > 0 && (size_t)n < sizeof expected,BODY);
  n = snprintf(full,sizeof full,"HTTP/1.1 200 OK\r\nConnection: close\r\n"
               "Content-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
               strlen(expected),expected);
  NEED(n > 0 && (size_t)n < sizeof full && literal(raw,full),BODY);
  return GOOD;
}

static Verdict unpause(Audit *a) {
  Reader *r = &a->r;
  unsigned phase = r->phase;
  Span raw, body;
  size_t i;
  READ(peer(r,STUB_CONTINUE,1,0,0));
  READ(peer(r,STUB_FINISHED,0,phase,phase));
  READ(take(r,JOURNAL_STUB,&raw));
  NEED(!has_argument(r,raw) && !has(raw,"arguments") && !has(raw,"paidAt") &&
       !has(raw,"upstream-private-sentinel"),MARKER);
  NEED(!has_session(r,raw) && !has(raw,"MCP-Session-Id"),SESSION);
  NEED(!memchr(raw.p,0,raw.n) &&
       begins(raw,phase == 1 ? "POST /verify HTTP/1.1\r\n" :
                               "POST /settle HTTP/1.1\r\n"),BODY);
  i = offset_of(raw,"\r\n\r\n",4);
  NEED(i < raw.n && i+4 <= TEST_HEADER && raw.n-i > 4,BODY);
  body = (Span){raw.p+i+4,raw.n-i-4};
  NEED(body.n <= TEST_BODY && begins(body,"{\"x402Version\":2,\"paymentPayload\":") &&
       has(body,"\"paymentRequirements\":") && has(body,"\"amount\":\"10000\"") &&
       body.p[body.n-1] == '}',BODY);
  if (phase == 1) r->exchange = body;
  else NEED(same(r->exchange,body),BODY);
  r->sites.post = raw;
  READ(take(r,JOURNAL_STUB,&raw));
  return accepted_reply(a,raw);
}
