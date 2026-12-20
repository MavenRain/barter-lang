/* Compare the direct header to the complete response body, including
   canonical padding. No application codecs are linked. */
static int offer_field(Span h, Span b) {
  static const char tag[] = "\r\nPAYMENT-REQUIRED: ";
  static const char symbols[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t i = offset_of(h,tag,sizeof tag-1);
  if (i == h.n || !b.n) return 0;
  i += sizeof tag-1;
  if (offset_of((Span){h.p+i,h.n-i},tag,sizeof tag-1) != h.n-i) return 0;
  for (size_t k = 0; k < b.n; k += 3) {
    size_t left = b.n-k;
    unsigned v = (unsigned)b.p[k]<<16;
    if (left > 1) v |= (unsigned)b.p[k+1]<<8;
    if (left > 2) v |= b.p[k+2];
    for (unsigned j = 0; j < 4; ++j) {
      int c = j > left ? '=' : symbols[(v >> (18-6*j)) & 63];
      if (i == h.n || h.p[i++] != c) return 0;
    }
  }
  return h.n-i >= 2 && h.p[i] == '\r' && h.p[i+1] == '\n';
}

static Verdict replay_answer(Playback *w, const Head *head) {
  static const char fault[] =
    "{\"error\":{\"kind\":\"upstream_unavailable\","
    "\"message\":\"Upstream response unusable\"}}";
  Reader *r = &w->reader;
  int direct = r->hop == DIRECT;
  const char *status = !direct ? "HTTP/1.1 200 OK\r\n" :
    head->cents ? "HTTP/1.1 402 Payment Required\r\n" : "HTTP/1.1 502 Bad Gateway\r\n";
  size_t end;
  Span f, h, body;
  READ(take(r,JOURNAL_RESPONSE,&f));
  end = offset_of(f,"\r\n\r\n",4);
  NEED(end < f.n && !memchr(f.p,0,f.n),ANSWER_BYTES);
  h = (Span){f.p,end+4};
  body = (Span){f.p+end+4,f.n-end-4};
  NEED(begins(h,status) && !has(h,"\r\nPAYMENT-RESPONSE: ") &&
       !has(body,"\"x402/payment-response\":") &&
       has(h,"\r\nPAYMENT-REQUIRED: ") == (direct && head->cents),ANSWER_BYTES);
  NEED(!has_session(r,f),SESSION);
  NEED(!has_argument(r,f),MARKER);
  if (!direct) {
    NEED(has(body,"\"isError\":true,\"structuredContent\":") &&
         has(body,"\"resultType\":\"complete\"") == (r->hop == MODERN) &&
         has(body,"\"io.modelcontextprotocol/serverInfo\":") == (r->hop == MODERN),
         ANSWER_BYTES);
  }
  if (head->cents) {
    char field[128], amount[64];
    int n = snprintf(field,sizeof field,
                     "\"info\":{\"height\":\"%u\",\"cents\":%u,\"tool\":\"list-base\"}",
                     head->height,head->cents);
    int k = snprintf(amount,sizeof amount,"\"amount\":\"%u\"",head->cents*10000u);
    NEED(n > 0 && (size_t)n < sizeof field && k > 0 && (size_t)k < sizeof amount &&
         has(body,field) && has(body,amount) && has(body,"\"x402Version\":2,") &&
         has(body,direct ? "\"url\":\"https://author.invalid/list-base\"" :
                           "\"url\":\"mcp://tool/list-base\""),ANSWER_BYTES);
    if (direct) NEED(offer_field(h,body),ANSWER_BYTES);
    READ(gate(r,"offer-control"));
    ++w->offers;
  } else {
    NEED(!has(body,"\"x402Version\":") &&
         (direct ? literal(body,fault) : has(body,fault)),ANSWER_BYTES);
    ++w->unavailable;
  }
  if (direct && !w->answer.n) w->answer = f;
  if (direct) w->control = f;
  return GOOD;
}

static Verdict replay_call(Playback *w, Sequence branch, unsigned stage, Hop hop) {
  Reader *r = &w->reader;
  const Head *head = expected_head(branch,stage);
  WatchEvent e;
  Span f;
  r->hop = hop;
  READ(take(r,JOURNAL_EXCHANGE,&f));
  NEED(f.n == sizeof hop && !memcmp(f.p,&hop,f.n),CASE);
  w->exchange = f;
  READ(tool_request(r,0));
  READ(replay_answer(w,head));
  READ(notice(r,WATCH_PRICE,&e,&f));
  NEED(e.value == r->source && e.bytes == strlen(head->line) &&
       !memcmp(e.data,head->line,e.bytes),PRICE);
  w->bound = f;
  ++r->totals.prices;
  READ(delivered(r));
  READ(replay_count(r,branch,9+stage*9+(unsigned)hop*3,0));
  return quiet(r);
}
