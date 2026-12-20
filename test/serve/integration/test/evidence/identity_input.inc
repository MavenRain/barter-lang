/* Independent transport decoder. Input is a bounded journal value.
   Accept canonical padding only. No normalization of the JSON follows. */
static int decode_field(Span raw, unsigned char *to, size_t cap, size_t *used) {
  const char table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  unsigned acc = 0, bits = 0;
  size_t symbols = 0, bytes = 0;
  if (!raw.n || raw.n > 16384 || raw.n%4) return 0;
  for (; symbols<raw.n && raw.p[symbols] != '='; ++symbols) {
    const char *at = memchr(table,raw.p[symbols],64);
    if (!at) return 0;
    acc = (acc<<6)+(unsigned)(at-table);
    bits += 6;
    if (bits >= 8) {
      if (bytes == cap) return 0;
      bits -= 8;
      to[bytes++] = (unsigned char)(acc>>bits);
      acc &= (1u<<bits)-1;
    }
  }
  if (!bytes || acc || raw.n-symbols > 2 || bits != (raw.n-symbols)*2) return 0;
  for (; symbols<raw.n; ++symbols) if (raw.p[symbols] != '=') return 0;
  *used = bytes;
  return 1;
}

static Verdict payload_span(Span head, Span body, Hop h, Span *site,
                            unsigned char *dest, size_t cap, size_t *n) {
  int direct = h == DIRECT;
  Span f = direct ? head : body;
  const char *key = direct ? "\r\nPAYMENT-SIGNATURE: " : "\"x402/payment\":";
  const char *end = direct ? "\r\n" : "},\"name\":\"list-base\",\"arguments\":{}}}";
  size_t at = offset_of(f,key,strlen(key));
  NEED(at < f.n,BODY);
  at += strlen(key);
  f.p += at;
  f.n -= at;
  at = offset_of(f,end,strlen(end));
  NEED(at && at < f.n && offset_of(f,key,strlen(key)) == f.n,BODY);
  *site = (Span){f.p,at};
  if (direct) NEED(decode_field(*site,dest,cap,n),BODY);
  else {
    NEED(at <= cap && at+strlen(end) == f.n,BODY);
    memcpy(dest,f.p,at);
    *n = at;
  }
  return GOOD;
}

static const char *authority(Hop h) {
  return h == DIRECT ? "https://author.invalid/list-base" : "mcp://tool/list-base";
}

static int matches_hex(Span b, const char *key, const unsigned char *raw, unsigned n) {
  size_t i = offset_of(b,key,strlen(key));
  if (i == b.n) return 0;
  i += strlen(key);
  if (b.n-i <= n*2 || b.p[i+2*n] != '"') return 0;
  for (unsigned j=0; j<n; ++j) {
    char octet[3];
    if (snprintf(octet,sizeof octet,"%02x",(unsigned)raw[j]) != 2 ||
        memcmp(octet,b.p+i+2*j,2)) return 0;
  }
  return 1;
}

static Verdict expected_body(Comparison *x, int upper, int fresh, size_t *size) {
  Span original = {x->source,x->encoded}, target;
  const char *old = authority(x->r.hop), *next = authority(x->record->next);
  const char *key = upper ? "\"signature\":\"0x" : "\"nonce\":\"0x";
  size_t url = offset_of(original,old,strlen(old));
  size_t start, at;
  NEED(url < original.n && !(upper && fresh),BODY);
  start = url+strlen(old);
  *size = original.n-strlen(old)+strlen(next);
  NEED(*size <= sizeof x->expected,BODY);
  memcpy(x->expected,original.p,url);
  memcpy(x->expected+url,next,strlen(next));
  memcpy(x->expected+url+strlen(next),original.p+start,original.n-start);
  target = (Span){x->expected,*size};
  if (!upper && !fresh) return GOOD;
  at = offset_of(target,key,strlen(key));
  NEED(at < target.n,BODY);
  at += strlen(key);
  if (upper) {
    NEED(target.n-at >= 131 && !memcmp(target.p+at+128,"fa\"",3),BODY);
    memcpy(target.p+at+128,"FA",2);
  } else {
    unsigned byte = x->r.ticket.nonce[31]^1;
    char changed[3];
    NEED(target.n-at >= 65 && snprintf(changed,sizeof changed,"%02x",byte) == 2 &&
         target.p[at+62] == (unsigned char)changed[0] &&
         target.p[at+63] != (unsigned char)changed[1],BODY);
    target.p[at+63] = (unsigned char)changed[1];
  }
  return GOOD;
}

static Verdict input_identity(Comparison *x, int initial, int upper, int fresh, Span *site) {
  Reader *r = &x->r;
  Hop h = initial ? r->hop : x->record->next, owner = r->hop;
  Reader copy = *r;
  unsigned char bytes[12288];
  Span f, b, selected;
  size_t n = 0, want = 0;
  READ(take(&copy,JOURNAL_REQUEST,&f));
  READ(take(&copy,JOURNAL_REQUEST,&b));
  r->hop = h;
  READ(tool_request(r,1));
  r->hop = owner;
  READ(payload_span(f,b,h,site,bytes,sizeof bytes,&n));
  selected = (Span){bytes,n};
  NEED(begins(selected,"{\"x402Version\":2,\"resource\":{\"url\":\"") &&
       has(selected,authority(h)) && !memchr(bytes,0,n),BODY);
  if (initial) {
    Ticket *t = &r->ticket;
    NEED(matches_hex(selected,"\"nonce\":\"0x",t->nonce,32) &&
         matches_hex(selected,"\"from\":\"0x",t->payer,20) &&
         matches_hex(selected,"\"signature\":\"0x",t->dummy,65),BODY);
    memcpy(x->source,bytes,n);
    x->encoded = n;
  } else {
    READ(expected_body(x,upper,fresh,&want));
    NEED(want == n && !memcmp(bytes,x->expected,n),BODY);
  }
  return GOOD;
}
