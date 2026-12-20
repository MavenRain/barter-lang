static int direct_receipt(Span h, Span raw) {
  static const char alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  static const char key[] = "\r\nPAYMENT-RESPONSE: ";
  size_t at = offset_of(h,key,sizeof key-1);
  if (at >= h.n || !raw.n || raw.n > 512) return 0;
  at += sizeof key-1;
  for (size_t i=0; i<raw.n; i+=3) {
    size_t left = raw.n-i;
    uint32_t bits = (uint32_t)raw.p[i]<<16;
    if (left > 1) bits |= (uint32_t)raw.p[i+1]<<8;
    if (left > 2) bits |= raw.p[i+2];
    for (unsigned j=0; j<4; ++j) {
      unsigned char c = j > left ? '=' : alphabet[(bits>>(18-6*j))&63];
      if (at >= h.n || h.p[at++] != c) return 0;
    }
  }
  return h.n-at >= 2 && h.p[at] == '\r' && h.p[at+1] == '\n' &&
         offset_of((Span){h.p+at,h.n-at},key,sizeof key-1) == h.n-at;
}

static int rpc_receipt(Span body, Span raw) {
  static const char key[] = "\"x402/payment-response\":";
  size_t at = offset_of(body,key,sizeof key-1);
  if (at == body.n || !raw.n) return 0;
  at += sizeof key-1;
  return body.n-at > raw.n && !memcmp(body.p+at,raw.p,raw.n) &&
         body.p[at+raw.n] == '}' &&
         offset_of((Span){body.p+at,body.n-at},key,sizeof key-1) == body.n-at;
}

static Verdict caller_result(Audit *a, Span *entity) {
  Reader *r = &a->r;
  Span f, h;
  size_t split;
  int direct = r->hop == DIRECT;
  READ(take(r,JOURNAL_RESPONSE,&f));
  NEED(!has(f,"upstream-private-sentinel") && !has(f,"\"arguments\""),MARKER);
  NEED(!has_session(r,f),SESSION);
  NEED(begins(f,"HTTP/1.1 200 OK\r\n") && !memchr(f.p,0,f.n),ANSWER_BYTES);
  split = offset_of(f,"\r\n\r\n",4);
  NEED(split < f.n && f.n-split > 4,ANSWER_BYTES);
  h = (Span){f.p,split+4};
  *entity = (Span){f.p+split+4,f.n-split-4};
  NEED(!has(h,"PAYMENT-REQUIRED: ") &&
       has(h,"PAYMENT-RESPONSE: ") == direct &&
       has(*entity,"\"x402/payment-response\":") == !direct &&
       (direct ? direct_receipt(h,a->receipt) : rpc_receipt(*entity,a->receipt)),
       ANSWER_BYTES);
  a->image = f;
  return GOOD;
}

static Verdict prefix_size(Audit *a) {
  static const char left[] = "{\"isError\":false,\"structuredContent\":{\"text\":\"-- ";
  static const char right[] =
    "\\ndef paidAt : Height := htSucc htZero\\n\",\"changed\":false,\"firstDifferenceLine\":null}}";
  Reader *r = &a->r;
  size_t total = sizeof left-1+196608+sizeof right-1;
  size_t prefix = total;
  Span entity;
  char length[48];
  int n;
  READ(step(r,WATCH_FIRST_WRITE,1));
  if (a->s->effect == STALLED) {
    WatchEvent block;
    uint64_t proof[4];
    READ(notice(r,WATCH_BLOCKED,&block,&a->boundary));
    NEED(block.value == 1 && block.bytes == sizeof proof,WATCH);
    memcpy(proof,block.data,sizeof proof);
    NEED(proof[0] && proof[0] < total && proof[1] == total &&
         proof[2] && proof[3] >= proof[2] && proof[3]-proof[2] >= 4990 &&
         proof[3]-proof[2] < 5500,WATCH);
    prefix = (size_t)proof[0];
    READ(step(r,WATCH_FINISH,0));
    ++a->incomplete;
  }
  READ(caller_result(a,&entity));
  n = snprintf(length,sizeof length,"\r\nContent-Length: %zu\r\n",total);
  NEED(n > 0 && (size_t)n < sizeof length && has(a->image,length) &&
       entity.n == prefix,ANSWER_BYTES);
  for (size_t i=0; i<prefix; ++i) {
    char c = i < sizeof left-1 ? left[i] :
             i < sizeof left-1+196608 ? 'z' : right[i-(sizeof left-1+196608)];
    NEED(entity.p[i] == (unsigned char)c,ANSWER_BYTES);
  }
  if (prefix == total) READ(step(r,WATCH_FINISH,1));
  return GOOD;
}

static Verdict after_confirmation(Audit *a) {
  Reader *r = &a->r;
  Condition c = a->s->effect;
  if (delivery_case(c)) READ(prefix_size(a));
  else {
    Span entity;
    READ(caller_result(a,&entity));
    NEED(expected_entity(a,entity,1),ANSWER_BYTES);
    NEED(has(entity,"\"isError\":false") && has(entity,"\"structuredContent\":"),ANSWER_BYTES);
    READ(gate(r,"object-control"));
    READ(delivered(r));
  }
  if (!a->incomplete) ++a->sent;
  if (c != CONFIRM_FULL)
    READ(add_count(a,0,a->incomplete ? "delivery-failed" : "delivered","9 1"));
  if (c != SHUT_PENDING && c != CONFIRM_FULL) READ(match_book(a,0));
  if (c == FITS) {
    READ(quiet(r));
    READ(gate(r,"price-quiet"));
  }
  if (delivery_case(c)) {
    READ(gate(r,"price-quiet"));
    READ(quiet(r));
    READ(offer_request(a,1));
  }
  return GOOD;
}
