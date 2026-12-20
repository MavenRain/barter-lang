/* Check each wire image independently. The peer is a separate program.
   Only the transaction suffix and payer depend on synthetic test data. */
static int http_fields(const Examination *x, int verify, Span raw, Span *body) {
  ReplyMode m = verify ? PLAIN : x->incident->mode;
  const char *status = m == MISLEADING_STATUS ? "503 Service Unavailable" :
                       m == REDIRECT ? "307 Temporary Redirect" : "200 OK";
  const char *type = m == WRONG_MEDIA ? "text/plain" : "application/json";
  char head[320], next[96] = {0};
  size_t end = offset_of(raw,"\r\n\r\n",4);
  int n;
  if (end == raw.n || raw.n-end <= 4 || raw.n > TEST_REPLY+512u) return 0;
  body->p = raw.p+end+4;
  body->n = raw.n-end-4;
  if (m == REDIRECT) {
    n = snprintf(next,sizeof next,"Location: http://127.0.0.1:%u/must-not-follow\r\n",
                 x->stream.peer);
    if (n < 1 || (size_t)n >= sizeof next) return 0;
  }
  n = snprintf(head,sizeof head,"HTTP/1.1 %s\r\nConnection: close\r\n"
               "Content-Type: %s\r\nContent-Length: %zu\r\n%s\r\n",
               status,type,body->n+(m == TRUNCATE),next);
  return n > 0 && (size_t)n < sizeof head && (size_t)n == end+4 &&
         !memcmp(raw.p,head,(size_t)n);
}

static int required_text(Span *body, const char *part) {
  size_t n = strlen(part);
  if (!begins(*body,part)) return 0;
  body->p += n;
  body->n -= n;
  return 1;
}

static int transaction_bytes(Span *b) {
  if (!required_text(b,"0x74") || b->n < 62) return 0;
  for (unsigned i=0; i<62; ++i) {
    unsigned d = b->p[i];
    if (!(d >= '0' && d <= '9') && !(d >= 'a' && d <= 'f')) return 0;
  }
  b->n -= 62;
  b->p += 62;
  return 1;
}

static int given_payer(const Examination *x, Span *b, int changed) {
  if (!required_text(b,"\"0x") || b->n < 41) return 0;
  for (unsigned i=0; i<20; ++i) {
    char pair[3];
    unsigned value = x->stream.ticket.payer[i];
    if (changed && i == 19) value ^= 1;
    if (snprintf(pair,sizeof pair,"%02x",value) != 2 || !required_text(b,pair)) return 0;
  }
  return required_text(b,"\"");
}

static int wire_image(const Examination *x, int verify, Span raw) {
  ReplyMode m = verify ? PLAIN : x->incident->mode;
  Span b;
  if (no_reply(m)) return raw.n == 0;
  if (!http_fields(x,verify,raw,&b)) return 0;
  if (verify) return required_text(&b,"{\"isValid\":true,\"payer\":") &&
                     given_payer(x,&b,0) && literal(b,"}");
  if (m == BAD_JSON) return literal(b,"{");
  if (x->incident->end == REFUSED_TRANSFER) {
    return required_text(&b,"{\"success\":false,\"transaction\":\"\","
                         "\"network\":\"eip155:84532\",\"errorReason\":"
                         "\"invalid_exact_evm_payload_signature\"") &&
           literal(b,m == REJECT ? "}" : ",\"errorMessage\":\"upstream-private-sentinel\"}");
  }
  if (m == PENDING)
    return required_text(&b,"{\"success\":false,\"transaction\":\"") &&
           transaction_bytes(&b) &&
           literal(b,"\",\"network\":\"eip155:84532\",\"errorReason\":\"settlement_pending\"}");
  if (!required_text(&b,"{\"success\":true,") ||
      (m == REPEATED_MEMBER && !required_text(&b,"\"success\":true,")) ||
      !required_text(&b,"\"transaction\":\"") ||
      (m != MISSING_TRANSACTION && !transaction_bytes(&b)) ||
      !required_text(&b,"\",\"network\":\"eip155:") ||
      !required_text(&b,m == WRONG_NETWORK ? "99999999" : "84532") ||
      !required_text(&b,"\",\"payer\":") || !given_payer(x,&b,m == WRONG_PAYER) ||
      !required_text(&b,",\"amount\":\"") ||
      !required_text(&b,m == WRONG_AMOUNT ? "10001\"" : "10000\"")) return 0;
  if (m == TRUNCATE) return b.n == 0;
  if (m == TRAILING_JSON) return literal(b,"}{}");
  if (m == CONTRADICT) return literal(b,",\"errorReason\":\"denied\"}");
  return literal(b,"}");
}
