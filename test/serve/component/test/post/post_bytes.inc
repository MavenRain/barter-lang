/* The order of the five request headers may vary. Require every complete
   line once. No substring matching, implicit whitespace or unused tail. */
static const char accept_line[] = "Accept: application/json\r\n";
static const char content_line[] = "Content-Type: application/json\r\n";
static const char close_line[] = "Connection: close\r\n";

static Difference request_bytes(Span s, const Case *c, Positions *pos) {
  const char *lines[] = {c->host,c->length,accept_line,content_line,close_line};
  pos->method = s.p;
  if (!take(&s,"POST /")) return METHOD;
  pos->route = s.p;
  if (!take(&s,c->index <= CASES ? "verify HTTP/1.1\r\n" : "settle HTTP/1.1\r\n"))
    return ROUTE;
  for (unsigned count = 0; count < 5; ++count) {
    Byte *first = s.p;
    unsigned i;
    for (i = 0; i < 5; ++i) {
      if (lines[i] && take(&s,lines[i])) {
        lines[i] = NULL;
        pos->fields[i] = first;
        break;
      }
    }
    if (i == 5) return HEADERS;
  }
  if (!take(&s,"\r\n")) return HEADERS;
  if (s.n != c->want.posted) return REQUEST_SIZE;
  pos->payload = s.p+s.n-1;
  if (!take(&s,"{\"synthetic\":true}") || !repeated(&s,' ',s.n)) return REQUEST_BODY;
  return MATCH;
}

static int observed(Span s) {
  return take(&s,"{\"observed\":true}") && repeated(&s,' ',s.n);
}

static Difference peer_bytes(Span s, const Case *c, Positions *pos) {
  unsigned k = c->sample;
  const char *status = k == 4 ? "503 Service Unavailable" :
                       k == 5 ? "307 Temporary Redirect" : "200 OK";
  if (!s.n) return k >= 20 && k <= 22 ? MATCH : PEER_BYTES;
  pos->response = s.p+s.n-1;
  if (!take(&s,"HTTP/1.1 ") || !take(&s,status) ||
      !take(&s,"\r\nConnection: close\r\n")) return PEER_BYTES;
  if (k == 3) {
    if (!take(&s,"cOnTeNT-TyPe: Application/JSON; charset=utf-8\r\n")) return PEER_BYTES;
  } else if (k == 6) {
    if (!take(&s,"Content-Type: text/plain\r\n")) return PEER_BYTES;
  } else if (k != 8 && !take(&s,content_line)) return PEER_BYTES;
  if (!take(&s,"Content-Length: ")) return PEER_BYTES;
  if (!take(&s,k == 11 ? "no\r\n" : k == 13 ? "0\r\n" :
               k == 17 ? "65535\r\n" : k == 18 ? "65536\r\n" :
               k == 19 ? "65537\r\n" : "17\r\n")) return PEER_BYTES;
  if (k == 5) {
    char digits[6];
    int n = snprintf(digits,sizeof digits,"%u",c->ports.trap);
    if (n <= 0 || (size_t)n >= sizeof digits ||
        !take(&s,"Location: http://127.0.0.1:") ||
        !take(&s,digits) || !take(&s,"/trap\r\n")) return PEER_BYTES;
  }
  if (k == 7 && !take(&s,content_line)) return PEER_BYTES;
  if (k == 9 && !take(&s,"Content-Encoding: gzip\r\n")) return PEER_BYTES;
  if (k == 10 && !take(&s,"Content-Length: 17\r\n")) return PEER_BYTES;
  if (k >= 14 && k <= 16) {
    for (unsigned i = 0; i < 4; ++i) {
      if (!take(&s,"X-Pad: ")) return PEER_PAD;
      pos->fill = s.p;
      if (!repeated(&s,'a',8160+(i+k >= 17)) || !take(&s,"\r\n")) return PEER_PAD;
    }
  }
  if (!take(&s,"\r\n")) return PEER_BYTES;
  if (k == 13) return !s.n ? MATCH : PEER_BYTES;
  if (k == 12) return take(&s,"{\"observed\":true") && !s.n ? MATCH : PEER_BYTES;
  return observed(s) ? MATCH : PEER_BYTES;
}
