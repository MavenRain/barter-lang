/* Keep raw input immutable while checking its exact grammar. */
static size_t found_header(size_t used) {
  for (size_t n = 4; n <= used; ++n)
    if (!memcmp(incoming+n-4,"\r\n\r\n",4)) return n;
  return 0;
}

static unsigned header_field(const char *line, size_t n, const char *want) {
  return n == strlen(want) && !memcmp(line,want,n);
}

static void request_check(ServePostOp op, size_t head, size_t len) {
  const char *route = op == POST_VERIFY ? "POST /verify HTTP/1.1" : "POST /settle HTTP/1.1";
  char host[64], length[64];
  size_t start = 0;
  unsigned mask = 0;
  int r = snprintf(host,sizeof host,"Host: 127.0.0.1:%u",(unsigned)port);
  CHECK(r > 0 && (size_t)r < sizeof host);
  r = snprintf(length,sizeof length,"Content-Length: %zu",len);
  CHECK(r > 0 && (size_t)r < sizeof length);
  CHECK(head <= 8192 && head >= 4);
  while (start < head-2) {
    const char *line = incoming+start;
    size_t end = start, n;
    unsigned bit;
    while (end < head-2 && incoming[end] != '\r') ++end;
    CHECK(end > start && end < head-2 && incoming[end+1] == '\n');
    n = end-start;
    if (!start) {
      CHECK(header_field(line,n,route));
      bit = 1;
    } else if (header_field(line,n,host)) bit = 2;
    else if (header_field(line,n,"Accept: application/json")) bit = 4;
    else if (header_field(line,n,"Content-Type: application/json")) bit = 8;
    else if (header_field(line,n,"Connection: close")) bit = 16;
    else {
      CHECK(header_field(line,n,length));
      bit = 32;
    }
    CHECK(!(mask & bit));
    mask |= bit;
    start = end+2;
  }
  CHECK(start == head-2 && mask == 63 && !memcmp(incoming+head,payload,len));
  ++posted;
}
