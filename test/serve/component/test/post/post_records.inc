static int set_case(Case *c, unsigned index, Ports ports) {
  int host, length;
  c->index = index;
  c->sample = (index-1)%CASES+1;
  c->ports = ports;
  c->want = expected[c->sample-1];
  if (c->sample == 5) c->want.sent += ports.trap < 10000 ? 4 : 5;
  host = snprintf(c->host,sizeof c->host,"Host: 127.0.0.1:%u\r\n",ports.target);
  length = snprintf(c->length,sizeof c->length,"Content-Length: %u\r\n",c->want.posted);
  if (host <= 0 || length <= 0 || (size_t)host >= sizeof c->host ||
      (size_t)length >= sizeof c->length) return 0;
  c->request = strlen("POST /verify HTTP/1.1\r\n")+(size_t)host+(size_t)length+
               strlen(accept_line)+strlen(content_line)+strlen(close_line)+2+c->want.posted;
  return c->request-c->want.posted <= 8192;
}

static Difference compare_row(Span row, const Case *c, Positions *pos) {
  uint32_t h[FIELDS];
  Difference d;
  Span body;
  size_t n = HEAD+c->request+c->want.sent+c->want.shown;
  if (row.n < n) return SHORT_FILE;
  if (row.n != n) return TRAILING;
  for (unsigned i = 0; i < FIELDS; ++i) h[i] = word(row.p+4*i);
  if (h[0] != c->index) return WRONG_ORDER;
  if (h[1] != (c->index <= CASES ? 1u : 2u)) return WRONG_PHASE;
  if (h[2] != c->ports.target) return TARGET_PORT;
  if (h[3] != c->ports.trap) return TRAP_PORT;
  if (h[4] != c->want.status) return OUTCOME;
  if (h[5] != c->want.code) return HTTP_CODE;
  if (h[6] != c->request) return REQUEST_SIZE;
  if (h[7] != c->want.sent) return SENT_SIZE;
  if (h[8] != c->want.sent) return PLAN_SIZE;
  if (h[9] != c->want.shown) return EXPOSED_SIZE;
  if (h[10] >= 8500 || (c->sample == 21 && (h[10] < 295 || h[10] >= 500)))
    return DELAY;
  if (h[11] != 1 && (h[11] != 2 || c->want.status == 1)) return CLOSURE;
  body = (Span){row.p+HEAD,c->request};
  d = request_bytes(body,c,pos);
  if (d != MATCH) return d;
  body.p += body.n;
  body.n = c->want.sent;
  d = peer_bytes(body,c,pos);
  if (d != MATCH) return d;
  if (c->want.shown) {
    Byte *received = body.p+body.n;
    pos->exposed = received+c->want.shown-1;
    if (body.n < c->want.shown || !observed((Span){received,c->want.shown}) ||
        memcmp(received,received-c->want.shown,c->want.shown)) return SHOWN_BYTES;
  }
  return MATCH;
}

/* Compute every offset from the independent row sizes. Never take offsets
   from a length in the journal, even for a rejected transfer. */
static Difference compare_file(size_t n) {
  Ports ports;
  size_t used = 0;
  if (n < HEAD) return SHORT_FILE;
  ports.target = word(saved+8);
  ports.trap = word(saved+12);
  if (ports.target < 1024 || ports.target > 65535) return TARGET_PORT;
  if (ports.trap < 1024 || ports.trap > 65535 || ports.trap == ports.target)
    return TRAP_PORT;
  for (unsigned i = 0; i < 2*CASES; ++i) {
    Record *r = records+i;
    Case *c = &r->spec;
    Difference d;
    memset(r,0,sizeof *r);
    if (!set_case(c,i+1,ports)) return COMPARISON_ERROR;
    r->bytes.n = HEAD+c->request+c->want.sent+c->want.shown;
    if (r->bytes.n > n-used) return SHORT_FILE;
    r->bytes.p = saved+used;
    d = compare_row(r->bytes,c,&r->change);
    if (d != MATCH) return d;
    used += r->bytes.n;
  }
  return n == used ? MATCH : TRAILING;
}
