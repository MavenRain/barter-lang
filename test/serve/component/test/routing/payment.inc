/* Independent standard padded Base64 writer for the direct client. */
static char header[SERVE_FIELD_WIRE+1];
static PaymentText payload;
static Ticket ticket;

static McpSpan encode(McpSpan s) {
  static const char alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t at = 0, n = 0;
  CHECK(s.len && s.len <= SERVE_FIELD_BYTES);
  while (at<s.len) {
    unsigned octets = s.len-at>2 ? 3 : (unsigned)(s.len-at);
    unsigned value = (unsigned char)s.data[at++]<<16;
    if (octets>1) value |= (unsigned char)s.data[at++]<<8;
    if (octets>2) value |= (unsigned char)s.data[at++];
    CHECK(n+4 < sizeof header);
    header[n++] = alphabet[value>>18];
    header[n++] = alphabet[(value>>12)&63];
    header[n++] = octets>1 ? alphabet[(value>>6)&63] : '=';
    header[n++] = octets>2 ? alphabet[value&63] : '=';
  }
  header[n] = 0;
  return (McpSpan){header,n};
}

static void paid_route(unsigned i, CountTransport via, const char *id, int expired) {
  FrameRequest f;
  const ServeSelection *s = &message.payment;
  now += 250;
  CHECK(fixture_ticket(&ticket,via == COUNT_DIRECT ? VIA_DIRECT : VIA_MCP,
                       (ExampleTool)(i+1),3,1,expired ? 950 : 1000));
  CHECK(fixture_payload(&ticket,&payload));
  if (via == COUNT_DIRECT) {
    f = request(paths[i],args[i]);
    f.payment = encode(span(payload.data));
  } else f = native_call(i,id,payload.data);
  route(f,ROUTE_TOOL,0);
  tool(i,via,expired ? AUTH_EXPIRED : AUTH_PRESENT);
  if (expired) CHECK(!s->original.len);
  else {
    CHECK(s->original.len == payload.len && !memcmp(s->original.bytes,payload.data,payload.len));
    CHECK(s->accepted.quote.tool == tools[i] && s->accepted.quote.cents == 1);
    CHECK(!memcmp(s->nonce,ticket.nonce,sizeof ticket.nonce));
    CHECK(!memcmp(s->payer.bytes,ticket.payer,sizeof ticket.payer));
  }
  retire(message.job);
}

static void payment_cases(void) {
  static const char *const bad[] = {"%%%=","e30=","e31=","AA=A","e30","e30=\t","e30=AAAA"};
  static const char *const invalid[] = {
    "false","null","{}","[]","\"e30=\"","{\"x402Version\":2,\"x402Version\":2}"
  };
  FrameRequest f;
  Client session;
  unsigned start = checks, begun = starts, old = errors;
  reset();
  start_session(session);
  for (unsigned i=0; i<ITEMS(paths); ++i) {
    paid_route(i,COUNT_DIRECT,NULL,0);
    paid_route(i,COUNT_MODERN,NULL,0);
    paid_route(i,COUNT_LEGACY,session,0);
  }
  paid_route(1,COUNT_DIRECT,NULL,1);
  paid_route(1,COUNT_MODERN,NULL,1);
  paid_route(1,COUNT_LEGACY,session,1);
  for (unsigned i=0; i<ITEMS(bad); ++i) {
    now += 250;
    f = request(FRAME_LIST,"{}");
    f.payment = span(bad[i]);
    route(f,ROUTE_ERROR,400);
  }
  for (unsigned i=0; i<ITEMS(invalid); ++i) {
    now += 250;
    route(native_call(3,NULL,invalid[i]),ROUTE_ERROR,400);
    now += 250;
    route(native_call(3,session,invalid[i]),ROUTE_ERROR,400);
  }
  CHECK(fixture_ticket(&ticket,VIA_MCP,EXAMPLE_LIST,4,2,1000));
  CHECK(fixture_payload(&ticket,&payload));
  f = native_call(3,NULL,payload.data);
  f.payment = encode(span(payload.data));
  route(f,ROUTE_ERROR,400);
  f = native_call(3,session,payload.data);
  f.payment = span(header);
  route(f,ROUTE_ERROR,400);
  route(modern("tools/list",NULL,RPC ID METHOD("tools/list")
               ",\"params\":{\"_meta\":{" META ",\"x402/payment\":null}}}"),ROUTE_ERROR,400);
  route(legacy(session,RPC METHOD("notifications/initialized")
               ",\"params\":{\"_meta\":{\"x402/payment\":true}}}"),ROUTE_ERROR,400);
  f = native_call(3,session,payload.data);
  f.protocol = span(NULL);
  f.session = span(NULL);
  route(f,ROUTE_ERROR,400);
  CHECK(checks-start == 44 && starts-begun == 18 && errors-old == 24);
}
