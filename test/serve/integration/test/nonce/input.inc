static void new_ticket(CountTransport via) {
  static const unsigned char asset[] = {
    3,108,189,83,132,44,84,38,99,78,121,41,84,30,194,49,143,61,207,126
  };
  CHECK(fixture_ticket(&ticket,via == COUNT_DIRECT ? VIA_DIRECT : VIA_MCP,
                       EXAMPLE_LIST,3,1,now.wall_seconds));
  memset(&cfg,0,sizeof cfg);
#define PUT(f,s) do { (f).len = sizeof(s)-1; memcpy((f).bytes,s,(f).len); } while (0)
  PUT(cfg.origin,"https://author.invalid");
  PUT(cfg.profile.network,"eip155:84532");
  PUT(cfg.profile.domain_name,"USDC");
  PUT(cfg.profile.domain_version,"2");
#undef PUT
  cfg.profile.decimals = 6;
  memcpy(cfg.profile.asset.bytes,asset,sizeof asset);
  memcpy(cfg.recipient.bytes,ticket.payee,sizeof ticket.payee);
}

static void initialize(ServeRouter *r) {
  FrameRequest f = {0};
  ServeMessage m;
  char id[33];
  f.method = FRAME_BODY;
  f.route = FRAME_RPC;
  f.body = LIT("{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"initialize\","
               "\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},"
               "\"clientInfo\":{\"name\":\"nonce\",\"version\":\"1\"}}}");
  CHECK(serve_route(r,&scratch,&f,now,&m) == ROUTE_CONTROL && m.status == 200);
  CHECK(strlen(m.session) == 32 && !strcmp(r->slots[0].token,m.session));
  memcpy(id,m.session,sizeof id);
  f.body = LIT("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}");
  f.protocol = LIT("2025-11-25");
  f.session = (McpSpan){id,32};
  CHECK(serve_route(r,&scratch,&f,now,&m) == ROUTE_CONTROL && m.status == 202);
}

static McpSpan direct_header(const PaymentText *p) {
  static const char map[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  static char field[16384];
  const unsigned char *in = (const unsigned char *)p->data;
  size_t total = 0;
  CHECK(p->len && p->len <= 12288);
  for (size_t i=0; i<p->len; i+=3) {
    size_t left = p->len-i;
    unsigned group = (unsigned)in[i]<<16;
    if (left >= 2) group |= (unsigned)in[i+1]<<8;
    if (left >= 3) group |= in[i+2];
    CHECK(total+4 <= sizeof field);
    field[total++] = map[group>>18];
    field[total++] = map[(group>>12)&63];
    field[total++] = left >= 2 ? map[(group>>6)&63] : '=';
    field[total++] = left >= 3 ? map[group&63] : '=';
  }
  return (McpSpan){field,total};
}

static void select_call(ServeRouter *r, CountTransport via, int repeat, ServeMessage *out) {
  static const char modern[] =
    "\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\","
    "\"io.modelcontextprotocol/clientCapabilities\":{},";
  static const char prefix[] = "\"signature\":\"0x";
  PaymentText p;
  Ticket selected = ticket;
  FrameRequest f = {0};
  ServeMessage m;
  char text[35000];
  uint64_t prior = r->active;
  selected.carrier = via == COUNT_DIRECT ? VIA_DIRECT : VIA_MCP;
  CHECK(fixture_payload(&selected,&p) && p.len == strlen(p.data));
  if (repeat) {
    char *where = strstr(p.data,prefix);
    CHECK(where);
    where += sizeof prefix-1;
    CHECK(strlen(where) >= 131 && !memcmp(where+128,"fa\"",3));
    memcpy(where+128,"FA",2);
  }
  f.method = FRAME_BODY;
  if (via == COUNT_DIRECT) {
    f.route = FRAME_LIST;
    f.body = LIT("{}");
    f.payment = direct_header(&p);
  } else {
    int n = snprintf(text,sizeof text,
      "{\"jsonrpc\":\"2.0\",\"id\":%s,\"method\":\"tools/call\","
      "\"params\":{\"name\":\"list-base\",\"arguments\":{},\"_meta\":{"
      "%s\"x402/payment\":%s}}}",repeat ? "\"second\"" : "0",
      via == COUNT_MODERN ? modern : "",p.data);
    CHECK(n > 0 && (size_t)n < sizeof text);
    f.route = FRAME_RPC;
    f.body = (McpSpan){text,(size_t)n};
    if (via == COUNT_MODERN) {
      f.protocol = LIT("2026-07-28");
      f.tool = LIT("list-base");
      f.rpc_method = LIT("tools/call");
    } else {
      CHECK(via == COUNT_LEGACY);
      f.protocol = LIT("2025-11-25");
      f.session = (McpSpan){r->slots[0].token,32};
    }
  }
  if (!out) {
    CHECK(prior && serve_route(r,&scratch,&f,now,&m) == ROUTE_ERROR &&
          r->active == prior && !m.job && m.transport == via);
    if (via == COUNT_DIRECT) CHECK(m.status == 503 && !m.body.len);
    else {
      CHECK(m.status == 200 && m.body.len && m.body.len < sizeof text);
      memcpy(text,m.body.data,m.body.len);
      text[m.body.len] = 0;
      CHECK(strlen(text) == m.body.len && strstr(text,"\"id\":\"second\"") &&
            strstr(text,"\"kind\":\"busy\"") && !strstr(text,"payment-response"));
    }
    ++gated;
    return;
  }
  CHECK(!prior && serve_route(r,&scratch,&f,now,out) == ROUTE_TOOL && out->job &&
        out->transport == via && out->authorization == AUTH_PRESENT &&
        out->call.tool == MCP_LIST_BASE);
  CHECK(out->payment.original.len == p.len && !memcmp(out->payment.original.bytes,p.data,p.len));
  CHECK(!memcmp(out->payment.payer.bytes,ticket.payer,sizeof ticket.payer) &&
        !memcmp(out->payment.nonce,ticket.nonce,sizeof ticket.nonce) &&
        out->payment.after == ticket.after && out->payment.before == ticket.before);
}
