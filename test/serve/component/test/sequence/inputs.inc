/* Typed seam after a validated request. The synthetic original bytes below
   are identity sentinels. Neither a wire parser nor a wallet participates. */
static const char *const routes[] = {"check", "fmt", "explain", "list-base", "show-law"};
static const CountSubject subjects[] = {
  COUNT_CHECK, COUNT_FMT, COUNT_EXPLAIN, COUNT_LIST_BASE, COUNT_SHOW_LAW
};
#define FILL(f,s) do { (f).len = sizeof(s)-1; memcpy((f).bytes,s,(f).len); } while (0)

static void seed(CountTransport via, McpTool tool, unsigned cents) {
  static const unsigned char token[] = {
    0x03,0x6c,0xbd,0x53,0x84,0x2c,0x54,0x26,0x63,0x4e,
    0x79,0x29,0x54,0x1e,0xc2,0x31,0x8f,0x3d,0xcf,0x7e
  };
  ServeInvoice *i;
  const char *base = via == COUNT_DIRECT ? "https://author.invalid" : "mcp://tool";
  int n;
  memset(&config,0,sizeof config);
  memset(&payment,0,sizeof payment);
  FILL(config.origin,"https://author.invalid");
  FILL(config.profile.network,"eip155:84532");
  FILL(config.profile.domain_name,"USDC");
  FILL(config.profile.domain_version,"2");
  config.profile.decimals = 6;
  memcpy(config.profile.asset.bytes,token,sizeof token);
  memset(config.recipient.bytes,0x22,sizeof config.recipient.bytes);
  memset(payment.payer.bytes,0x63,sizeof payment.payer.bytes);
  memset(payment.nonce,0x53,sizeof payment.nonce);
  payment.after = 998;
  payment.before = 1045;
  FILL(payment.original,"retained");
  i = &payment.accepted;
  i->quote.tool = tool;
  i->quote.cents = cents;
  strcpy(i->quote.height,"3");
  strcpy(i->quote.amount,cents == 2 ? "20000" : "10000");
  i->asset = config.profile.asset;
  i->recipient = config.recipient;
  i->timeout_seconds = 60;
  FILL(i->scheme,"exact");
  FILL(i->network,"eip155:84532");
  FILL(i->name,"USDC");
  FILL(i->version,"2");
  FILL(i->method,"eip3009");
  FILL(i->flow,"authorization");
  n = snprintf(i->resource.bytes,sizeof i->resource.bytes,"%s/%s",base,routes[tool]);
  CHECK(n>0 && (size_t)n<sizeof i->resource.bytes);
  i->resource.len = (size_t)n;
}

static void occupy(Variant id) {
  if (id == BLOCKED) table.blocked = 1;
  if (id == REPLAY || id == FULL) {
    unsigned n = id == REPLAY ? 1 : 512;
    for (unsigned j=0; j<n; ++j) {
      ServeReservation *r = &table.entries[j];
      r->state = RES_ACCEPTED;
      r->asset = config.profile.asset;
      r->payer = payment.payer;
      r->serial = ++table.issued;
      r->before = payment.before;
      r->after = payment.after;
      r->release_ms = 45100;
      r->network_length = 12;
      memcpy(r->network,"eip155:84532",12);
      memcpy(r->nonce,payment.nonce,sizeof r->nonce);
      if (id == FULL) {
        r->nonce[0] = 0;
        r->nonce[1] = (unsigned char)j;
        r->nonce[2] = (unsigned char)(j>>8);
      }
    }
  }
}

static ServePrice observation(Variant id, char phase) {
  unsigned low = id == LOWER || id == FELL ? 2 : 1;
  ServePrice p = {SERVE_PRICE_OK,3,3,{low,3,6},{low,3,6}};
  if (phase == 'P' && (id == FIRST_DOWN || id == FIRST_BAD))
    p.status = id == FIRST_BAD ? SERVE_MALFORMED : SERVE_UNAVAILABLE;
  if (phase == 'Q' && (id == FINAL_DOWN || id == FINAL_BAD))
    p.status = id == FINAL_BAD ? SERVE_MALFORMED : SERVE_UNAVAILABLE;
  if (phase == 'H' && id == REFRESH_DOWN) p.status = SERVE_UNAVAILABLE;
  if (phase != 'P' || id == RAISE || id == LOWER || id == HEIGHT_ONLY) {
    p.head = 4;
    if (id == HEIGHT_ONLY && phase == 'Q') p.head = UINT64_MAX;
    if (id == TIER_ONLY) { p.next.build = 17; p.next.exports = 20; }
    if (id == RAISE || id == ROSE || phase == 'H') p.next.low = 2;
    if (id == LOWER || id == FELL) p.next.low = 1;
  }
  return p;
}

static void work_reply(ServeNotice *n, Variant id) {
  n->evaluation = (ServeEvaluation){MCP_SUCCESS,SERVE_ANSWER};
  if (id == REFUSE_CHECK || id == ROSE)
    n->evaluation = (ServeEvaluation){MCP_TOOL_ERROR,SERVE_CHECK_DIAGNOSTIC};
  if (id == REFUSE_FMT || id == FELL || id == WRONG_REFUSAL)
    n->evaluation = (ServeEvaluation){MCP_TOOL_ERROR,SERVE_FMT_DIAGNOSTIC};
  if (id == MISS_HINT || id == MISS_LAW || id == WRONG_MISS)
    n->evaluation = (ServeEvaluation){MCP_TOOL_ERROR,SERVE_LOOKUP_MISS};
  if (id == UNKNOWN_WORK) n->evaluation.outcome = MCP_TOOL_ERROR;
  if (id == BAD_SHAPE) n->evaluation.kind = SERVE_MALFORMED_RESULT;
  if (id == PARTIAL) n->evaluation.kind = SERVE_INCOMPLETE;
  if (id == FAULT) n->evaluation.outcome = MCP_INTERNAL;
  if (id == NO_ROOM) n->ok = 0;
  if (id == SLOW_WORK) n->stop = FLOW_DEADLINE;
  if (id == CANCEL_WORK) n->stop = FLOW_CANCEL;
  if (id == LOST_WORK) n->stop = FLOW_LOST;
  if (id == STOP_WORK) n->stop = FLOW_SHUTDOWN;
}

static void settle_reply(ServeNotice *n, Variant id) {
  n->settled = SETTLE_CONFIRMED;
  FILL(n->receipt,"classified-success");
  if (id == DENY_SETTLE || id == REFRESH_DOWN) {
    n->settled = SETTLE_DENIED;
    FILL(n->receipt,"classified-denial");
  }
  if (id == PENDING) {
    n->settled = SETTLE_PENDING;
    FILL(n->receipt,"classified-pending");
  }
  if (id == DROPPED) n->ok = 0;
  if (id == BAD_SETTLE) n->settled = SETTLE_UNRESOLVED;
  if (id == SHORT_RECEIPT) n->receipt.len = 0;
  if (id == LONG_RECEIPT) n->receipt.len = sizeof n->receipt.bytes+1;
  if (id == LATE_LOSS) n->stop = FLOW_LOST;
  if (id == LATE_CANCEL) n->stop = FLOW_CANCEL;
  if (id == LATE_STOP) n->stop = FLOW_SHUTDOWN;
  if (id == LATE_PRICE) n->price = observation(ROSE,'Q');
}
