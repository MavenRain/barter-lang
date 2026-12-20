static void inspect(const ServeInvoice *v, const Ticket *t, int selected) {
  char resource[64];
  int n = snprintf(resource, sizeof resource, "%s/%s",
    t->carrier == VIA_DIRECT ? "https://author.invalid" : "mcp://tool", names[t->tool-1]);
  CHECK(n > 0 && (size_t)n < sizeof resource);
  setup(&config, &quote, t);
  CHECK(v->quote.tool == quote.tool && v->quote.cents == quote.cents &&
        !memcmp(v->quote.amount, quote.amount, sizeof quote.amount) &&
        !memcmp(v->quote.height, quote.height, sizeof quote.height));
  CHECK(EQUALS(v->scheme, "exact") && EQUALS(v->network, "eip155:84532"));
  CHECK(EQUALS(v->name, "USDC") && EQUALS(v->version, "2"));
  CHECK(!memcmp(v->asset.bytes, coin, 20) && !memcmp(v->recipient.bytes, t->payee, 20));
  CHECK(v->timeout_seconds == 60);
  CHECK(EQUALS(v->method, selected && t->omit_method ? "" : "eip3009"));
  CHECK(EQUALS(v->flow, selected && t->omit_flow ? "" : "authorization"));
  CHECK(EQUALS(v->resource, selected && t->omit_resource ? "" : resource));
}

static void inspect_selection(const Ticket *t, const PaymentText *src) {
  inspect(&selection.accepted, t, 1);
  CHECK(!memcmp(selection.payer.bytes, t->payer, 20));
  CHECK(!memcmp(selection.nonce, t->nonce, 32));
  CHECK(selection.after == t->after && selection.before == t->before);
  CHECK(selection.original.len == src->len && src->len <= sizeof selection.original.bytes &&
        !memcmp(selection.original.bytes, src->data, src->len));
}

static void read_selection(const PaymentText *p, uint64_t when, ServeSelectionResult verdict) {
  static char copy[TEST_BODY + 1];
  CHECK(p->len <= TEST_BODY);
  memcpy(copy, p->data, p->len);
  memset(&selection, 0xa7, sizeof selection);
  CHECK(serve_selection((McpSpan){copy, p->len}, when, &selection) == verdict);
  CHECK(!memcmp(copy, p->data, p->len));
  memset(copy, '!', p->len);
  switch (verdict) {
    case SELECTION_INVALID: ++malformed; break;
    case SELECTION_OUTSIDE_WINDOW: ++windows; break;
    case SELECTION_READY: ++allowed; break;
  }
  if (verdict != SELECTION_READY) CHECK(cleared(&selection, sizeof selection));
}
