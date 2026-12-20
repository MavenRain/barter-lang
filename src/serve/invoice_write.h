/* This local schema is sent as data and checked as a closed JSON value.
   Its height pattern does not replace the unsigned integer bound. */
static const char price_schema[] =
  "{\"type\":\"object\",\"properties\":{"
    "\"height\":{\"type\":\"string\",\"maxLength\":20,"
      "\"pattern\":\"^(0|[1-9][0-9]{0,19})$\"},"
    "\"cents\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":20},"
    "\"tool\":{\"type\":\"string\",\"enum\":["
      "\"check\",\"fmt\",\"explain\",\"list-base\",\"show-law\"]}},"
    "\"required\":[\"height\",\"cents\",\"tool\"],\"additionalProperties\":false}";

static void write_requirements(McpWriter *w, const ServeInvoice *invoice) {
  const char *asset = contract_spelling(invoice);
  if (!asset) {
    w->failed = 1;
    return;
  }
  mcp_put(w, "{\"scheme\":\"exact\",\"network\":");
  mcp_quote(w, VIEW(invoice->network));
  mcp_put(w, ",\"amount\":");
  mcp_string(w, invoice->quote.amount);
  mcp_put(w, ",\"asset\":");
  mcp_string(w, asset);
  mcp_put(w, ",\"payTo\":");
  payment_put_hex(w, invoice->recipient.bytes, sizeof invoice->recipient.bytes);
  mcp_put(w, ",\"maxTimeoutSeconds\":60,\"extra\":{\"name\":");
  mcp_quote(w, VIEW(invoice->name));
  mcp_put(w, ",\"version\":");
  mcp_quote(w, VIEW(invoice->version));
  mcp_put(w, ",\"assetTransferMethod\":\"eip3009\",\"paymentFlow\":\"authorization\"}}");
}

static void write_context(McpWriter *w, const ServeQuote *q) {
  char cents[3];
  int n = snprintf(cents, sizeof cents, "%u", q->cents);
  if (n <= 0 || (size_t)n >= sizeof cents) {
    w->failed = 1;
    return;
  }
  mcp_put(w, "\"extensions\":{\"barter-price\":{\"info\":{\"height\":");
  mcp_string(w, q->height);
  mcp_put(w, ",\"cents\":");
  mcp_put(w, cents);
  mcp_put(w, ",\"tool\":");
  mcp_string(w, tool_label(q->tool));
  mcp_put(w, "},\"schema\":");
  mcp_put(w, price_schema);
  mcp_put(w, "}}");
}

static size_t publish_invoice(McpWriter w, char *dst, size_t cap) {
  if (!dst || w.failed || w.len > cap) return 0;
  memcpy(dst, w.data, w.len);
  return w.len;
}

size_t serve_offer(const ServeInvoice *invoice, ServeOfferReason reason,
                   char *dst, size_t cap) {
  char bytes[INVOICE_CAP];
  McpWriter w = {bytes, 0, sizeof bytes, 0};
  ServeTerms terms;
  if (!current_invoice(invoice, &terms)) return 0;
  mcp_put(&w, "{\"x402Version\":2,");
  switch (reason) {
    case OFFER_UNPAID: break;
    case OFFER_VERIFY_DENIED: mcp_put(&w, "\"error\":\"Verification failed\","); break;
    case OFFER_SETTLE_DENIED: mcp_put(&w, "\"error\":\"Settlement failed\","); break;
    default: return 0;
  }
  mcp_put(&w, "\"resource\":{\"url\":");
  mcp_quote(&w, VIEW(invoice->resource));
  mcp_put(&w, ",\"mimeType\":\"application/json\",\"description\":"
              "\"One authoring call. Completed check and fmt diagnostics are billable.\"},"
              "\"accepts\":[");
  write_requirements(&w, invoice);
  mcp_put(&w, "],");
  write_context(&w, &invoice->quote);
  mcp_put(&w, "}");
  return publish_invoice(w, dst, cap);
}

size_t serve_exchange(const ServeInvoice *invoice, const ServeSelection *selection,
                      char *dst, size_t cap) {
  char bytes[EXCHANGE_CAP];
  McpWriter w = {bytes, 0, sizeof bytes, 0};
  if (serve_selected(invoice, selection) != SERVE_MATCH) return 0;
  mcp_put(&w, "{\"x402Version\":2,\"paymentPayload\":");
  mcp_append(&w, VIEW(selection->original));
  mcp_put(&w, ",\"paymentRequirements\":");
  write_requirements(&w, invoice);
  mcp_put(&w, "}");
  return publish_invoice(w, dst, cap);
}
