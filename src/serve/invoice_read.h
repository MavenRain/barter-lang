#define NAMES(a) (a), sizeof(a) / sizeof((a)[0])
#include "invoice_schema.h"

static int transfer_address(const McpValue *v, ServeAddress *address) {
  static const ServeAddress zero = {{0}};
  return payment_hex(v, address->bytes, sizeof address->bytes) &&
         memcmp(address->bytes, zero.bytes, sizeof zero.bytes);
}

static int payment_extra(const McpValue *extra, ServeInvoice *i) {
  static const char *const keys[] = {
    "name", "version", "assetTransferMethod", "paymentFlow"
  };
  const McpValue *method, *flow;
  if (!payment_object(extra, NAMES(keys))) return 0;
  method = mcp_get(extra, "assetTransferMethod");
  flow = mcp_get(extra, "paymentFlow");
  return ASSIGN(i->name, payment_text(mcp_get(extra, "name"))) &&
         ASSIGN(i->version, payment_text(mcp_get(extra, "version"))) &&
         (!method || ASSIGN(i->method, payment_text(method))) &&
         (!flow || ASSIGN(i->flow, payment_text(flow)));
}

static int payment_resource(const McpValue *resource, ServeInvoice *i) {
  static const char *const keys[] = {"url", "mimeType", "description"};
  const McpValue *type, *description;
  if (!resource) return 1;
  if (!payment_object(resource, NAMES(keys))) return 0;
  type = mcp_get(resource, "mimeType");
  description = mcp_get(resource, "description");
  return (!type || mcp_is(type, "application/json")) &&
         (!description || mcp_is(description,
             "One authoring call. Completed check and fmt diagnostics are billable.")) &&
         ASSIGN(i->resource, payment_text(mcp_get(resource, "url")));
}

static int payment_requirements(const McpValue *v, ServeInvoice *i) {
  static const char *const keys[] = {
    "scheme", "network", "amount", "asset", "payTo", "maxTimeoutSeconds", "extra"
  };
  McpSpan amount, network;
  uint64_t atoms, timeout, chain;
  if (!payment_object(v, NAMES(keys))) return 0;
  amount = payment_text(mcp_get(v, "amount"));
  network = payment_text(mcp_get(v, "network"));
  if (!payment_decimal(amount, &atoms) || atoms != i->quote.cents * 10000u ||
      amount.len >= sizeof i->quote.amount ||
      network.len <= 7 || memcmp(network.data, "eip155:", 7) ||
      !payment_decimal((McpSpan){network.data + 7, network.len - 7}, &chain) || !chain ||
      !payment_integer(mcp_get(v, "maxTimeoutSeconds"), &timeout) ||
      !timeout || timeout > UINT32_MAX) return 0;
  i->timeout_seconds = (unsigned)timeout;
  memcpy(i->quote.amount, amount.data, amount.len);
  i->quote.amount[amount.len] = 0;
  return ASSIGN(i->scheme, payment_text(mcp_get(v, "scheme"))) &&
         ASSIGN(i->network, network) &&
         transfer_address(mcp_get(v, "asset"), &i->asset) &&
         transfer_address(mcp_get(v, "payTo"), &i->recipient) &&
         payment_extra(mcp_get(v, "extra"), i);
}

static int transfer_shape(const McpValue *payload, ServeSelection *s) {
  static const char *const keys[] = {"signature", "authorization"};
  static const char *const fields[] = {
    "from", "to", "value", "validAfter", "validBefore", "nonce"
  };
  const McpValue *a;
  ServeAddress recipient;
  const char *amount = s->accepted.quote.amount;
  if (!payment_object(payload, NAMES(keys)) ||
      !payment_hex(mcp_get(payload, "signature"), NULL, 65)) return 0;
  a = mcp_get(payload, "authorization");
  return payment_object(a, NAMES(fields)) &&
         transfer_address(mcp_get(a, "from"), &s->payer) &&
         transfer_address(mcp_get(a, "to"), &recipient) &&
         !memcmp(recipient.bytes, s->accepted.recipient.bytes, sizeof recipient.bytes) &&
         mcp_is(mcp_get(a, "value"), amount) &&
         payment_hex(mcp_get(a, "nonce"), s->nonce, sizeof s->nonce) &&
         payment_decimal(payment_text(mcp_get(a, "validAfter")), &s->after) &&
         payment_decimal(payment_text(mcp_get(a, "validBefore")), &s->before) &&
         s->after < s->before;
}

ServeSelectionResult serve_selection(McpSpan payment, uint64_t now, ServeSelection *out) {
  static const char *const fields[] = {
    "x402Version", "resource", "accepted", "extensions", "payload"
  };
  McpDocument doc;
  const McpValue *root = &doc.nodes[0];
  ServeSelection s = {0};
  char bytes[INVOICE_CAP];
  uint64_t version;
  if (!out) return SELECTION_INVALID;
  memset(out, 0, sizeof *out);
  if (!payment.data || !payment.len || payment.len > sizeof bytes) return SELECTION_INVALID;
  if (!payment_parse(&doc, bytes, payment) ||
      !payment_object(root, NAMES(fields)) ||
      !payment_integer(mcp_get(root, "x402Version"), &version) || version != 2 ||
      !quote_context(mcp_get(root, "extensions"), &s.accepted.quote) ||
      !payment_resource(mcp_get(root, "resource"), &s.accepted) ||
      !payment_requirements(mcp_get(root, "accepted"), &s.accepted) ||
      !transfer_shape(mcp_get(root, "payload"), &s)) return SELECTION_INVALID;
  if (now <= s.after || now >= s.before || s.before - now > 60)
    return SELECTION_OUTSIDE_WINDOW;
  memcpy(s.original.bytes, payment.data, payment.len);
  s.original.len = payment.len;
  *out = s;
  return SELECTION_READY;
}
