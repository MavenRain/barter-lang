#include "serve/invoice.h"
#include "payment_bytes.h"
#include <stdio.h>

/* A quote is context for one of the already validated authoring calls. */
static const char *tool_label(McpTool tool) {
  switch (tool) {
    case MCP_CHECK: return "check";
    case MCP_FMT: return "fmt";
    case MCP_EXPLAIN: return "explain";
    case MCP_LIST_BASE: return "list-base";
    case MCP_SHOW_LAW: return "show-law";
  }
  return NULL;
}

static McpSpan invoice_span(const char *bytes, size_t n, size_t cap) {
  return n && n <= cap ? (McpSpan){bytes, n} : (McpSpan){0};
}

#define VIEW(field) invoice_span((field).bytes, (field).len, sizeof (field).bytes)

static int invoice_terms(const ServeInvoice *i, ServeTerms *t) {
  if (!i || i->method.len > sizeof i->method.bytes ||
      i->flow.len > sizeof i->flow.bytes ||
      i->resource.len > sizeof i->resource.bytes) return 0;
  t->quote = i->quote;
  t->asset = i->asset;
  t->recipient = i->recipient;
  t->timeout_seconds = i->timeout_seconds;
  t->resource = VIEW(i->resource);
  t->domain_name = VIEW(i->name);
  t->domain_version = VIEW(i->version);
  t->network = VIEW(i->network);
  t->scheme = VIEW(i->scheme);
  t->method = VIEW(i->method);
  t->flow = VIEW(i->flow);
  return 1;
}

/* The two spellings are Circle's public token contracts. A caller's
   address always comes from the validated configuration. */
static const char *contract_spelling(const ServeInvoice *i) {
  const char *spelling;
  ServeAddress expected;
  McpValue text = {0};
  if (mcp_equal(VIEW(i->network), "eip155:8453") &&
      mcp_equal(VIEW(i->name), "USD Coin"))
    spelling = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  else if (mcp_equal(VIEW(i->network), "eip155:84532") &&
           mcp_equal(VIEW(i->name), "USDC"))
    spelling = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
  else return NULL;
  text.kind = MCP_STRING;
  text.text = (McpSpan){spelling, strlen(spelling)};
  if (!mcp_equal(VIEW(i->version), "2") ||
      !payment_hex(&text, expected.bytes, sizeof expected.bytes) ||
      memcmp(i->asset.bytes, expected.bytes, sizeof expected.bytes)) return NULL;
  return spelling;
}

static int current_invoice(const ServeInvoice *i, ServeTerms *t) {
  return invoice_terms(i, t) && i->timeout_seconds == 60 &&
         i->method.len && i->flow.len && contract_spelling(i) &&
         serve_at_payment(t, t) == SERVE_MATCH;
}

static int invoice_copy(char *dst, size_t *length, size_t cap, McpSpan text) {
  if (!text.data || !text.len || text.len > cap ||
      memchr(text.data, 0, text.len)) return 0;
  memcpy(dst, text.data, text.len);
  *length = text.len;
  return 1;
}

#define ASSIGN(field, text) invoice_copy((field).bytes, &(field).len, sizeof (field).bytes, text)
#define CONSTANT(str) ((McpSpan){str, sizeof(str) - 1})

int serve_invoice(const ServeConfig *config, ServeCarrier carrier,
                  const ServeQuote *quote, ServeInvoice *out) {
  ServeInvoice next = {0};
  ServeTerms terms;
  const char *tool;
  McpSpan base;
  if (!out) return 0;
  memset(out, 0, sizeof *out);
  if (!config || !quote || config->profile.decimals != 6 ||
      !(tool = tool_label(quote->tool)) ||
      (carrier != SERVE_DIRECT && carrier != SERVE_MCP)) return 0;
  next.quote = *quote;
  next.asset = config->profile.asset;
  next.recipient = config->recipient;
  next.timeout_seconds = 60;
  base = carrier == SERVE_DIRECT ? VIEW(config->origin) : CONSTANT("mcp://tool");
  if (!ASSIGN(next.resource, base) || base.len + 1 + strlen(tool) > RESOURCE_CAP ||
      !ASSIGN(next.network, VIEW(config->profile.network)) ||
      !ASSIGN(next.name, VIEW(config->profile.domain_name)) ||
      !ASSIGN(next.version, VIEW(config->profile.domain_version)) ||
      !ASSIGN(next.scheme, CONSTANT("exact")) ||
      !ASSIGN(next.method, CONSTANT("eip3009")) ||
      !ASSIGN(next.flow, CONSTANT("authorization"))) return 0;
  next.resource.bytes[base.len] = '/';
  memcpy(next.resource.bytes + base.len + 1, tool, strlen(tool));
  next.resource.len += 1 + strlen(tool);
  if (!current_invoice(&next, &terms)) return 0;
  *out = next;
  return 1;
}

ServeDecision serve_selected(const ServeInvoice *invoice, const ServeSelection *paid) {
  ServeTerms current, selection;
  if (!current_invoice(invoice, &current) || !paid ||
      !paid->original.len || paid->original.len > sizeof paid->original.bytes ||
      !invoice_terms(&paid->accepted, &selection)) return SERVE_BLOCKED;
  if (!paid->accepted.resource.len) selection.resource = current.resource;
  return serve_at_payment(&current, &selection);
}

#include "invoice_write.h"
#include "invoice_read.h"
