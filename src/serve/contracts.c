/* Pure authoring contracts. No replay state, transport or worker dependency. */
#include "serve/contracts.h"

#include <stdio.h>
#include <string.h>

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

void serve_price_feed(ServePriceReader *r, const char *bytes, size_t len) {
  if (!r || r->finished || r->failed || !len) return;
  if (!bytes || r->used >= sizeof r->bytes || len >= sizeof r->bytes - r->used ||
      memchr(bytes, 0, len)) {
    r->failed = 1;
    return;
  }
  memcpy(r->bytes + r->used, bytes, len);
  r->used += len;
}

static int decimal(const char *s, size_t len, uint64_t *out) {
  if (!len || len > 20 || (len > 1 && s[0] == '0')) return 0;
  uint64_t n = 0;
  for (size_t i = 0; i < len; ++i) {
    if (s[i] < '0' || s[i] > '9') return 0;
    unsigned digit = (unsigned)(s[i] - '0');
    if (n > (UINT64_MAX - digit) / 10) return 0;
    n = n * 10 + digit;
  }
  *out = n;
  return 1;
}

static ServePrice failure(ServePriceStatus status) {
  ServePrice p = {0};
  p.status = status;
  return p;
}

static ServePriceStatus remote_error(const char *code) {
  if (!*code || strspn(code, "abcdefghijklmnopqrstuvwxyz"
                      "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") != strlen(code))
    return SERVE_MALFORMED;
  if (!strcmp(code, "empty")) return SERVE_EMPTY;
  if (!strcmp(code, "badPrice")) return SERVE_BAD_PRICE;
  if (!strcmp(code, "io")) return SERVE_IO;
  if (!strcmp(code, "limit")) return SERVE_LIMIT;
  return SERVE_REMOTE_ERROR;
}

static int in_range(uint64_t cents) {
  return cents >= 1 && cents <= 20;
}

ServePrice serve_price_finish(ServePriceReader *r, ServeEnd end) {
  if (!r || r->finished) return failure(SERVE_MALFORMED);
  r->finished = 1;
  if (end != SERVE_CLEAN_EOF) return failure(SERVE_UNAVAILABLE);
  if (r->failed || !r->used || r->used >= sizeof r->bytes ||
      r->bytes[r->used - 1] != '\n' || memchr(r->bytes, '\n', r->used - 1))
    return failure(SERVE_MALFORMED);

  r->bytes[r->used - 1] = 0;
  const char *s = r->bytes;
  if (!strncmp(s, "error ", 6)) return failure(remote_error(s + 6));
  if (strncmp(s, "price ", 6)) return failure(SERVE_MALFORMED);
  s += 6;
  uint64_t v[8];
  for (size_t i = 0; i < COUNT(v); ++i) {
    const char *stop = strchr(s, i + 1 == COUNT(v) ? '\0' : ' ');
    if (!stop || !decimal(s, (size_t)(stop - s), &v[i]))
      return failure(SERVE_MALFORMED);
    s = stop + 1;
  }
  /* Check all six words before narrowing, including inactive prices. */
  for (size_t i = 2; i < COUNT(v); ++i)
    if (!in_range(v[i])) return failure(SERVE_OUT_OF_RANGE);

  ServePrice p = {
    SERVE_PRICE_OK, v[0], v[1],
    {(unsigned)v[2], (unsigned)v[3], (unsigned)v[4]},
    {(unsigned)v[5], (unsigned)v[6], (unsigned)v[7]}
  };
  return p;
}

static const struct {
  McpTool tool;
  const char *name;
} offered[] = {
  {MCP_CHECK, "check"}, {MCP_FMT, "fmt"}, {MCP_EXPLAIN, "explain"},
  {MCP_LIST_BASE, "list-base"}, {MCP_SHOW_LAW, "show-law"}
};

static int known(McpTool tool) {
  for (size_t i = 0; i < COUNT(offered); ++i)
    if (offered[i].tool == tool) return 1;
  return 0;
}

static int is(McpSpan s, const char *name) {
  return s.data && s.len == strlen(name) && !memcmp(s.data, name, s.len);
}

static int valid_tiers(ServeTiers t) {
  return in_range(t.low) && in_range(t.build) && in_range(t.exports);
}

static unsigned atoms(unsigned cents) {
  return cents * 10000u;
}

int serve_quote(const ServePrice *p, McpSpan name, ServeQuote *out) {
  if (!out) return 0;
  *out = (ServeQuote){0};
  if (!p || p->status != SERVE_PRICE_OK ||
      !valid_tiers(p->current) || !valid_tiers(p->next))
    return 0;
  for (size_t i = 0; i < COUNT(offered); ++i) {
    if (!is(name, offered[i].name)) continue;
    ServeQuote q = {0};
    q.tool = offered[i].tool;
    /* An amendment at h first applies at a strictly greater height. */
    q.cents = p->head > p->at ? p->next.low : p->current.low;
    int h = snprintf(q.height, sizeof q.height, "%llu", (unsigned long long)p->head);
    int a = snprintf(q.amount, sizeof q.amount, "%u", atoms(q.cents));
    if (h <= 0 || (size_t)h >= sizeof q.height || a <= 0 || (size_t)a >= sizeof q.amount)
      return 0;
    *out = q;
    return 1;
  }
  return 0;
}

static int valid_quote(const ServeQuote *q) {
  const char *h = memchr(q->height, 0, sizeof q->height);
  const char *a = memchr(q->amount, 0, sizeof q->amount);
  uint64_t height, amount;
  return h && a && known(q->tool) && in_range(q->cents) &&
         decimal(q->height, (size_t)(h - q->height), &height) &&
         decimal(q->amount, (size_t)(a - q->amount), &amount) &&
         amount == atoms(q->cents);
}

static int present(McpSpan s) {
  return s.data && s.len && !memchr(s.data, 0, s.len);
}

static int omitted(McpSpan s) {
  return !s.data && !s.len;
}

static int same(McpSpan a, McpSpan b) {
  return a.len == b.len && !memcmp(a.data, b.data, a.len);
}

static int same_address(ServeAddress a, ServeAddress b) {
  return !memcmp(a.bytes, b.bytes, sizeof a.bytes);
}

static int valid_terms(const ServeTerms *t) {
  static const ServeAddress zero = {{0}};
  return t && valid_quote(&t->quote) && t->timeout_seconds &&
         present(t->network) && present(t->scheme) && present(t->resource) &&
         present(t->domain_name) && present(t->domain_version) &&
         (omitted(t->method) || present(t->method)) &&
         (omitted(t->flow) || present(t->flow)) &&
         !same_address(t->asset, zero) && !same_address(t->recipient, zero);
}

/* Only one supported scheme profile. Omitted fields and their explicit
   defaults have the same meaning. A different profile cannot match. */
static int exact(const ServeTerms *t) {
  return is(t->scheme, "exact") &&
         (omitted(t->method) || is(t->method, "eip3009")) &&
         (omitted(t->flow) || is(t->flow, "authorization"));
}

ServeDecision serve_at_payment(const ServeTerms *current, const ServeTerms *paid) {
  if (!valid_terms(current) || !exact(current) || !valid_terms(paid))
    return SERVE_BLOCKED;

  /* Both amounts were checked against cents. Height is context only. */
  if (!exact(paid) || current->quote.tool != paid->quote.tool ||
      current->quote.cents != paid->quote.cents ||
      current->timeout_seconds != paid->timeout_seconds ||
      !same(current->network, paid->network) ||
      !same_address(current->asset, paid->asset) ||
      !same_address(current->recipient, paid->recipient) ||
      !same(current->domain_name, paid->domain_name) ||
      !same(current->domain_version, paid->domain_version) ||
      !same(current->resource, paid->resource))
    return SERVE_REQUOTE;
  return SERVE_MATCH;
}

int serve_billable(McpTool tool, ServeEvaluation result) {
  if (!known(tool)) return 0;
  switch (result.kind) {
    case SERVE_ANSWER:
      return result.outcome == MCP_SUCCESS;
    case SERVE_CHECK_DIAGNOSTIC:
      return tool == MCP_CHECK && result.outcome == MCP_TOOL_ERROR;
    case SERVE_FMT_DIAGNOSTIC:
      return tool == MCP_FMT && result.outcome == MCP_TOOL_ERROR;
    case SERVE_INCOMPLETE:
    case SERVE_LOOKUP_MISS:
    case SERVE_INVALID_CALL:
    case SERVE_MALFORMED_RESULT:
    case SERVE_CANCELLED:
    case SERVE_TIMEOUT:
      return 0;
  }
  return 0;
}

ServeDecision serve_before_settlement(const ServeTerms *verified,
                                      ServeEvaluation result,
                                      const ServeTerms *current) {
  if (!verified || !serve_billable(verified->quote.tool, result))
    return SERVE_BLOCKED;
  return serve_at_payment(current, verified);
}

ServeChallenge serve_challenge(ServeCarrier carrier, ServeRequest request) {
  if (carrier == SERVE_DIRECT)
    return request == SERVE_TOOL_CALL ? SERVE_HTTP_402 : SERVE_REJECT;
  if (carrier != SERVE_MCP) return SERVE_REJECT;
  switch (request) {
    case SERVE_TOOL_CALL:
      return SERVE_MCP_TOOL_ERROR;
    case SERVE_DISCOVERY:
    case SERVE_HANDSHAKE:
    case SERVE_LIST_TOOLS:
    case SERVE_LIFECYCLE:
      return SERVE_FREE;
    case SERVE_INVALID_REQUEST:
      return SERVE_REJECT;
  }
  return SERVE_REJECT;
}
