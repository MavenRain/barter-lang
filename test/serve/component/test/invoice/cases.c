/* Test-only independent x402 v2 client. Never link a subject writer into
   the input builder or use a subject JSON parser to predict the output. */
#include "contract.h"
#include "../http/payment.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define SPAN(s) (McpSpan){(s), sizeof(s)-1}
#define CHECK(x) do { if (!(x)) { \
  fprintf(stderr, "invoice failure %s:%d at %u\n", __FILE__, __LINE__, serial); \
  exit(1); \
} } while (0)
#define FILL(field, literal) do { \
  CHECK(sizeof(literal)-1 <= sizeof (field).bytes); \
  memcpy((field).bytes, (literal), sizeof(literal)-1); \
  (field).len = sizeof(literal)-1; \
} while (0)
#define EQUALS(field, s) ((field).len == strlen(s) && \
  (field).len <= sizeof (field).bytes && !memcmp((field).bytes, (s), (field).len))
#define NOW ((uint64_t)1000)
static const unsigned char coin[20] = {
  3,108,189,83,132,44,84,38,99,78,121,41,84,30,194,49,143,61,207,126
};
static const char *const names[] = {"check","fmt","explain","list-base","show-law"};
static const McpTool tools[] = {MCP_CHECK,MCP_FMT,MCP_EXPLAIN,MCP_LIST_BASE,MCP_SHOW_LAW};
static unsigned serial, roundtrips, offer_checks, requotes, malformed, windows, allowed;
static Ticket ticket;
static PaymentText payload, expected, changed;
static ServeConfig config;
static ServeQuote quote;
static ServeInvoice invoice;
static ServeSelection selection;

static void setup(ServeConfig *c, ServeQuote *q, const Ticket *t) {
  memset(c, 0, sizeof *c);
  memset(q, 0, sizeof *q);
  FILL(c->origin, "https://author.invalid");
  FILL(c->profile.network, "eip155:84532");
  FILL(c->profile.domain_name, "USDC");
  FILL(c->profile.domain_version, "2");
  memcpy(c->profile.asset.bytes, coin, 20);
  c->profile.decimals = 6;
  memcpy(c->recipient.bytes, t->payee, 20);
  q->tool = tools[t->tool-1];
  q->cents = t->cents;
  int n = snprintf(q->height, sizeof q->height, "%llu", (unsigned long long)t->height);
  CHECK(n > 0 && (size_t)n < sizeof q->height);
  n = snprintf(q->amount, sizeof q->amount, "%u0000", t->cents);
  CHECK(n > 0 && (size_t)n < sizeof q->amount);
}

static void issue(const Ticket *t, ServeInvoice *out) {
  setup(&config, &quote, t);
  memset(out, 0x5c, sizeof *out);
  CHECK(serve_invoice(&config, t->carrier == VIA_DIRECT ? SERVE_DIRECT : SERVE_MCP,
                      &quote, out) == 1);
  memset(&config, 0xcc, sizeof config);
  memset(&quote, 0xdd, sizeof quote);
}

static int cleared(const void *p, size_t n) {
  const unsigned char *bytes = p;
  for (size_t i = 0; i < n; ++i) if (bytes[i]) return 0;
  return 1;
}

#include "inspect.inc"
#include "serialize.inc"
#include "matrix.inc"
#include "changes.inc"
#include "retry.inc"
#include "window.inc"
#include "profile.inc"
#include "other-profile.inc"

int main(void) {
  matrix();
  retries();
  window();
  invalid_offer();
  profile();
  printf("invoices %u offers %u ready %u invalid %u window %u requote %u\n",
         roundtrips, offer_checks, allowed, malformed, windows, requotes);
  other_profile();
  return ferror(stdout) || fflush(stdout) != 0;
}
