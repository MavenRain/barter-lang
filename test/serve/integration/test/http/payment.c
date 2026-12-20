/* Test client only. No production header or facilitator code. */
#define _DARWIN_C_SOURCE
#include "payment.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>

static const char *tool_label(ExampleTool tool) {
  switch (tool) {
    case EXAMPLE_CHECK: return "check";
    case EXAMPLE_FMT: return "fmt";
    case EXAMPLE_EXPLAIN: return "explain";
    case EXAMPLE_LIST: return "list-base";
    case EXAMPLE_LAW: return "show-law";
  }
  return NULL;
}

int fixture_ticket(Ticket *t, Carrier kind, ExampleTool tool,
                   uint64_t height, unsigned cents, uint64_t when) {
  if (!t || (kind != VIA_DIRECT && kind != VIA_MCP) || !tool_label(tool) ||
      !cents || cents > 20 || when < 5 || when > UINT64_MAX-50) return 0;
  memset(t,0,sizeof *t);
  t->tool = tool;
  t->carrier = kind;
  t->height = height;
  t->cents = cents;
  t->after = when-5;
  t->before = when+50;
  /* Disposable, unrelated octets. No key generation or signing. */
  arc4random_buf(t->payer,sizeof t->payer);
  arc4random_buf(t->payee,sizeof t->payee);
  arc4random_buf(t->nonce,sizeof t->nonce);
  t->payer[0] = 0xb1;
  t->payee[0] = 0xd2;
  t->nonce[0] = 0x53;
  memset(t->dummy,0,sizeof t->dummy);
  t->dummy[64] = 0xfa;
  return 1;
}

int fixture_address(const unsigned char *p, size_t n, char *dst, size_t cap) {
  static const char pair[] = "0123456789abcdef";
  size_t i;
  if (!p || !dst || cap < 3 || n > (cap-3)/2) return 0;
  dst[0] = '0';
  dst[1] = 'x';
  for (i=0; i<n; ++i) {
    dst[2+2*i] = pair[p[i]>>4];
    dst[3+2*i] = pair[p[i]&15];
  }
  dst[2+2*n] = 0;
  return 1;
}

static int add(PaymentText *dst, const char *format, ...) {
  size_t avail;
  int n;
  va_list args;
  if (dst->len >= sizeof dst->data) return 0;
  avail = sizeof dst->data-dst->len;
  va_start(args,format);
  n = vsnprintf(dst->data+dst->len,avail,format,args);
  va_end(args);
  if (n < 0 || (size_t)n >= avail) return 0;
  dst->len += (size_t)n;
  return 1;
}

static int requirements(const Ticket *t, int selection, PaymentText *dst) {
  char payee[43];
  return fixture_address(t->payee,20,payee,sizeof payee) &&
    add(dst,"{\"scheme\":\"exact\",\"network\":\"eip155:84532\","
            "\"amount\":\"%u\",\"asset\":\"0x036CbD53842c5426634e7929541eC2318f3dCF7e\","
            "\"payTo\":\"%s\",\"maxTimeoutSeconds\":60,"
            "\"extra\":{\"name\":\"USDC\",\"version\":\"2\"%s%s}}",
        t->cents*10000u, payee,
        selection && t->omit_method ? "" : ",\"assetTransferMethod\":\"eip3009\"",
        selection && t->omit_flow ? "" : ",\"paymentFlow\":\"authorization\"");
}

static int price_info(const Ticket *t, PaymentText *dst) {
  return add(dst,
    "\"extensions\":{\"barter-price\":{\"info\":{\"height\":\"%llu\","
    "\"cents\":%u,\"tool\":\"%s\"},\"schema\":{\"type\":\"object\","
    "\"properties\":{\"height\":{\"type\":\"string\",\"maxLength\":20,"
    "\"pattern\":\"^(0|[1-9][0-9]{0,19})$\"},"
    "\"cents\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":20},"
    "\"tool\":{\"type\":\"string\",\"enum\":[\"check\",\"fmt\",\"explain\","
    "\"list-base\",\"show-law\"]}},\"required\":[\"height\",\"cents\",\"tool\"],"
    "\"additionalProperties\":false}}}",(unsigned long long)t->height,t->cents,
    tool_label(t->tool));
}

static int resource(const Ticket *t, PaymentText *dst, int description) {
  return add(dst,"\"resource\":{\"url\":\"%s/%s\"%s},",
    t->carrier == VIA_DIRECT ? "https://author.invalid" : "mcp://tool",
    tool_label(t->tool),
    description ? ",\"mimeType\":\"application/json\","
      "\"description\":\"One authoring call. Completed check and fmt diagnostics are billable.\"" : "");
}

static int payload(const Ticket *t, const unsigned char signature[65], PaymentText *dst) {
  char payer[43], payee[43], nonce[67], hex[133];
  return fixture_address(t->payer,20,payer,sizeof payer) &&
         fixture_address(t->payee,20,payee,sizeof payee) &&
         fixture_address(t->nonce,32,nonce,sizeof nonce) &&
         fixture_address(signature,65,hex,sizeof hex) &&
         add(dst,"{\"x402Version\":2,") &&
         (t->omit_resource || resource(t,dst,0)) &&
         add(dst,"\"accepted\":") && requirements(t,1,dst) &&
         add(dst,",\"payload\":{\"signature\":\"%s\",\"authorization\":{"
                 "\"from\":\"%s\",\"to\":\"%s\",\"value\":\"%u\","
                 "\"validAfter\":\"%llu\",\"validBefore\":\"%llu\","
                 "\"nonce\":\"%s\"}},",hex,payer,payee,t->cents*10000u,
                 (unsigned long long)t->after,(unsigned long long)t->before,nonce) &&
         price_info(t,dst) && add(dst,"}");
}

static int initial(const Ticket *t, PaymentText *dst) {
  if (!t || !dst || !tool_label(t->tool) || !t->cents || t->cents>20 ||
      (t->carrier != VIA_DIRECT && t->carrier != VIA_MCP)) return 0;
  dst->len = 0;
  return 1;
}

int fixture_payload(const Ticket *t, PaymentText *dst) {
  return initial(t,dst) && payload(t,t->dummy,dst);
}

int fixture_signed_payload(const Ticket *t, const unsigned char signature[65], PaymentText *dst) {
  return initial(t,dst) && signature && (signature[64] == 27 || signature[64] == 28) &&
         payload(t,signature,dst);
}

int fixture_exchange(const Ticket *t, PaymentText *dst) {
  return initial(t,dst) && add(dst,"{\"x402Version\":2,\"paymentPayload\":") &&
         payload(t,t->dummy,dst) && add(dst,",\"paymentRequirements\":") &&
         requirements(t,0,dst) && add(dst,"}");
}

int fixture_offer(const Ticket *t, PaymentText *dst) {
  return initial(t,dst) && add(dst,"{\"x402Version\":2,") && resource(t,dst,1) &&
         add(dst,"\"accepts\":[") && requirements(t,0,dst) && add(dst,"],") &&
         price_info(t,dst) && add(dst,"}");
}
