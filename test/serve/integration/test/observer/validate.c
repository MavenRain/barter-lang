/* Local stub only. Independent of the C client's writers, the production
   payment reader, the authoring parser and all production profiles. */
#include "stub.h"
#include <string.h>
#include "read.inc"

static const char *const tools[] = {"check","fmt","explain","list-base","show-law"};
static const unsigned char sepolia[20] = {
  0x03,0x6c,0xbd,0x53,0x84,0x2c,0x54,0x26,0x63,0x4e,
  0x79,0x29,0x54,0x1e,0xc2,0x31,0x8f,0x3d,0xcf,0x7e
};

static int fixture_schema(Reader *r, Element *schema) {
  static const char *const required[] = {"height","cents","tool"};
  Element *props = member(r,schema,"properties",MAP);
  Element *price = member(r,props,"cents",MAP);
  Element *height = member(r,props,"height",MAP);
  Element *tool = member(r,props,"tool",MAP);
  return tag(r,schema,"type","object") &&
         member(r,schema,"additionalProperties",NO) &&
         array_names(r,schema,"required",required,3) &&
         tag(r,price,"type","integer") && number(r,price,"minimum",WHOLE,1) &&
         number(r,price,"maximum",WHOLE,20) &&
         tag(r,height,"type","string") && number(r,height,"maxLength",WHOLE,20) &&
         tag(r,height,"pattern","^(0|[1-9][0-9]{0,19})$") &&
         tag(r,tool,"type","string") && array_names(r,tool,"enum",tools,5);
}

static int quote_context(Reader *r, Element *payment, const Ticket *t) {
  Element *ext = member(r,payment,"extensions",MAP);
  Element *price = member(r,ext,"barter-price",MAP);
  Element *info = member(r,price,"info",MAP);
  return number(r,info,"height",TEXT,t->height) &&
         number(r,info,"cents",WHOLE,t->cents) &&
         tag(r,info,"tool",tools[t->tool-1]) &&
         fixture_schema(r,member(r,price,"schema",MAP));
}

static int same_resource(Reader *r, Element *payment, const Ticket *t) {
  const char *prefix = t->carrier == VIA_DIRECT ? "https://author.invalid/" : "mcp://tool/";
  const char *name = tools[t->tool-1];
  Element *object, *url;
  size_t n;
  if (t->omit_resource) return 1;
  object = member(r,payment,"resource",MAP);
  url = member(r,object,"url",TEXT);
  n = strlen(prefix);
  return url && url->value.size == n+strlen(name) &&
         !memcmp(url->value.bytes,prefix,n) &&
         !memcmp(url->value.bytes+n,name,strlen(name));
}

static int terms(Reader *r, Element *o, const Ticket *t, int accepted) {
  Element *extra = member(r,o,"extra",MAP);
  return tag(r,o,"network","eip155:84532") && tag(r,o,"scheme","exact") &&
         octets(r,o,"asset",sepolia,20) && octets(r,o,"payTo",t->payee,20) &&
         number(r,o,"amount",TEXT,UINT64_C(10000)*t->cents) &&
         number(r,o,"maxTimeoutSeconds",WHOLE,60) &&
         tag(r,extra,"version","2") && tag(r,extra,"name","USDC") &&
         ((accepted && t->omit_flow) || tag(r,extra,"paymentFlow","authorization")) &&
         ((accepted && t->omit_method) || tag(r,extra,"assetTransferMethod","eip3009"));
}

static int authorization(Reader *r, Element *payload, const Ticket *t) {
  Element *a = member(r,payload,"authorization",MAP);
  return octets(r,payload,"signature",t->dummy,65) &&
         octets(r,a,"from",t->payer,20) && octets(r,a,"to",t->payee,20) &&
         octets(r,a,"nonce",t->nonce,32) &&
         number(r,a,"validBefore",TEXT,t->before) &&
         number(r,a,"validAfter",TEXT,t->after) &&
         number(r,a,"value",TEXT,UINT64_C(10000)*t->cents);
}

int stub_valid(const Ticket *t, const unsigned char *body, size_t n) {
  Reader r = {0};
  Element *root = r.nodes, *payment;
  unsigned i;
  if (!t || !body || !n || n>TEST_BODY || t->tool < EXAMPLE_CHECK ||
      t->tool > EXAMPLE_LAW || t->cents < 1 || t->cents > 20 ||
      (t->carrier != VIA_DIRECT && t->carrier != VIA_MCP)) return 0;
  r.next = body;
  r.remaining = n;
  if (!parse_part(&r,NULL,(Part){NULL,0},1)) return 0;
  skip_space(&r);
  if (r.remaining || !number(&r,root,"x402Version",WHOLE,2)) return 0;
  payment = member(&r,root,"paymentPayload",MAP);
  if (!number(&r,payment,"x402Version",WHOLE,2) ||
      !same_resource(&r,payment,t) || !quote_context(&r,payment,t) ||
      !terms(&r,member(&r,payment,"accepted",MAP),t,1) ||
      !authorization(&r,member(&r,payment,"payload",MAP),t) ||
      !terms(&r,member(&r,root,"paymentRequirements",MAP),t,0)) return 0;
  /* Every field and list item is required to have an actual consumer.
     This includes the two requirements objects and the entire schema. */
  for (i=1; i<r.used; ++i) if (!r.nodes[i].consumed) return 0;
  return 1;
}
