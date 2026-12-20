/* Fixed, deliberately synthetic facts. The subject may only interpret
   complete HTTP exchanges. Transport errors have no JSON verdict. */
#include "contract.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define N(a) (sizeof(a)/sizeof((a)[0]))
#define CHECK(x) do { if (!(x)) { \
  fprintf(stderr,"receipt assertion %s:%d case %u\n",__FILE__,__LINE__,seen); \
  exit(1); \
} } while (0)

#define NETWORK "\"network\":\"eip155:84532\""
#define PAYER "\"payer\":\"0xb1000000000000000000000000000000000000ab\""
#define CAPS "\"payer\":\"0xB1000000000000000000000000000000000000AB\""
#define OTHER "\"payer\":\"0xb1000000000000000000000000000000000000aa\""
#define PAID "\"amount\":\"20000\""
#define HEXA "74eeccaa00112233445566778899aabb"
#define HEXB "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
#define TX "\"transaction\":\"0x" HEXA HEXB "\""
#define EMPTY "\"transaction\":\"\""
#define OK "\"success\":true"
#define NO "\"success\":false"
#define SIG "\"invalid_exact_evm_payload_signature\""
#define REFUSAL "\"errorReason\":" SIG
#define WAIT "\"errorReason\":\"settlement_pending\""
#define BAD "\"errorMessage\":\"upstream-private-sentinel\""
#define META "\"extensions\":{\"local\":{\"debug\":\"upstream-private-sentinel\"}}"
#define SIMPLE "{" OK "," TX "," NETWORK "}"
#define FULL "{" OK "," TX "," NETWORK "," PAYER "," PAID "}"
#define DENIED "{" NO "," EMPTY "," NETWORK "," REFUSAL "}"
#define PENDING "{" NO "," TX "," NETWORK "," WAIT "}"
#define GOOD "\"isValid\":true"
#define FAIL "\"isValid\":false"
#define REASON "\"invalidReason\":" SIG
#define SECRET "\"invalidMessage\":\"upstream-private-sentinel\""
#define VALID "{" GOOD "}"
#define DENY "{" FAIL "," REASON "}"
#define BODY 65536u

static ServeExpectedTransfer expected = {
  {{0xb1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0xab}},
  {"eip155:84532",12}, {"20000",5}
};
static unsigned seen, verify[3], settle[4];
static char input[BODY+2], padded[BODY+2];

static McpSpan retain(const char *p, size_t n) {
  CHECK(n <= BODY+1);
  memset(input,'$',sizeof input);
  memcpy(input,p,n);
  return (McpSpan){input,n};
}

static void checked(unsigned status, const char *p, size_t n, ServeVerified want) {
  ++seen;
  CHECK(serve_verify_reply(&expected,status,retain(p,n)) == want);
  CHECK(!memcmp(input,p,n) && input[n] == '$');
  ++verify[want];
}

static void settled(unsigned status, const char *p, size_t n, ServeSettled want,
                    const char *out) {
  ++seen;
  ServeReceipt r;
  memset(&r,0xab,sizeof r);
  CHECK(serve_settle_reply(&expected,status,retain(p,n),&r) == want);
  CHECK(!memcmp(input,p,n) && input[n] == '$');
  memset(input,'?',n);
  size_t size = out ? strlen(out) : 0;
  CHECK((want == SETTLE_UNRESOLVED) == (size == 0));
  CHECK(size <= 512 && r.len == size);
  if (size) CHECK(!memcmp(out,r.bytes,size));
  for (size_t i = size; i < sizeof r.bytes; ++i) CHECK(!r.bytes[i]);
  ++settle[want];
}

#include "verification.inc"
#include "settlement.inc"
#include "uncertain.inc"
#include "limits.inc"

int main(void) {
  verification();
  settlement();
  uncertain();
  limits();
  CHECK(seen == 218);
  CHECK(verify[VERIFY_PASSED] == 8 && verify[VERIFY_DENIED] == 4 &&
        verify[VERIFY_UNAVAILABLE] == 68);
  CHECK(settle[SETTLE_CONFIRMED] == 9 && settle[SETTLE_DENIED] == 4 &&
        settle[SETTLE_PENDING] == 3 && settle[SETTLE_UNRESOLVED] == 122);
  printf("responses %u verify %u/%u/%u settle %u/%u/%u/%u\n",
         seen,verify[VERIFY_PASSED],verify[VERIFY_DENIED],verify[VERIFY_UNAVAILABLE],
         settle[SETTLE_CONFIRMED],settle[SETTLE_DENIED],settle[SETTLE_PENDING],
         settle[SETTLE_UNRESOLVED]);
  return ferror(stdout) || fflush(stdout) != 0;
}
