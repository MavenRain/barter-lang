/* Private unit tests for the independent local peer. All transfer bytes
   are deliberately synthetic. This executable never opens a socket. */
#include "stub.h"
#include "../http/payment.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned steps, mutations, controls;
static const uint64_t now = UINT64_C(1700000000);
static Stub meter;
static Ticket t;
static PaymentText request;
static StubReply reply;

#define TEST(p) do { if (!(p)) { \
  fprintf(stderr,"stub assertion %d\n",__LINE__); exit(1); \
} } while (0)

static void setup(Carrier carrier, ExampleTool tool, uint64_t height, unsigned cents) {
  memset(&meter,0,sizeof meter);
  TEST(fixture_ticket(&t,carrier,tool,height,cents,now));
  TEST(t.after < now && t.before > now && t.before-now <= 60);
  TEST(stub_enroll(&meter,&t,now,1));
  TEST(fixture_exchange(&t,&request));
  TEST(stub_valid(&t,(const unsigned char *)request.data,request.len));
}

static void send_once(Step step, ReplyMode mode, uint64_t when, int yes) {
  unsigned before = meter.totals.consumed;
  TEST(!meter.armed && stub_arm(&meter,step,mode,when));
  TEST(!stub_arm(&meter,step,mode,when));
  memset(&reply,0x61,sizeof reply);
  TEST(stub_decide(&meter,step,(const unsigned char *)request.data,request.len,&reply));
  TEST(!meter.armed && reply.approved == yes && reply.size &&
       reply.size < sizeof reply.bytes && reply.bytes[reply.size] == 0);
  TEST(meter.totals.consumed == before+(unsigned)(step == DO_SETTLE && yes));
  TEST(!stub_decide(&meter,step,(const unsigned char *)request.data,request.len,&reply));
  TEST(meter.totals.consumed <= 1);
  ++steps;
}

static void spending(void) {
  setup(VIA_DIRECT,EXAMPLE_CHECK,3,1);
  send_once(DO_VERIFY,PLAIN,now,1);
  TEST(strstr(reply.bytes,"\"isValid\":true") && !meter.spent);
  send_once(DO_VERIFY,PLAIN,now,1);
  TEST(!meter.spent && meter.totals.verifies == 2 && !meter.totals.consumed);
  send_once(DO_SETTLE,PLAIN,now,1);
  TEST(strstr(reply.bytes,"\"success\":true") && strstr(reply.bytes,"\"transaction\":\"0x") &&
       meter.spent && meter.totals.submissions == 1);
  send_once(DO_SETTLE,PLAIN,now,0);
  TEST(strstr(reply.bytes,"\"success\":false") && strstr(reply.bytes,"\"transaction\":\"\""));
  send_once(DO_VERIFY,PLAIN,now,0);
  TEST(strstr(reply.bytes,"\"isValid\":false") && meter.totals.submissions == 2 &&
       meter.totals.verifies == 3 && meter.totals.denied == 2 && meter.totals.consumed == 1);
  TEST(!stub_enroll(&meter,&t,now,1) && !stub_enroll(&meter,&t,now,2));

  setup(VIA_MCP,EXAMPLE_FMT,UINT64_MAX,20);
  send_once(DO_VERIFY,REJECT,now,0);
  send_once(DO_SETTLE,REJECT,now,0);
  TEST(meter.totals.denied == 2 && !meter.spent);
  send_once(DO_SETTLE,DROP,now,1);
  TEST(meter.spent && meter.totals.consumed == 1 && meter.totals.verifies == 1);
  send_once(DO_VERIFY,PLAIN,now,0);

  setup(VIA_DIRECT,EXAMPLE_EXPLAIN,0,4);
  send_once(DO_VERIFY,PLAIN,t.after,0);
  send_once(DO_VERIFY,PLAIN,t.before,0);
  send_once(DO_VERIFY,PLAIN,now,1);
  send_once(DO_SETTLE,PLAIN,t.before,0);
  TEST(!meter.spent);
}

static void altered(const char *needle, size_t offset, char value) {
  char *p = strstr(request.data,needle);
  char old;
  TEST(p && offset < strlen(needle));
  old = p[offset];
  TEST(old != value);
  p[offset] = value;
  TEST(!stub_valid(&t,(const unsigned char *)request.data,request.len));
  send_once(DO_SETTLE,PLAIN,now,0);
  TEST(!meter.spent && meter.totals.invalid == mutations+1);
  p[offset] = old;
  ++mutations;
}

static void reject_without_verify(void) {
  char *two, *p;
  setup(VIA_DIRECT,EXAMPLE_LIST,9,5);
  altered("\"x402Version\":2",14,'1');
  altered("\"exact\"",1,'X');
  altered("eip155:84532",11,'3');
  altered("0x036CbD",2,'1');
  altered("\"amount\":\"50000\"",10,'6');
  altered("\"maxTimeoutSeconds\":60",20,'5');
  altered("\"eip3009\"",7,'8');
  altered("\"authorization\"",1,'A');
  altered("\"USDC\"",2,'a');
  altered("\"version\":\"2\"",11,'1');
  altered("\"value\":\"50000\"",9,'1');
  altered("\"height\":\"9\"",10,'1');
  altered("\"cents\":5",8,'7');
  altered("\"list-base\"",2,'x');
  altered("\"additionalProperties\":false",23,'t');
  altered("https://author.invalid/list-base",8,'b');
  altered("\"nonce\":\"0x",10,'q');
  altered("\"from\":\"0x",9,'q');
  altered("\"to\":\"0x",7,'q');
  altered("\"signature\":\"0x",14,'q');
  /* Mutate the server object as well as the selected offer. */
  two = strstr(request.data,"\"paymentRequirements\":");
  TEST(two && (p = strstr(two,"eip155:84532")) != NULL);
  p[11] = '3';
  send_once(DO_SETTLE,PLAIN,now,0);
  p[11] = '2';
  TEST((p = strstr(two,"50000")) != NULL);
  p[0] = '8';
  send_once(DO_SETTLE,PLAIN,now,0);
  p[0] = '5';
  TEST(!meter.totals.verifies && !meter.spent && meter.totals.invalid == mutations+2);
  send_once(DO_SETTLE,PLAIN,now,1);
  TEST(meter.spent && meter.totals.consumed == 1);
}

#include "model-controls.inc"

int main(void) {
  spending();
  reject_without_verify();
  syntax_and_options();
  response_faults();
  TEST(mutations == 20 && controls == 80);
  TEST(printf("stub model steps %u mutations %u profiles %u\n",
              steps,mutations,controls)>0 && fflush(stdout) == 0);
  return 0;
}
