#include "serve/response.h"
#include "../paid/examples.h"
#include "../http/payment.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static McpScratch scratch;
static ServeFlow flow;
static McpPending id;
static ServeResponse response;
static PaidExpected expected;
static Ticket ticket;
static PaymentText offer;
static char bytes[131072], saved[131072];
static unsigned accepted, rejected, delivered, challenges, withheld, metadata, breaks;
static const McpTool types[PAID_EXAMPLES] = {
  MCP_CHECK,MCP_CHECK,MCP_FMT,MCP_FMT,MCP_FMT,MCP_EXPLAIN,MCP_EXPLAIN,
  MCP_LIST_BASE,MCP_SHOW_LAW,MCP_SHOW_LAW,MCP_SHOW_LAW
};
static const char success[] =
  "{\"success\":true,\"transaction\":\"0x0123456789abcdef0123456789abcdef"
  "0123456789abcdef0123456789abcdef\",\"network\":\"eip155:84532\"}";
static const char denial[] =
  "{\"success\":false,\"transaction\":\"\",\"network\":\"eip155:84532\","
  "\"errorReason\":\"invalid_exact_evm_payload_signature\"}";
static const char pending[] =
  "{\"success\":false,\"transaction\":\"0x0123456789abcdef0123456789abcdef"
  "0123456789abcdef0123456789abcdef\",\"network\":\"eip155:84532\","
  "\"errorReason\":\"settlement_pending\"}";
static void failed(const char *file, int line) {
  fprintf(stderr,"response assertion %s %d at %u/%u/%u\n",file,line,
          accepted,delivered,challenges);
  exit(1);
}
#define CHECK(x) do { if (!(x)) failed(__FILE__,__LINE__); } while (0)
#define ITEMS(a) (sizeof(a)/sizeof((a)[0]))
#define LITERAL(s) ((McpSpan){s,sizeof(s)-1})
#define FILL(f,s) do { (f).len=sizeof(s)-1; memcpy((f).bytes,s,(f).len); } while (0)

static McpSpan view(const char *s) { return (McpSpan){s,strlen(s)}; }
static void receipt(const char *s) {
  size_t n = strlen(s);
  CHECK(n<sizeof flow.receipt.bytes);
  memset(&flow.receipt,0,sizeof flow.receipt);
  memcpy(flow.receipt.bytes,s,n);
  flow.receipt.len = n;
}

static void context(CountTransport via, McpTool tool) {
  memset(&flow,0,sizeof flow);
  memset(&id,0,sizeof id);
  flow.record.transport = via;
  flow.tool = tool;
  flow.step = (ServeStep){12,3,FLOW_OUTPUT};
  flow.output = FLOW_HIDDEN;
  if (via != COUNT_DIRECT) {
    id.active = 1;
    id.modern = via == COUNT_MODERN;
    id.string_id = id.modern;
    if (id.modern) {
      memcpy(id.id,"a\0\"\\",4);
      id.len = 4;
    } else {
      memcpy(id.id,"-0",2);
      id.len = 2;
    }
  }
}

static void hidden(McpSpan object, size_t limit) {
  memset(&response,0xdb,sizeof response);
  CHECK(!serve_response(&flow,&id,object,bytes,limit,&response));
  CHECK(!response.length && !response.body.len && !response.body.data);
  ++withheld;
}

#include "reader.inc"
#include "shapes.inc"
#include "answers.inc"
#include "challenge.inc"
#include "status.inc"
#include "fields.inc"

int main(void) {
  CHECK(paid_examples_ready());
  shape_cases();
  answer_cases();
  challenge_cases();
  status_cases();
  field_cases();
  CHECK(printf("response shapes %u rejected %u results %u offers %u withheld %u metadata %u controls %u\n",
               accepted,rejected,delivered,challenges,withheld,metadata,breaks)>0);
  return fflush(stdout) != 0;
}
