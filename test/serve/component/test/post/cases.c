/* One process drives the client and both local listeners. This unit
   neither implements nor imports a payment serializer or service parser. */
#define _DARWIN_C_SOURCE
#include "contract.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

typedef enum {
  NORMAL, SPLIT, TYPE_CASE, STATUS_FALSE, REDIRECT, BAD_MEDIA, TWO_MEDIA,
  NO_MEDIA, COMPRESSED, TWO_LENGTHS, BAD_LENGTH, TRUNCATED, NO_BODY,
  HEADER_BYTES, BODY_BYTES, CLOSE_EARLY, STALLED, ABORTED, BODY_LIMIT
} Variant;
typedef struct {
  Variant how;
  size_t size;
  ServePostStatus want;
} Trial;

static const Trial trial[] = {
  {NORMAL,0,POST_RECEIVED},{SPLIT,0,POST_RECEIVED},
  {TYPE_CASE,0,POST_RECEIVED},{STATUS_FALSE,0,POST_RECEIVED},
  {REDIRECT,0,POST_INVALID},{BAD_MEDIA,0,POST_INVALID},
  {TWO_MEDIA,0,POST_INVALID},{NO_MEDIA,0,POST_INVALID},
  {COMPRESSED,0,POST_INVALID},{TWO_LENGTHS,0,POST_INVALID},
  {BAD_LENGTH,0,POST_INVALID},{TRUNCATED,0,POST_INVALID},
  {NO_BODY,0,POST_INVALID},
  {HEADER_BYTES,32767,POST_RECEIVED},{HEADER_BYTES,32768,POST_RECEIVED},
  {HEADER_BYTES,32769,POST_INVALID},
  {BODY_BYTES,65535,POST_RECEIVED},{BODY_BYTES,65536,POST_RECEIVED},
  {BODY_BYTES,65537,POST_INVALID},
  {CLOSE_EARLY,0,POST_OFFLINE},{STALLED,0,POST_TIMEOUT},
  {ABORTED,0,POST_CANCELED},{BODY_LIMIT,16384,POST_RECEIVED},
  {NORMAL,0,POST_RECEIVED}
};
static const char entity[] = "{\"synthetic\":true}";
static const char answer[] = "{\"observed\":true}";
static char payload[16386], reply[100000], incoming[24576];
static unsigned index_now, posted, rejects;
static unsigned short port, trap;
static int peer = -1, other = -1;
static ServeConfig config;
static ServeTransportPolicy loopback;
static ServePost transfer;

static void expect(int ok, int line) {
  if (ok) return;
  fprintf(stderr,"post test failed at %d trial %u posted %u\n",line,index_now,posted);
  exit(71);
}
#define CHECK(c) expect(!!(c),__LINE__)

static uint64_t clock_ms(void) {
  struct timespec ts;
  CHECK(!clock_gettime(CLOCK_MONOTONIC,&ts) && ts.tv_sec >= 0);
  return (uint64_t)ts.tv_sec*1000u + (uint64_t)ts.tv_nsec/1000000u;
}

#include "setup.inc"
#include "request.inc"
#include "reply.inc"
#include "evidence.inc"
#include "exchange.inc"

static void rejected(ServeTransportPolicy policy, ServePostOp op,
                     McpSpan data, uint64_t until) {
  CHECK(!transfer.active);
  transfer.code = 200;
  transfer.received = 2;
  strcpy(transfer.body,"{}");
  CHECK(!serve_post_begin(&transfer,&config,&policy,op,data,until));
  CHECK(!transfer.active && !transfer.code && !transfer.received && !transfer.body[0]);
  quiet(peer);
  quiet(other);
  ++rejects;
}

static void refusals(ServePostOp op) {
  ServeTransportPolicy mismatch = {SERVE_TEST_LOOPBACK,trap}, secure = {SERVE_HTTPS,0};
  uint64_t until = clock_ms()+800;
  McpSpan data = {entity,sizeof entity-1};
  rejected(mismatch,op,data,until);
  rejected(secure,op,data,until);
  rejected(loopback,op,(McpSpan){entity,0},until);
  rejected(loopback,op,(McpSpan){NULL,2},until);
  rejected(loopback,op,(McpSpan){payload,16385},until);
  rejected(loopback,op,(McpSpan){payload,SIZE_MAX},until);
  rejected(loopback,op,data,clock_ms());
  rejected(loopback,(ServePostOp)0,data,until);
}

int transfers(void) {
  ServePostOp steps[] = {POST_VERIFY, POST_SETTLE};
  uint64_t end = clock_ms()+8500;
  configure();
  evidence_open();
  witness(end);
  for (unsigned i = 0; i < 2; ++i) {
    refusals(steps[i]);
    for (size_t j = 0; j < sizeof trial/sizeof trial[0]; ++j) {
      ++index_now;
      exchange(steps[i],trial+j,end);
    }
    refusals(steps[i]);
  }
  CHECK(index_now == 48 && posted == 48 && rejects == 32);
  witness(end);
  CHECK(!close(peer) && !close(other));
  evidence_close();
  CHECK(clock_ms() < end);
  puts("post transfers 48 refused 32 requests 48 proxy 0 replays 0");
  return fflush(stdout) ? 71 : 0;
}
