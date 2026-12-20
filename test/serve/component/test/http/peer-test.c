/* Test client for the actual isolated HTTP peer. The child is a
   different executable. Never import its validation or response code. */
#define _DARWIN_C_SOURCE
#include "payment.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static unsigned exchanges, barriers, damaged, faults;
static int controller = -1, peer = -1, record = -1;
static pid_t child = -1;
static unsigned port, serial;
static Ticket subject;
static StubTotals totals;
static uint64_t end;
static const uint64_t tick = UINT64_C(1700000000);
static PaymentText body;
static char received[128*1024+1];
static size_t used;
static void halt(int line);
#define CHECK(p) do { if (!(p)) halt(__LINE__); } while (0)
#define ITEMS(a) (sizeof(a)/sizeof((a)[0]))

#include "peer-control.inc"
#include "peer-http.inc"
#include "peer-check.inc"

static void trial(void) {
  unsigned i;
  issue(EXAMPLE_CHECK,VIA_DIRECT);
  exchange(DO_VERIFY,PLAIN,0);
  check_reply(DO_VERIFY,1);
  CHECK(!totals.consumed && totals.verifies == 1);
  exchange(DO_VERIFY,PLAIN,0);
  check_reply(DO_VERIFY,1);
  CHECK(!totals.consumed && totals.verifies == 2 && totals.accepted == 2);
  exchange(DO_SETTLE,PLAIN,0);
  check_reply(DO_SETTLE,1);
  CHECK(totals.consumed == 1 && totals.submissions == 1);
  exchange(DO_SETTLE,PLAIN,0);
  check_reply(DO_SETTLE,0);
  exchange(DO_VERIFY,PLAIN,0);
  check_reply(DO_VERIFY,0);
  CHECK(totals.verifies == 3 && totals.submissions == 2 &&
        totals.consumed == 1 && totals.denied == 2);

  issue(EXAMPLE_FMT,VIA_MCP);
  for (i=1; i<=4; ++i) {
    exchange(DO_SETTLE,PLAIN,i);
    check_reply(DO_SETTLE,0);
    CHECK(!totals.verifies && !totals.consumed && totals.invalid == i);
    ++damaged;
  }
  exchange(DO_SETTLE,PLAIN,0);
  check_reply(DO_SETTLE,1);
  CHECK(totals.consumed == 1 && totals.invalid == 4 && totals.submissions == 5);
}

static void failure_modes(void) {
  static const ReplyMode post[] = {
    REJECT,DROP,TRUNCATE,HOLD_BODY,BAD_JSON,CONTRADICT,TOO_LARGE,
    WRONG_PAYER,WRONG_NETWORK,WRONG_AMOUNT,MISSING_TRANSACTION,PENDING,
    MISLEADING_STATUS,REDIRECT,OVERSIZE_HEADER,WRONG_MEDIA,REPEATED_MEMBER,
    HOLD_REQUEST,DISCONNECT_BEFORE,TRAILING_JSON,UPSTREAM_SECRET
  };
  static const ReplyMode pre[] = {
    REJECT,DROP,TRUNCATE,HOLD_BODY,BAD_JSON,CONTRADICT,TOO_LARGE,
    WRONG_PAYER,MISLEADING_STATUS,REDIRECT,OVERSIZE_HEADER,WRONG_MEDIA,
    REPEATED_MEMBER,HOLD_REQUEST,DISCONNECT_BEFORE,TRAILING_JSON,UPSTREAM_SECRET
  };
  unsigned k;
  for (k=0; k<ITEMS(post); ++k) {
    issue(EXAMPLE_EXPLAIN,VIA_DIRECT);
    exchange(DO_SETTLE,post[k],0);
    check_fault(DO_SETTLE,post[k]);
  }
  for (k=0; k<ITEMS(pre); ++k) {
    issue(EXAMPLE_LAW,VIA_MCP);
    exchange(DO_VERIFY,pre[k],0);
    check_fault(DO_VERIFY,pre[k]);
  }
}

int main(void) {
  start_peer();
  trial();
  failure_modes();
  bad_frames();
  surplus_byte();
  CHECK(exchanges == 60 && barriers == 6 && damaged == 15 && faults == 38);
  finish_peer();
  CHECK(printf("stub HTTP exchanges %u barriers %u altered %u faults %u\n",
               exchanges,barriers,damaged,faults)>0 && fflush(stdout) == 0);
  return 0;
}
