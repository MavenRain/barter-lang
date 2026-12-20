#ifndef BARTER_TEST_DISPOSABLE_H
#define BARTER_TEST_DISPOSABLE_H

#include <stddef.h>
#include <stdint.h>

/* Private test IPC only. Every peer is a descendant in one measured
   group. The network, domain, asset and resource authorities are not
   input fields. No key, RPC target, recipient setting or wallet. */
typedef enum {
  EXAMPLE_CHECK = 1, EXAMPLE_FMT, EXAMPLE_EXPLAIN, EXAMPLE_LIST, EXAMPLE_LAW
} ExampleTool;
typedef enum { VIA_DIRECT = 1, VIA_MCP } Carrier;
typedef enum { DO_VERIFY = 1, DO_SETTLE } Step;
typedef struct {
  ExampleTool tool;
  Carrier carrier;
  uint64_t height, after, before;
  unsigned cents;
  unsigned char payer[20], payee[20], nonce[32], dummy[65];
  unsigned omit_resource, omit_method, omit_flow;
} Ticket;

typedef enum {
  PLAIN, REJECT, DROP, TRUNCATE, HOLD_BODY, BAD_JSON, CONTRADICT, TOO_LARGE,
  WRONG_PAYER, WRONG_NETWORK, WRONG_AMOUNT, MISSING_TRANSACTION, PENDING,
  MISLEADING_STATUS, REDIRECT, OVERSIZE_HEADER, WRONG_MEDIA, REPEATED_MEMBER,
  HOLD_REQUEST, DISCONNECT_BEFORE, TRAILING_JSON, UPSTREAM_SECRET, UNTIL_EOF, FAULT_LIMIT
} ReplyMode;

enum { TEST_BODY = 32 * 1024, TEST_HEADER = 8192, TEST_REPLY = 2048 };
typedef struct {
  unsigned verifies, submissions, consumed, accepted, denied;
  unsigned framing_errors, different, invalid, dropped, replies;
} StubTotals;
typedef enum {
  STUB_READY = 1, STUB_PLAN, STUB_ARMED, STUB_REQUEST, STUB_HEADERS,
  STUB_CONTINUE, STUB_FINISHED, STUB_STOP, STUB_CLOSED, STUB_TIME
} StubAction;
typedef struct {
  StubAction action;
  unsigned serial, port;
  Step step;
  ReplyMode mode;
  uint64_t now;
  StubTotals totals;
  Ticket ticket;
} StubMessage;

#endif
