#ifndef TEST_SETTLE_CONTRACT_H
#define TEST_SETTLE_CONTRACT_H

#include "serve/contracts.h"

typedef struct {
  ServeAddress payer;
  McpSpan network, amount;
} ServeExpectedTransfer;

typedef enum {
  VERIFY_UNAVAILABLE, VERIFY_DENIED, VERIFY_PASSED
} ServeVerified;

typedef enum {
  SETTLE_UNRESOLVED, SETTLE_PENDING, SETTLE_DENIED, SETTLE_CONFIRMED
} ServeSettled;

enum { SERVE_RECEIPT_CAP = 512 };
typedef struct {
  char bytes[SERVE_RECEIPT_CAP];
  size_t len;
} ServeReceipt;

/* Call only after a complete exchange, accepted HTTP framing and media type.
   Both operations require HTTP 200 for decisions. Input bytes are read-only.
   Pending carries only a validated pending reference and stays unresolved.
   Other uncertainty clears the output. No decision implies delivery. */
ServeVerified serve_verify_reply(const ServeExpectedTransfer *, unsigned, McpSpan);
ServeSettled serve_settle_reply(const ServeExpectedTransfer *, unsigned, McpSpan,
                                ServeReceipt *);

#endif
