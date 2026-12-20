#ifndef BARTER_SERVE_RECEIPTS_H
#define BARTER_SERVE_RECEIPTS_H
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

enum { SERVE_RECEIPT_CAP = 512, SERVE_REPLY_CAP = 65536 };
typedef struct {
  char bytes[SERVE_RECEIPT_CAP];
  size_t len;
} ServeReceipt;

/* Only a complete, correctly framed HTTP exchange can be classified.
   A pending reference still requires the unresolved disposition. */
ServeVerified serve_verify_reply(const ServeExpectedTransfer *, unsigned, McpSpan);
ServeSettled serve_settle_reply(const ServeExpectedTransfer *, unsigned, McpSpan,
                                ServeReceipt *);
#endif
