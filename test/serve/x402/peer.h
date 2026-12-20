#ifndef BARTER_X402_PEER_H
#define BARTER_X402_PEER_H

#include "row.h"

typedef enum {
  PAID_OK, NO_ROUTE, DENIED, EARLY_REPRICE, FINAL_REPRICE, SAME_PRICE,
  LOST_REPLY, OTHER_CHAIN, RETRY_BLOCKED
} Scenario;

int advance_log(const Local *, int same_price);
int serve_peer(int listener, Scenario scenario, const Local *, const Authorization *);
int exercise(const char *parent, const PayerKey *, const Inputs *);

#endif
