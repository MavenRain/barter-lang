#ifndef BARTER_SERVE_SEQUENCE_H
#define BARTER_SERVE_SEQUENCE_H
#include "serve/counts.h"
#include "serve/invoice.h"
#include "serve/receipts.h"
#include "serve/reservations.h"

/* One tool exchange, admitted after framing, validation and capacity checks.
   The network owner completes one requested operation at a time. Only
   FLOW_OUTPUT permits a reply. Work is complete only after verified packet,
   EOF, validated shape, clean exit and reap, with room for the whole reply. */
typedef enum {
  FLOW_START, FLOW_RECORD, FLOW_PRICE, FLOW_VERIFY, FLOW_WORK, FLOW_RECHECK,
  FLOW_READY, FLOW_SETTLE, FLOW_REFRESH, FLOW_OUTPUT, FLOW_DONE, FLOW_STALE
} ServeOperation;
typedef enum {
  FLOW_HIDDEN, FLOW_OFFER, FLOW_ANSWER, FLOW_MISS, FLOW_UNCERTAIN,
  FLOW_DUPLICATE, FLOW_CAPACITY, FLOW_UNAVAILABLE, FLOW_UPSTREAM,
  FLOW_INTERNAL, FLOW_EXPIRED, FLOW_TIMEOUT, FLOW_CANCELLED
} ServeExposure;
typedef enum {
  FLOW_LIVE, FLOW_CANCEL, FLOW_LOST, FLOW_SHUTDOWN, FLOW_DEADLINE
} ServeInterruption;
typedef struct {
  uint64_t job;
  unsigned number;
  ServeOperation op;
} ServeStep;

typedef struct {
  ServeStep completed;
  ServeMoment now;
  ServeInterruption stop;
  int ok;
  /* START receives validated inputs. The state takes copies. */
  const ServeConfig *config;
  const ServeSelection *payment;
  CountTransport transport;
  McpTool tool;
  /* Only the value for the completed operation is meaningful. */
  ServePrice price;
  ServeVerified verified;
  ServeEvaluation evaluation;
  ServeSettled settled;
  ServeReceipt receipt;
} ServeNotice;

typedef struct {
  ServeStep step;
  ServeOperation after_record;
  CountRecord record;
  ServeExposure output, pending;
  ServeOfferReason reason;
  ServePermit permit;
  ServeConfig config;
  ServeSelection payment;
  McpTool tool;
  ServeInvoice current, verified;
  ServeReceipt receipt;
  ServeEvaluation evaluation;
  uint64_t height;
  int paid, reserved, submitted, confirmed, halt;
} ServeFlow;

/* Start on zeroed storage with a nonzero, unique job and number zero.
   A stale completion returns FLOW_STALE and changes nothing. A stop
   accompanies the completion after cleanup. After submission settle even
   on a stop. The delivery report counts actual delivery independently. */
ServeOperation serve_advance(ServeFlow *, ServeReservations *, const ServeNotice *);
#endif
