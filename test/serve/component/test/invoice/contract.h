#ifndef TEST_INVOICE_CONTRACT_H
#define TEST_INVOICE_CONTRACT_H

#include "serve/config.h"

enum { INVOICE_CAP = 12288, RESOURCE_CAP = 288, EXCHANGE_CAP = 16384 };

/* These records own every byte needed at either observation. */
typedef struct {
  ServeQuote quote;
  ServeAddress asset, recipient;
  struct { char bytes[64]; size_t len; } network;
  struct { char bytes[128]; size_t len; } name;
  struct { char bytes[32]; size_t len; } version, scheme, method, flow;
  struct { char bytes[RESOURCE_CAP]; size_t len; } resource;
  unsigned timeout_seconds;
} ServeInvoice;

typedef struct {
  ServeInvoice accepted;
  ServeAddress payer;
  unsigned char nonce[32];
  uint64_t after, before;
  struct { char bytes[INVOICE_CAP]; size_t len; } original;
} ServeSelection;

typedef enum {
  SELECTION_INVALID, SELECTION_OUTSIDE_WINDOW, SELECTION_READY
} ServeSelectionResult;

typedef enum {
  OFFER_UNPAID, OFFER_VERIFY_DENIED, OFFER_SETTLE_DENIED
} ServeOfferReason;

/* The caller supplies a validated configuration and a new observed quote.
   A failed constructor or read clears the entire output. A missing resource
   in a selection stays missing until comparison to the requested invoice. */
int serve_invoice(const ServeConfig *, ServeCarrier, const ServeQuote *, ServeInvoice *);
ServeSelectionResult serve_selection(McpSpan payment, uint64_t now, ServeSelection *);
ServeDecision serve_selected(const ServeInvoice *, const ServeSelection *);

/* Return the exact byte count. Reject short buffers with zero and do not
   touch any destination bytes on failure. No trailing NUL or LF. */
size_t serve_offer(const ServeInvoice *, ServeOfferReason, char *, size_t);
size_t serve_exchange(const ServeInvoice *, const ServeSelection *, char *, size_t);
#endif
