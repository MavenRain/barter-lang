#ifndef BARTER_SERVE_INVOICE_H
#define BARTER_SERVE_INVOICE_H
#include "serve/config.h"

enum { INVOICE_CAP = 12288, RESOURCE_CAP = 288, EXCHANGE_CAP = 16384 };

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

/* Both terms and validated payment own their data. A fresh observation
   is required at admission and again immediately before submission. */
int serve_invoice(const ServeConfig *, ServeCarrier, const ServeQuote *, ServeInvoice *);
ServeSelectionResult serve_selection(McpSpan payment, uint64_t now, ServeSelection *);
ServeDecision serve_selected(const ServeInvoice *, const ServeSelection *);
size_t serve_offer(const ServeInvoice *, ServeOfferReason, char *, size_t);
size_t serve_exchange(const ServeInvoice *, const ServeSelection *, char *, size_t);

#endif
