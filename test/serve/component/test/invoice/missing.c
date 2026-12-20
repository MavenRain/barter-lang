#include "contract.h"

int main(void) {
  ServeConfig config = {0};
  ServeQuote quote = {0};
  ServeInvoice invoice = {0};
  ServeSelection selection = {0};
  McpSpan empty = {NULL, 0};
  char buf[12];
  size_t a = serve_exchange(&invoice, &selection, buf, sizeof buf);
  int b = serve_invoice(&config, SERVE_DIRECT, &quote, &invoice);
  size_t c = serve_offer(&invoice, OFFER_UNPAID, buf, sizeof buf);
  ServeDecision d = serve_selected(&invoice, &selection);
  ServeSelectionResult e = serve_selection(empty, 0, &selection);
  return a || b || c || d != SERVE_BLOCKED || e != SELECTION_INVALID;
}
