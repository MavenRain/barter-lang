/* Require one immutable authorization per first transfer and no
   new transfer when only transport or letter case changes. */
#define main example_reader_entry
#include "reconcile.c"
#undef main

typedef enum { NEW_HEAD, OTHER_HOP, CONTEST } Variant;
typedef struct { Variant kind; Hop next; const char *suffix; } Record;
typedef struct {
  Reader r;
  const Record *record;
  char book[4096];
  size_t length;
  unsigned char source[12288], expected[12288];
  size_t encoded;
  Span raw_input, primary, release, durable, consumed, receipt, result;
  Span higher, pending, retained, alternate, distinct, handoff, denied, decision;
  unsigned rivals, duplicates, second_check, later_offer;
} Comparison;
static const char *const changed_price[] = {
  "price 3 3 1 5 20 2 7 19\n",
  "price 3 3 1 5 20 2 7 19\n",
  "price 4 3 1 5 20 1 5 20\n",
  "price 5 4 2 6 19 2 6 19\n"
};
static const char network_text[] = "\"network\":\"eip155:84532\"";

#include "identity_terms.inc"
#include "identity_input.inc"
#include "identity_transfer.inc"
#include "identity_extra.inc"
#include "identity_flow.inc"
#include "identity_sensitivity.inc"
#include "identity_files.inc"
