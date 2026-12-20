/* Reconcile the 16 public client trials. The live client compares complete
   responses. This reader checks the independent sequence and closed log. */
#define main public_examples_entry
#include "reconcile.c"
#undef main

typedef enum {
  HEADER_LIMITS, MIXED_FIELDS, SEGMENTS, SESSION_AGE, SESSION_USE, CURRENT,
  PAY_DIRECT, PAY_FIELD, PAY_LEGACY, PAY_CURRENT, ORDINARY,
  BODY_STALL, FRAMING, HEADER_STALL, CREDIT, CAPACITY
} PublicCase;
typedef struct {
  const char *label;
  unsigned rows, prices, offers, denied, controls;
} ExpectedPublic;
static const ExpectedPublic public_cases[] = {
  {"bounds-headers",48,4,4,0,11},
  {"bounds-mixed",66,1,1,0,11},
  {"bounds-segments",18,3,3,0,12},
  {"controls-age",24,0,0,0,10},
  {"controls-legacy",60,0,0,0,10},
  {"controls-modern",78,2,2,0,11},
  {"mutations-direct",35,3,2,1,13},
  {"mutations-field",35,3,2,1,13},
  {"mutations-legacy",38,3,2,1,13},
  {"mutations-modern",38,3,2,1,13},
  {"ordinary",18,3,3,0,11},
  {"pressure-body",15,1,1,0,11},
  {"pressure-framing",60,1,1,0,11},
  {"pressure-header",15,1,1,0,11},
  {"pressure-rate",51,9,9,0,12},
  {"pressure-slots",39,1,1,0,11}
};

typedef struct {
  Reader r;
  PublicCase which;
  Span other;
  char lines[8192];
  size_t used;
  unsigned offers, denied;
  unsigned char *first_method, *first_status, *diagnostic, *special, *denial;
} PublicRead;

static const char first_terms[] = "price 3 3 1 5 20 2 7 19\n";
static const char last_terms[] = "price 5 4 1 7 19 1 7 19\n";
static const char live_terms[] = "price 71 70 2 5 18 3 8 16\n";

#include "public_counts.inc"
#include "public_http.inc"
#include "public_peers.inc"
#include "public_bounds.inc"
#include "public_control.inc"
#include "public_payment.inc"
#include "public_pressure.inc"
#include "public_flow.inc"
#include "public_checks.inc"
#include "public_files.inc"
