/* D01 offline acceptance. Only the existing test journal cursor, fixed
   wire types and observations are shared with the examples verifier.
   The replay pin set, count model and event order are separate. */
#define main example_evidence_entry
#include "reconcile.c"
#undef main

typedef struct {
  const char *line, *terms;
  unsigned height, cents;
} Head;
static const Head genesis_head = {"price 0 0 1 5 20 1 5 20\n","0 1",0,1};
static const Head queued_head = {"price 3 3 1 5 20 2 7 19\n","3 1",3,1};
static const Head current_head = {"price 4 3 2 7 19 2 7 19\n","4 2",4,2};
static const Head bad_head = {"error badPrice\n","- -",0,0};
static const char *const branches[] = {"amend","bad-high","bad-low"};
static const Spec listing = {"catalog","list-base",NULL,"challenge",EXAMPLE_LIST};
static const Head *expected_head(Sequence branch, unsigned stage) {
  if (!stage) return &genesis_head;
  if (branch != AMEND) return &bad_head;
  return stage == 3 ? &current_head : &queued_head;
}

enum { GENESIS_BYTES = 596, FOUR_LINES = 2210, FIVE_LINES = 2397, PART = 93 };
typedef struct {
  Span genesis, amend, active, high, low;
} Copies;
typedef struct {
  Span stream, counts, actual;
  Sequence branch;
  unsigned rejected;
} ReplayInput;
typedef struct {
  Reader reader;
  uint32_t pid[3];
  unsigned offers, unavailable;
  Span first_update, last_update, banner, observation, bound, exchange;
  Span answer, control, close_event, child[3];
} Playback;

#include "replay_counts.inc"
#include "replay_exchange.inc"
#include "replay_order.inc"
#include "replay_controls.inc"
#include "replay_load.inc"
