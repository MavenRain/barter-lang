#ifndef TEST_SERVICE_EDGES_H
#define TEST_SERVICE_EDGES_H
#include "stack.h"

/* Each trial owns a fresh private directory and client lifetime. The last
   six columns are expectations, including independent peer consumption. */
typedef enum {
  CHANGE_FIRST, CHANGE_LAST, NO_FIRST, NO_LAST, BREAK_VERIFY,
  DECLINE, UNCLEAR, REMOVE_CALLER, CHANGE_AFTER, REPLAY_OTHER
} Boundary;
typedef struct {
  const char *name;
  Boundary boundary;
  ReplyMode mode;
  int down;
  unsigned rows, verifies, workers, submits, confirmations, consumes;
} Trial;

typedef struct {
  const Trial *trial;
  Hop via;
  Ticket ticket;
  PaidExpected example;
  const ExpectedPrice *quoted, *paid, *last;
  int fd;
  unsigned started;
} Attempt;
void verify_phase(Attempt *);
void denial_result(Attempt *, int);
void submit_phase(Attempt *);
extern const ExpectedPrice after_submit;
void retry_other(Attempt *);
void unavailable(Hop);
void price_changed(Attempt *, const ExpectedPrice *);
void success_written(Attempt *, const ExpectedPrice *);
void read_price(const ExpectedPrice *);
#endif
