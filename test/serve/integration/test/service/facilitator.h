#ifndef BARTER_SERVICE_CLIENT_FACILITATOR_H
#define BARTER_SERVICE_CLIENT_FACILITATOR_H
#include "wire.h"

typedef struct {
  Child child;
  int fd;
  unsigned serial;
  Step step;
  ReplyMode mode;
  Ticket current;
  StubTotals totals;
  char proof[TEST_REPLY];
} Facilitator;
void start_facilitator(Facilitator *);
void quiet_facilitator(Facilitator *);
void stop_facilitator(Facilitator *);
void plan_post(Facilitator *, const Ticket *, unsigned, Step, ReplyMode);
void on_request(Facilitator *);
void before_body(Facilitator *);
void continue_post(Facilitator *);
void finish_post(Facilitator *, const char *);
void check_receipt(Facilitator *);
#endif
