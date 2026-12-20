#ifndef BARTER_SERVICE_TEST_STACK_H
#define BARTER_SERVICE_TEST_STACK_H
#include "facilitator.h"
#include "observe.h"
#include "ledger.h"

typedef struct {
  Facilitator facilitator;
  Child service;
  Access api;
  Ticket base;
  int watcher;
  uint32_t order;
  uint16_t prices;
} Stack;
extern Stack local;
void watch(WatchKind, uint32_t, const char *);
void author_events(void);
size_t blocked_output(size_t);
uint32_t actor_start(void);
void actor_end(uint32_t, int);
void finish_stop(void);
void complete_control(void);
uint16_t price_open(void);
void price_reply(const ExpectedPrice *);
void price_install(const ExpectedPrice *);
void price_quiet(void);
void price_close(void);
void price_offline(void);
void stopped_stack(int);
void check_blocked_restart(void);
void finish_failed_service(void);
void example_case(Hop, PaidExample);
void challenge_one(Hop, const char *, const char *, const Ticket *, const ExpectedPrice *);
#endif
