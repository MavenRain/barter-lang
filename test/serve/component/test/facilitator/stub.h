#ifndef BARTER_TEST_STUB_H
#define BARTER_TEST_STUB_H
#include "../fixtures/disposable.h"

typedef struct {
  Ticket expected;
  StubTotals totals;
  uint64_t now;
  unsigned char verified[TEST_BODY];
  size_t verified_len;
  unsigned serial, armed, spent;
  ReplyMode mode;
  Step step;
} Stub;

typedef struct {
  unsigned code;
  char bytes[TEST_REPLY];
  size_t size;
  int approved;
} StubReply;

/* The only time input is private control IPC. No facilitator endpoint
   is read from a file, process argument, HTTP header or environment. */
int stub_enroll(Stub *, const Ticket *, uint64_t now, unsigned serial);
int stub_arm(Stub *, Step, ReplyMode, uint64_t now);
int stub_decide(Stub *, Step, const unsigned char *, size_t, StubReply *);
int stub_valid(const Ticket *, const unsigned char *, size_t);
int stub_serve(int control);
#endif
