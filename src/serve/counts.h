#ifndef BARTER_SERVE_COUNTS_H
#define BARTER_SERVE_COUNTS_H

#include "serve/config.h"

/* No free-form string can enter a count record. */
typedef enum {
  COUNT_UNKNOWN, COUNT_DIRECT, COUNT_MODERN, COUNT_LEGACY
} CountTransport;
typedef enum {
  COUNT_NONE, COUNT_CHECK, COUNT_FMT, COUNT_EXPLAIN, COUNT_LIST_BASE, COUNT_SHOW_LAW
} CountSubject;
typedef enum {
  COUNT_RECEIVED, COUNT_CONTROL, COUNT_CHALLENGE, COUNT_MALFORMED,
  COUNT_REPRICE, COUNT_VERIFY, COUNT_VERIFY_DENIED, COUNT_COMPLETE,
  COUNT_GUEST_REFUSED, COUNT_MISS, COUNT_CANCELLED, COUNT_SUBMIT,
  COUNT_CONFIRMED, COUNT_DECLINED, COUNT_UNRESOLVED, COUNT_DELIVERY_FAILED,
  COUNT_DELIVERED, COUNT_UNAVAILABLE, COUNT_EVENT_LIMIT
} CountEvent;
typedef struct {
  CountTransport transport;
  CountSubject subject;
  CountEvent event;
  uint64_t height;
  unsigned cents;
} CountRecord;

typedef enum {
  COUNT_CLOSED, COUNT_READY, COUNT_SUBMITTED, COUNT_HELD, COUNT_BROKEN
} CountState;
typedef struct {
  int fd;
  CountState state;
  uint64_t sequence, revenue_cents;
  uint64_t totals[COUNT_EVENT_LIMIT];
  CountRecord pending;
  uint64_t length;
  char path[1025];
} CountLog;

/* Use a fresh or closed log. READY admits a new operation. SUBMITTED
   permits only its matching disposition. HELD and BROKEN require operator
   review. No event contains enough information to retry a payment. */
int serve_count_open(CountLog *log, McpSpan path);
int serve_count_append(CountLog *log, CountRecord event);
void serve_count_close(CountLog *log);

#endif
