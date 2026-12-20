#ifndef B01_COUNT_FIXTURE_CONTRACT_H
#define B01_COUNT_FIXTURE_CONTRACT_H
/* Independent test declaration, frozen before any source is added. */
#include "serve/config.h"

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

/* A successful open takes the only writer lock. The caller points to
   a fresh object, or to a closed object. Only READY can begin paid work.
   Durable markers and dispositions must agree in every field.
   Before SUBMIT the writer checks capacity for the marker plus any
   matching disposition, including a potential credit. Only CONFIRMED
   increments revenue, with checked addition at the actual transition.
   Opening succeeds only after a complete locked replay and fresh sync. */
int serve_count_open(CountLog *log, McpSpan path);
int serve_count_append(CountLog *log, CountRecord event);
void serve_count_close(CountLog *log);
#endif
