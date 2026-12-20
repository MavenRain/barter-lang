#ifndef BARTER_INSTRUMENTED_TEST_OBSERVE_H
#define BARTER_INSTRUMENTED_TEST_OBSERVE_H
#include <stdint.h>
/* Test build private IPC. Neither this declaration nor a selector for it
   belongs to the public executable or the worker's argument payload. */
typedef enum {
  WATCH_READY = 1, WATCH_PRICE, WATCH_VERIFY, WATCH_START, WATCH_REAP,
  WATCH_DURABLE, WATCH_SETTLE, WATCH_FINISH, WATCH_TERMINAL,
  WATCH_BIND, WATCH_CURL, WATCH_BOOK, WATCH_CONFIRMED, WATCH_FIRST_WRITE,
  WATCH_LOST, WATCH_DRAIN, WATCH_COUNT_FAULT, WATCH_CLOCK_EXPIRED,
  WATCH_DEBIT, WATCH_PARTIAL, WATCH_BLOCKED, WATCH_ROOM, WATCH_PARENT_LOSS,
  WATCH_FRAGMENT, WATCH_BODY, WATCH_AGE
} WatchKind;
typedef struct {
  uint32_t order, kind, value, bytes;
  unsigned char data[200];
} WatchEvent;
typedef struct {
  uint32_t size, assigned_port;
} LocalSetup;
#endif
