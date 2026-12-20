#ifndef TEST_START_WATCH_H
#define TEST_START_WATCH_H
#include "serve/entry.h"
#include "serve/counts.h"

typedef enum {
  READY, NO_GLOBAL, NO_CAPABILITY, READ_ONLY, LOCKED, TORN, OPEN_MARKER,
  UNRESOLVED, NO_SOCKET, PORT_IN_USE, NO_LISTEN, LOOP_FAILURE
} Fault;

typedef struct {
  Fault fault;
  const ServeConfig *config;
  int listener, counter;
  const char *expected;
  size_t seen;
} StartupWatch;
extern StartupWatch trace;
extern int real_option_fault;
int startup_capability(const ServeConfig *, const ServeTransportPolicy *);
void demand(int, int);
#define CHECK(c) demand(!!(c),__LINE__)
void observed(char);
void inspect_listener(int);
int serve_service(const ServeConfig *, const ServeTransportPolicy *);
int serve_loop(int, const ServeConfig *, const ServeTransportPolicy *, CountLog *);
#endif
