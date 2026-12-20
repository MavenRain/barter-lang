#ifndef BARTER_SERVICE_TEST_WATCH_H
#define BARTER_SERVICE_TEST_WATCH_H
#include "../service/observe.h"
#include <stddef.h>

void observe_check(int);
void observe_event(WatchKind kind, uint32_t value, const void *data, size_t size);
#define OBSERVE(c) observe_check(!!(c))
#define SIGNAL_EVENT(k,v) observe_event((k),(uint32_t)(v),NULL,0)
extern uint16_t test_listener, test_prices, test_facilitator;
#endif
