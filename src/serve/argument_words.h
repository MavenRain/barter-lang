#ifndef BARTER_SERVE_ARGUMENT_WORDS_H
#define BARTER_SERVE_ARGUMENT_WORDS_H

#include "serve/argument_match.h"

static inline ArgumentWord argument_word(const ArgumentCursor *cursor,
                                         ServeConfigField pending) {
  static const unsigned limits[] = { 13, 5, 5, 267, 512, 42, 12, 1024 };
  int index = cursor->next;
  unsigned cap = index == 1 ? 5u : limits[pending];
  const char *address = argument_slot(cursor->vector, index);
  return argument_scan(address, cap, index, pending);
}

static inline void argument_advance(ArgumentCursor *cursor) {
  ++cursor->next;
}

static inline ArgumentRepeat argument_pair(unsigned earlier, unsigned later,
                                            McpSpan first, McpSpan second) {
  return (ArgumentRepeat){earlier, later, argument_match(first, second)};
}
#endif
