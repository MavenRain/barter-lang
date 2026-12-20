#ifndef BARTER_SERVE_ARGUMENT_MATCH_H
#define BARTER_SERVE_ARGUMENT_MATCH_H

#include "serve/argument_access.h"

/* Read neither range on unequal lengths. Keep earlier and later byte
   accesses sequenced and stop on the first differing byte. */
static inline int argument_match(McpSpan first, McpSpan second) {
  size_t i;
  if (first.len != second.len) return 0;
  for (i = 0; i < first.len; ++i) {
    unsigned char a = argument_peer_byte(first.data, i);
    unsigned char b = argument_peer_byte(second.data, i);
    if (a != b) return 0;
  }
  return 1;
}
#endif
