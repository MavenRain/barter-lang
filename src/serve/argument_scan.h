#ifndef BARTER_SERVE_ARGUMENT_SCAN_H
#define BARTER_SERVE_ARGUMENT_SCAN_H

#include "serve/argument_types.h"

/* Compare a bounded, already read prefix. Longer tokens cannot match.
   Only command, option and network spellings need local copies. */
static inline int argument_is(const unsigned char *prefix, size_t n, const char *literal) {
  size_t k = 0;
  while (k < n && literal[k] && prefix[k] == (unsigned char)literal[k]) ++k;
  return k == n && !literal[k];
}

static inline ServeConfigResult argument_key(const unsigned char *prefix, size_t n) {
  static const char *const keys[] = {
    "", "--listen-port", "--price-port", "--origin", "--facilitator",
    "--pay-to", "--profile", "--counts"
  };
  unsigned i;
  ServeConfigField bad = n >= 2 && prefix[0] == '-' && prefix[1] == '-'
                         ? SERVE_UNKNOWN : SERVE_POSITIONAL;
  for (i = SERVE_LISTEN; i <= SERVE_COUNTS; ++i)
    if (argument_is(prefix, n, keys[i]))
      return (ServeConfigResult){(ServeConfigField)i, SERVE_CFG_OK};
  return (ServeConfigResult){bad, SERVE_CFG_UNEXPECTED};
}

static inline ArgumentWord argument_scan(const char *address, unsigned cap, int position,
                                         ServeConfigField pending) {
  unsigned char prefix[14];
  size_t n;
  ArgumentWord w = {{address,0},{pending,SERVE_CFG_OK},cap,0,0,0};
  for (n = 0; n <= cap; ++n) {
    unsigned char c = argument_octet(address, n);
    if (!c) break;
    if (n < sizeof prefix) prefix[n] = c;
    if (n == 1 && pending != SERVE_NO_FIELD && prefix[0] == '-' && c == '-') {
      w.lookahead = 1;
      w.text.len = 2;
      w.status.reason = SERVE_CFG_NO_VALUE;
      return w;
    }
  }
  w.text.len = n;
  if (position == 1) {
    w.command = argument_is(prefix, n, "serve");
  } else if (pending == SERVE_NO_FIELD) {
    w.status = argument_key(prefix, n);
  } else if (!n || n > cap || (pending == SERVE_PAY_TO && n != 42)) {
    w.status.reason = SERVE_CFG_LENGTH;
  } else if (pending == SERVE_PROFILE) {
    if (n < 11) w.status.reason = SERVE_CFG_SYNTAX;
    else w.known_network = argument_is(prefix, n, "eip155:8453") ||
                           argument_is(prefix, n, "eip155:84532");
  }
  return w;
}
#endif
