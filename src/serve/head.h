#ifndef BARTER_SERVE_HEAD_H
#define BARTER_SERVE_HEAD_H
#include "serve/config.h"

enum { SERVE_HEAD_MS = 2000 };
typedef enum {
  HEAD_WAIT, HEAD_RECEIVED, HEAD_TIMEOUT, HEAD_CANCELLED, HEAD_IO
} ServeHeadState;

typedef struct {
  int fd, active, connected;
  uint64_t deadline;
  size_t sent;
  ServePriceReader reply;
} ServeHead;

/* One fresh nonblocking loopback connection and the exact six request
   bytes per observation. All times are monotonic milliseconds. A zeroed
   or completed job can be started. Preserve any in-flight job on refusal. */
int serve_head_begin(ServeHead *, ServeLocalEndpoint, uint64_t now);

/* HEAD_RECEIVED reports the parser's verdict after clean EOF. Oversize
   and invalid bytes may be rejected early as HEAD_IO. Every other
   state returns a cleared unavailable view. Close on every terminal path. */
ServeHeadState serve_head_step(ServeHead *, uint64_t now, int cancel, ServePrice *);
#endif
