#ifndef TEST_POST_CONTRACT_H
#define TEST_POST_CONTRACT_H
#include "serve/config.h"

/* The caller retains the validated configuration and body until terminal
   status. A single fresh transfer per job, never reusable connections.
   The deadline is absolute monotonic milliseconds. */
typedef enum { POST_VERIFY = 1, POST_SETTLE } ServePostOp;
typedef enum {
  POST_ACTIVE, POST_RECEIVED, POST_OFFLINE, POST_TIMEOUT,
  POST_INVALID, POST_CANCELED
} ServePostStatus;
typedef struct ServeTransfer ServeTransfer;
typedef struct {
  ServeTransfer *active;
  unsigned code;
  size_t received;
  char body[65537];
} ServePost;
int serve_post_begin(ServePost *, const ServeConfig *, const ServeTransportPolicy *,
                     ServePostOp, McpSpan body, uint64_t until_ms);
ServePostStatus serve_post_step(ServePost *, int cancel);
#endif
