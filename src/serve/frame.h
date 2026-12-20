#ifndef BARTER_SERVE_FRAME_H
#define BARTER_SERVE_FRAME_H
#include "mcp/json.h"

enum {
  HTTP_REQUEST_LINE = 2048, HTTP_HEADER_COUNT = 64, HTTP_HEADERS = 32768,
  HTTP_BODY = 8388608, HTTP_BUFFER = HTTP_HEADERS + HTTP_BODY + 1
};

typedef enum {
  FRAME_UNKNOWN, FRAME_CHECK, FRAME_FMT, FRAME_EXPLAIN, FRAME_LIST, FRAME_LAW, FRAME_RPC
} FrameRoute;
typedef enum { FRAME_BODY, FRAME_DELETE } FrameAction;
typedef enum { FRAME_MORE, FRAME_BOUNDARY, FRAME_EOF, FRAME_EXPIRED } FrameInput;
typedef enum { FRAME_WAIT, FRAME_FULL, FRAME_ACCEPT, FRAME_REJECT } FrameState;
typedef struct {
  FrameRoute route;
  FrameAction method;
  McpSpan host, origin, payment, session, protocol, rpc_method, tool, body;
} FrameRequest;
typedef struct {
  FrameState state;
  unsigned status;
  size_t consumed, headers, wanted;
  FrameRequest partial;
  const char *base;
} ServeFrame;

/* Zero-initialize once per connection. Input is a stable append-only
   buffer. After FULL check for queued bytes before signaling BOUNDARY.
   Accepted spans borrow that buffer until the exchange is retired. */
FrameState serve_http_frame(ServeFrame *state, McpSpan configured_origin,
                            McpSpan available, FrameInput signal, FrameRequest *out);
#endif
