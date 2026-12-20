#ifndef BARTER_SERVE_ROUTING_H
#define BARTER_SERVE_ROUTING_H
#include "mcp/rpc.h"
#include "serve/counts.h"
#include "serve/frame.h"
#include "serve/invoice.h"
#include "serve/reservations.h"

enum { SERVE_SESSION_CHARS = 32, SERVE_SESSIONS = 32 };
typedef struct {
  char token[SERVE_SESSION_CHARS+1];
  uint64_t touched;
  McpSession session;
  int closing;
} ServeSession;
typedef struct {
  ServeSession slots[SERVE_SESSIONS];
  uint64_t active, issued, high_ms;
  unsigned owner;
  uint64_t last_tool, last_control;
  unsigned tool_credit, control_credit;
} ServeRouter;

typedef enum { ROUTE_ERROR, ROUTE_CONTROL, ROUTE_TOOL, ROUTE_CANCEL } ServeRoute;
typedef enum { AUTH_NONE, AUTH_EXPIRED, AUTH_PRESENT } ServePaymentState;
typedef struct {
  CountTransport transport;
  unsigned status;
  McpSpan body;
  char session[SERVE_SESSION_CHARS+1];
  uint64_t job;
  McpPending id;
  McpCall call;
  ServePaymentState authorization;
  ServeSelection payment;
} ServeMessage;

/* One accepted HTTP frame. The input bytes stay immutable. Returned
   control bytes and decoded call input borrow the scratch until the
   next route. Copy them before accepting another exchange. An admitted
   tool owns the sole slot through completed delivery or failure. */
ServeRoute serve_route(ServeRouter *, McpScratch *, const FrameRequest *,
                       ServeMoment, ServeMessage *out);
int serve_retire(ServeRouter *, uint64_t job, uint64_t monotonic_ms);
#endif
