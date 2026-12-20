/* Freeze only the router's monotonic stamp in this test image.
   Deadlines, actual I/O, observation and validation stay on real clocks. */
#include "serve/routing.h"
static unsigned attempts;
static uint64_t router_time = 100000;
static int appears_call(McpSpan body) {
  static const char marker[] = "\"method\":\"tools/call\"";
  for (size_t i=0; i+sizeof marker-1 <= body.len; ++i)
    if (!memcmp(body.data+i,marker,sizeof marker-1)) return 1;
  return 0;
}
static ServeRoute timed_route(ServeRouter *r, McpScratch *scratch, const FrameRequest *f,
                              ServeMoment moment, ServeMessage *out) {
  ServeRoute action;
  /* The native tool attempts use a modern name or legacy body.
     This private test sends no other legacy methods with an argument. */
  int call = f->route == FRAME_LIST ||
             (f->route == FRAME_RPC && f->method == FRAME_BODY &&
              f->body.len < 4096 && f->body.len > 12 &&
              (f->tool.data || (f->session.data && appears_call(f->body))));
  if (call) {
    ++attempts;
    if (attempts == 9) router_time += 249;
    if (attempts == 12) ++router_time;
  }
  moment.monotonic_ms = router_time;
  action = serve_route(r,scratch,f,moment,out);
  if (call) SIGNAL_EVENT(WATCH_DEBIT,r->tool_credit);
  return action;
}

static int timed_retire(ServeRouter *r, uint64_t job, uint64_t real_ms) {
  OBSERVE(real_ms);
  return serve_retire(r,job,router_time);
}
#define serve_route timed_route
#define serve_retire timed_retire
