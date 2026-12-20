/* Two negotiated sessions. Advance only the router's synthetic test
   instant. The socket, count, process and supervision clocks stay real. */
#include "serve/routing.h"
static unsigned age_order;

static ServeRoute observe_age(ServeRouter *r, McpScratch *scratch, const FrameRequest *f,
                              ServeMoment moment, ServeMessage *reply) {
  ServeRoute action;
  unsigned live = 0;
  const uint32_t at = age_order < 4 ? 100000u :
                      age_order == 4 ? 399999u : 400000u;
  OBSERVE(++age_order <= 8 && f && f->route == FRAME_RPC);
  moment.monotonic_ms = at;
  action = serve_route(r,scratch,f,moment,reply);
  for (size_t i=0; i<sizeof r->slots/sizeof r->slots[0]; ++i)
    if (r->slots[i].token[0]) ++live;
  OBSERVE(!r->active && !r->issued && r->high_ms == at);
  if (age_order >= 5 && age_order <= 7) {
    OBSERVE(live == (age_order == 5 ? 2u : 1u));
    SIGNAL_EVENT(WATCH_AGE,at);
  }
  if (age_order == 8) OBSERVE(!live);
  return action;
}
#define serve_route observe_age
