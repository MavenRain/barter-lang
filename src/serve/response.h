#ifndef BARTER_SERVE_RESPONSE_H
#define BARTER_SERVE_RESPONSE_H
#include "serve/routing.h"
#include "serve/sequence.h"

typedef struct {
  char head[HTTP_HEADERS];
  size_t length;
  McpSpan body;
} ServeResponse;

/* Validate a complete, reaped worker's private object. No worker exit
   or IO assurance may be inferred from this check alone. Scratch and
   object bytes are disjoint. Neither the object nor ID may be mutated. */
ServeEvaluation serve_evaluation(McpTool, McpOutcome, McpSpan object, McpScratch *);

/* Before settlement, check both representations with room for the
   maximum receipt. A miss can be delivered with no receipt. The final
   output constructor still requires explicit release by the sequence. */
int serve_answer_room(const ServeFlow *, const McpPending *, McpSpan object,
                      char *scratch, size_t capacity);
int serve_response(const ServeFlow *, const McpPending *, McpSpan object,
                   char *wire, size_t capacity, ServeResponse *out);

/* Control responses and transport failures. A session token is legal
   only on a successful initialization. Method refusal selects Allow
   from the actual route. Failure clears the complete output view. */
int serve_control_response(unsigned status, FrameRoute route, McpSpan body,
                           McpSpan session, ServeResponse *out);
#endif
