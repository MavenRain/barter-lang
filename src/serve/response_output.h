/* Only the sequencer can release a worker object. A refusal, requote or
   indeterminate settlement has a separate public payload. */
typedef struct {
  unsigned status;
  const char *object;
} ServiceError;

static ServiceError service_failure(const ServeFlow *f) {
  switch (f->output) {
    case FLOW_UNCERTAIN:
      return (ServiceError){502,"{\"error\":{\"kind\":\"settlement_unresolved\","
                                 "\"message\":\"Settlement was not confirmed\"}}"};
    case FLOW_DUPLICATE:
      return (ServiceError){503,"{\"error\":{\"kind\":\"duplicate_payment\","
                                 "\"message\":\"Payment already reserved\"}}"};
    case FLOW_CAPACITY:
    case FLOW_UNAVAILABLE:
      return (ServiceError){503,"{\"error\":{\"kind\":\"unavailable\","
                                 "\"message\":\"Service unavailable\"}}"};
    case FLOW_UPSTREAM:
      return (ServiceError){502,"{\"error\":{\"kind\":\"upstream_unavailable\","
                                 "\"message\":\"Upstream response unusable\"}}"};
    case FLOW_INTERNAL:
      return (ServiceError){500,"{\"error\":{\"kind\":\"internal\","
                                 "\"message\":\"Internal error\"}}"};
    case FLOW_EXPIRED:
      return (ServiceError){503,"{\"error\":{\"kind\":\"payment_expired\","
                                 "\"message\":\"Payment expired\"}}"};
    case FLOW_TIMEOUT:
      /* Verification sets verified only on success. Once work completes
         its disposition replaces SERVE_INCOMPLETE before the recheck. */
      if (f->verified.quote.cents && f->evaluation.kind == SERVE_INCOMPLETE)
        return (ServiceError){504,"{\"error\":{\"kind\":\"timeout\","
                                   "\"message\":\"Tool deadline exceeded\"}}"};
      return (ServiceError){504,"{\"error\":{\"kind\":\"timeout\","
                                 "\"message\":\"Operation timed out\"}}"};
    case FLOW_CANCELLED:
      return (ServiceError){200,"{\"error\":{\"kind\":\"cancelled\","
                                 "\"message\":\"Tool cancelled\"}}"};
    case FLOW_HIDDEN: case FLOW_OFFER: case FLOW_ANSWER: case FLOW_MISS:
      break;
  }
  return (ServiceError){0,NULL};
}

static int released(const ServeFlow *f) {
  if (!f->paid) return 0;
  if (f->output == FLOW_ANSWER)
    return f->submitted && f->confirmed && f->receipt.len &&
           serve_billable(f->tool,f->evaluation);
  return f->output == FLOW_MISS && !f->submitted && !f->confirmed &&
         !f->receipt.len && (f->tool == MCP_EXPLAIN || f->tool == MCP_SHOW_LAW) &&
         f->evaluation.outcome == MCP_TOOL_ERROR && f->evaluation.kind == SERVE_LOOKUP_MISS;
}

int serve_response(const ServeFlow *f, const McpPending *p, McpSpan object,
                   char *wire, size_t capacity, ServeResponse *out) {
  char offer[INVOICE_CAP];
  McpWriter w = writer(wire,capacity);
  McpSpan proof, body, empty = {0};
  CountTransport via;
  unsigned status = 200;
  if (!out) return 0;
  memset(out,0,sizeof *out);
  if (!f || !wire || f->step.op != FLOW_OUTPUT ||
      f->receipt.len > sizeof f->receipt.bytes) return 0;
  via = f->record.transport;
  if (!correlation(via,p)) return 0;
  proof = (McpSpan){f->receipt.bytes,f->receipt.len};
  if (f->output == FLOW_ANSWER || f->output == FLOW_MISS) {
    if (!released(f) || !object.data || !object.len || object.len > MCP_OBJECT_MAX)
      return 0;
    result_body(&w,via,p,object,f->evaluation.outcome == MCP_TOOL_ERROR,proof,0);
  } else if (f->output == FLOW_OFFER) {
    size_t n;
    int denied = f->reason == OFFER_SETTLE_DENIED;
    if (f->confirmed || !!f->submitted != denied || !!proof.len != denied ||
        (f->reason != OFFER_UNPAID && !f->paid) || f->current.quote.tool != f->tool)
      return 0;
    n = serve_offer(&f->current,f->reason,offer,sizeof offer);
    if (!n) return 0;
    if (via == COUNT_DIRECT) {
      status = 402;
      mcp_append(&w,(McpSpan){offer,n});
    } else result_body(&w,via,p,(McpSpan){offer,n},1,proof,0);
  } else {
    ServiceError e = service_failure(f);
    if (!e.object || f->confirmed) return 0;
    if (f->output == FLOW_UNCERTAIN) {
      if (!f->submitted || !f->paid || !f->halt) return 0;
    } else {
      /* Never expose a stale reference after a failed price refresh. */
      proof = empty;
    }
    if (via == COUNT_DIRECT) {
      status = e.status;
      mcp_put(&w,e.object);
    } else if (f->output == FLOW_INTERNAL) {
      prefix(&w,p);
      mcp_put(&w,",\"error\":{\"code\":-32603,\"message\":\"Internal error\"}}\n");
    } else {
      result_body(&w,via,p,(McpSpan){e.object,strlen(e.object)},1,proof,0);
    }
  }
  if (w.failed) return 0;
  body = (McpSpan){wire,w.len};
  return envelope(status,via == COUNT_DIRECT ? FRAME_UNKNOWN : FRAME_RPC,
                  body,empty,via == COUNT_DIRECT ? proof : empty,out);
}
