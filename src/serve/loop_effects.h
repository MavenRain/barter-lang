/* One outstanding operation per paid call. A zero return is a pending
   operation. Only the sequencer can issue a new operation. */
static int observe_price(ServeLoop *s, ServeNotice *n) {
  ServeHead *head = &s->tool.price;
  ServeHeadState state;
  if (!head->active && (n->stop != FLOW_LIVE ||
      !serve_head_begin(head,s->cfg->price,n->now.monotonic_ms))) return 1;
  state = serve_head_step(head,n->now.monotonic_ms,n->stop != FLOW_LIVE,&n->price);
  if (state == HEAD_WAIT) return 0;
  n->ok = state == HEAD_RECEIVED;
  if (state == HEAD_TIMEOUT && n->stop == FLOW_LIVE) n->stop = FLOW_DEADLINE;
  return 1;
}

static int start_post(ServeLoop *s, const ServeNotice *n, int settlement) {
  LoopTool *t = &s->tool;
  McpSpan body;
  if (!settlement) {
    if (n->stop != FLOW_LIVE) return 0;
    t->exchange_bytes = serve_exchange(&t->flow.current,&t->flow.payment,
                                       t->exchange,sizeof t->exchange);
  }
  /* Keep the verified request intact even on an equal-price height
     change. Settlement cannot reconstruct or alter any of these bytes. */
  body = (McpSpan){t->exchange,t->exchange_bytes};
  return body.len && serve_post_begin(&t->post,s->cfg,s->policy,
            settlement ? POST_SETTLE : POST_VERIFY,body,n->now.monotonic_ms+3000);
}

static int perform_post(ServeLoop *s, ServeNotice *n) {
  LoopTool *t = &s->tool;
  ServePost *p = &t->post;
  int settlement = n->completed.op == FLOW_SETTLE;
  ServePostStatus state;
  if (!p->active && !start_post(s,n,settlement)) return 1;
  state = serve_post_step(p,!settlement && n->stop != FLOW_LIVE);
  if (state == POST_ACTIVE) return 0;
  if (state == POST_RECEIVED) {
    const ServeInvoice *i = settlement ? &t->flow.verified : &t->flow.current;
    ServeExpectedTransfer expected;
    McpSpan reply = {p->body,p->received};
    expected.payer = t->flow.payment.payer;
    expected.network = (McpSpan){i->network.bytes,i->network.len};
    expected.amount = (McpSpan){i->quote.amount,strlen(i->quote.amount)};
    n->ok = 1;
    if (settlement)
      n->settled = serve_settle_reply(&expected,p->code,reply,&n->receipt);
    else n->verified = serve_verify_reply(&expected,p->code,reply);
  } else if (!settlement && n->stop == FLOW_LIVE) {
    if (state == POST_TIMEOUT) n->stop = FLOW_DEADLINE;
    if (state == POST_INVALID) {
      n->ok = 1;
      n->verified = VERIFY_UNAVAILABLE;
    }
  }
  return 1;
}

static int perform_work(ServeLoop *s, ServeNotice *n) {
  LoopTool *t = &s->tool;
  int64_t now = (int64_t)n->now.monotonic_ms;
  AuthorReport report;
  AuthorState state;
  if (!t->author.active && (n->stop != FLOW_LIVE ||
      !serve_author_begin(&t->author,n->completed.job,&t->call,now))) return 1;
  state = serve_author_step(&t->author,now,n->stop != FLOW_LIVE,s->object,&report);
  if (state == AUTHOR_BUSY) return 0;
  if (state == AUTHOR_BROKEN) s->failed = 1;
  if (state == AUTHOR_EXPIRED) {
    n->ok = 1;
    n->evaluation = (ServeEvaluation){MCP_INTERNAL,SERVE_TIMEOUT};
  }
  if (state != AUTHOR_RESULT || n->stop != FLOW_LIVE) return 1;
  if (report.job != n->completed.job || !report.packet_eof || !report.broker_reaped ||
      !report.worker_reaped || report.broker_status || !report.object.len ||
      report.object.data != s->object || report.object.len > sizeof s->object) {
    s->failed = 1;
    return 1;
  }
  t->result = report.object;
  n->evaluation = serve_evaluation(t->flow.tool,report.outcome,t->result,&s->scratch);
  if (serve_billable(t->flow.tool,n->evaluation)) {
    /* Size the prospective success on a private copy before recording
       completion. This cannot advance a step, authorize submission or
       publish any bytes. The live flow still needs its final price. */
    ServeFlow proposed = t->flow;
    proposed.evaluation = n->evaluation;
    proposed.step.op = FLOW_READY;
    t->room = serve_answer_room(&proposed,&t->id,t->result,s->wire,sizeof s->wire);
    if (!t->room) return 1;
  }
  n->ok = 1;
  return 1;
}
