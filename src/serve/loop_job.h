/* Check the tool's own channel. A reset or further request bytes make
   the reply undeliverable. A write half-close alone still permits it. */
static ServeInterruption interrupted_job(ServeLoop *s) {
  LoopTool *t = &s->tool;
  LoopPeer *p = t->owner;
  if (!p->lost) {
    char extra;
    ssize_t n = recv(p->fd,&extra,1,MSG_PEEK);
    if (n > 0 || (n < 0 && !loop_later())) p->lost = 1;
  }
  if (p->lost) return FLOW_LOST;
  if (loop_stop || s->failed) return FLOW_SHUTDOWN;
  if (t->cancelled) return FLOW_CANCEL;
  return FLOW_LIVE;
}

static int advance_job(ServeLoop *s, ServeNotice *n) {
  ServeFlow *f = &s->tool.flow;
  n->now = loop_time(s);
  if (serve_advance(f,&s->reservations,n) != FLOW_STALE) return 1;
  s->failed = 1;
  return 0;
}

static void retire_job(ServeLoop *s) {
  LoopTool *t = &s->tool;
  LoopPeer *p = t->owner;
  if (t->flow.halt || t->flow.step.op != FLOW_DONE) s->failed = 1;
  if (!serve_retire(&s->router,t->flow.step.job,loop_time(s).monotonic_ms))
    s->failed = 1;
  release_peer(s,p);
  memset(t,0,sizeof *t);
}

/* Account for the final send before exposing EOF. A confirmed answer
   remains confirmed on delivery failure. A held book admits no new row. */
static void delivered(ServeLoop *s, LoopPeer *p, int ok) {
  if (s->tool.owner == p) {
    ServeFlow *f = &s->tool.flow;
    ServeNotice n = {0};
    n.completed = f->step;
    n.ok = ok;
    if (advance_job(s,&n) && f->step.op == FLOW_RECORD) {
      n.completed = f->step;
      n.ok = log_tool(s,f->record);
      advance_job(s,&n);
    }
    retire_job(s);
  } else {
    p->count.event = ok ? COUNT_DELIVERED : COUNT_DELIVERY_FAILED;
    log_control(s,p->count);
    release_peer(s,p);
  }
}

static void prepare_answer(ServeLoop *s) {
  LoopTool *t = &s->tool;
  LoopPeer *p = t->owner;
  if (p->lost) {
    delivered(s,p,0);
    return;
  }
  if (!serve_response(&t->flow,&t->id,t->result,s->wire,sizeof s->wire,&p->response)) {
    s->failed = 1;
    delivered(s,p,0);
    return;
  }
  p->state = PEER_WRITE;
  p->until = loop_time(s).monotonic_ms + LOOP_IDLE;
}

/* Pump local transitions immediately. Yield on an outstanding read,
   transfer, worker or write. Never cancel an issued settlement. */
static void drive_job(ServeLoop *s) {
  LoopTool *t = &s->tool;
  ServeFlow *f = &t->flow;
  if (!t->owner || t->owner->state != PEER_TOOL) return;
  for (;;) {
    ServeNotice n = {0};
    n.completed = f->step;
    n.now = loop_time(s);
    n.stop = interrupted_job(s);
    switch (f->step.op) {
      case FLOW_RECORD:
        n.ok = log_tool(s,f->record);
        /* Check the channel and termination again after durable sync. */
        n.stop = interrupted_job(s);
        break;
      case FLOW_PRICE: case FLOW_RECHECK: case FLOW_REFRESH:
        if (!observe_price(s,&n)) return;
        break;
      case FLOW_VERIFY: case FLOW_SETTLE:
        if (!perform_post(s,&n)) return;
        break;
      case FLOW_WORK:
        if (!perform_work(s,&n)) return;
        break;
      case FLOW_READY:
        n.ok = t->room && s->book->state == COUNT_READY;
        break;
      case FLOW_OUTPUT:
        prepare_answer(s);
        return;
      case FLOW_START: case FLOW_DONE: case FLOW_STALE:
        s->failed = 1;
        retire_job(s);
        return;
    }
    if (!advance_job(s,&n)) {
      retire_job(s);
      return;
    }
  }
}
