/* Check reservation ownership before asking for durable storage. Check
   again after the sync, at the only transition that can expose SETTLE. */
static ServeExposure eligible(const ServeFlow *f, const ServeReservations *table,
                              const ServeNotice *n) {
  const ServeReservation *r;
  if (n->stop != FLOW_LIVE) return interrupted(n->stop);
  if (!n->ok || table->blocked || !f->reserved || f->submitted ||
      f->permit.index >= sizeof table->entries/sizeof table->entries[0])
    return FLOW_UNAVAILABLE;
  r = &table->entries[f->permit.index];
  if (r->serial != f->permit.serial || r->state != RES_WORK ||
      n->now.wall_seconds < table->high.wall_seconds ||
      n->now.monotonic_ms < table->high.monotonic_ms) return FLOW_UNAVAILABLE;
  if (n->now.wall_seconds <= r->after || n->now.wall_seconds >= r->before ||
      n->now.monotonic_ms >= r->release_ms) return FLOW_EXPIRED;
  return FLOW_HIDDEN;
}

static ServeOperation readiness(ServeFlow *f, ServeReservations *table, const ServeNotice *n) {
  ServeExposure why = eligible(f,table,n);
  if (why != FLOW_HIDDEN) return refuse(f,table,why);
  table->high = n->now;
  return log_next(f,COUNT_SUBMIT,FLOW_SETTLE);
}

static ServeOperation dispatch(ServeFlow *f, ServeReservations *table, const ServeNotice *n) {
  ServeExposure why = eligible(f,table,n);
  if (why == FLOW_HIDDEN && serve_submit_once(table,f->permit,n->now)) {
    f->submitted = 1;
    return issue(f,FLOW_SETTLE);
  }
  /* A marker is durable and no transfer has been dispatched. Close the
     marker with a definite local decline before any other count event. */
  abandon(f,table);
  f->pending = why == FLOW_HIDDEN ? FLOW_UNAVAILABLE : why;
  return log_next(f,COUNT_DECLINED,FLOW_RECORD);
}

static ServeOperation settlement(ServeFlow *f, ServeReservations *table,
                                  const ServeNotice *n) {
  ServeReserveState state = RES_UNKNOWN;
  CountEvent event = COUNT_UNRESOLVED;
  ServeOperation next = FLOW_OUTPUT;
  f->pending = FLOW_UNCERTAIN;
  if (n->ok && n->receipt.len && n->receipt.len <= sizeof n->receipt.bytes) {
    switch (n->settled) {
      case SETTLE_CONFIRMED:
        state = RES_ACCEPTED;
        f->confirmed = 1;
        event = COUNT_CONFIRMED;
        f->pending = FLOW_ANSWER;
        f->receipt = n->receipt;
        break;
      case SETTLE_DENIED:
        state = RES_DECLINED;
        event = COUNT_DECLINED;
        f->pending = FLOW_UNAVAILABLE;
        f->reason = OFFER_SETTLE_DENIED;
        f->receipt = n->receipt;
        next = FLOW_REFRESH;
        break;
      case SETTLE_PENDING:
        f->receipt = n->receipt;
        break;
      case SETTLE_UNRESOLVED:
        break;
    }
  }
  if (!serve_resolve(table,f->permit,state)) {
    table->blocked = 1;
    f->halt = 1;
  }
  f->reserved = 0;
  if (state == RES_UNKNOWN) f->halt = 1;
  return log_next(f,event,next);
}

static ServeOperation recorded(ServeFlow *f, ServeReservations *table, const ServeNotice *n) {
  CountEvent event = f->record.event;
  ServeOperation next = f->after_record;
  if (!n->ok) {
    abandon(f,table);
    f->halt = 1;
    if (next == FLOW_DONE) return issue(f,FLOW_DONE);
    if (!f->confirmed && event != COUNT_UNRESOLVED) f->pending = FLOW_UNAVAILABLE;
    return issue(f,FLOW_OUTPUT);
  }
  if (event == COUNT_SUBMIT) return dispatch(f,table,n);
  if (event == COUNT_DECLINED && next == FLOW_RECORD)
    return refuse(f,table,f->pending);
  if (next == FLOW_DONE || next == FLOW_OUTPUT) return issue(f,next);
  if (n->stop != FLOW_LIVE) return refuse(f,table,interrupted(n->stop));
  if (event == COUNT_REPRICE) return log_next(f,COUNT_CHALLENGE,FLOW_OUTPUT);
  return issue(f,next);
}
