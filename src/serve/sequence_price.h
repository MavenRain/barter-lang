/* Invoices here are owned server values produced by serve_invoice.
   Use the same effective-term comparison at both price observations. */
static ServeTerms known_terms(const ServeInvoice *i) {
  ServeTerms t = {0};
  t.quote = i->quote;
  t.asset = i->asset;
  t.recipient = i->recipient;
  t.scheme = (McpSpan){i->scheme.bytes,i->scheme.len};
  t.network = (McpSpan){i->network.bytes,i->network.len};
  t.method = (McpSpan){i->method.bytes,i->method.len};
  t.flow = (McpSpan){i->flow.bytes,i->flow.len};
  t.domain_name = (McpSpan){i->name.bytes,i->name.len};
  t.domain_version = (McpSpan){i->version.bytes,i->version.len};
  t.resource = (McpSpan){i->resource.bytes,i->resource.len};
  t.timeout_seconds = i->timeout_seconds;
  return t;
}

static ServeOperation reserve_payment(ServeFlow *f, ServeReservations *table,
                                      ServeMoment now) {
  const ServeSelection *p = &f->payment;
  ServeIdentity key = {0};
  ServeAdmission rc;
  key.network = (McpSpan){f->current.network.bytes,f->current.network.len};
  key.asset = f->current.asset;
  key.payer = p->payer;
  memcpy(key.nonce,p->nonce,sizeof key.nonce);
  key.after = p->after;
  key.before = p->before;
  rc = serve_reserve(table,&key,now,&f->permit);
  switch (rc) {
    case RES_GRANTED:
      f->reserved = 1;
      return log_next(f,COUNT_VERIFY,FLOW_VERIFY);
    case RES_DUPLICATE: return refuse(f,table,FLOW_DUPLICATE);
    case RES_FULL: return refuse(f,table,FLOW_CAPACITY);
    case RES_EXPIRED: return refuse(f,table,FLOW_EXPIRED);
    case RES_ILLEGAL: case RES_CLOCK: case RES_BLOCKED:
      return refuse(f,table,FLOW_UNAVAILABLE);
  }
  return refuse(f,table,FLOW_INTERNAL);
}

static ServeOperation priced(ServeFlow *f, ServeReservations *table, const ServeNotice *n) {
  ServeQuote q;
  ServeInvoice next;
  ServeDecision decision;
  ServeCarrier carrier = f->record.transport == COUNT_DIRECT ? SERVE_DIRECT : SERVE_MCP;
  const char *name = subjects[(unsigned)f->record.subject-1].name;
  if (!n->ok || n->price.status == SERVE_UNAVAILABLE) return refuse(f,table,FLOW_UNAVAILABLE);
  if (!serve_quote(&n->price,(McpSpan){name,strlen(name)},&q))
    return refuse(f,table,FLOW_UPSTREAM);
  if (!serve_invoice(&f->config,carrier,&q,&next)) return refuse(f,table,FLOW_INTERNAL);
  f->current = next;
  f->height = n->price.head;
  if (!f->paid || f->step.op == FLOW_REFRESH) {
    f->pending = FLOW_OFFER;
    return log_next(f,COUNT_CHALLENGE,FLOW_OUTPUT);
  }
  if (f->step.op == FLOW_RECHECK) {
    ServeTerms actual = known_terms(&f->current);
    ServeTerms verified = known_terms(&f->verified);
    decision = serve_before_settlement(&verified,f->evaluation,&actual);
    if (decision == SERVE_MATCH) return issue(f,FLOW_READY);
  } else {
    decision = serve_selected(&f->current,&f->payment);
    if (decision == SERVE_MATCH) return reserve_payment(f,table,n->now);
  }
  if (decision != SERVE_REQUOTE) return refuse(f,table,FLOW_INTERNAL);
  abandon(f,table);
  f->pending = FLOW_OFFER;
  return log_next(f,COUNT_REPRICE,FLOW_RECORD);
}
