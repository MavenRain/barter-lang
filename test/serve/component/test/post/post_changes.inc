static int changed(const Record *r, Byte *site, unsigned width, uint32_t value,
                   Difference why, unsigned *controls) {
  Positions scratch = {0};
  Byte original[4];
  Difference result;
  if (!site || (width != 1 && width != 4) || site < r->bytes.p ||
      (size_t)(site-r->bytes.p) > r->bytes.n-width) return 0;
  memcpy(original,site,width);
  if (width == 1) site[0] ^= 1;
  else {
    for (unsigned i = 0; i < 4; ++i) site[i] = (Byte)(value>>(24-8*i));
  }
  result = compare_row(r->bytes,&r->spec,&scratch);
  memcpy(site,original,width);
  if (result != why || compare_row(r->bytes,&r->spec,&scratch) != MATCH) return 0;
  ++*controls;
  return 1;
}

static int check_changes(const Record *r, unsigned *controls) {
  static const Difference why[FIELDS] = {
    WRONG_ORDER,WRONG_PHASE,TARGET_PORT,TRAP_PORT,OUTCOME,HTTP_CODE,
    REQUEST_SIZE,SENT_SIZE,PLAN_SIZE,EXPOSED_SIZE,DELAY,CLOSURE
  };
  const Case *c = &r->spec;
  const Positions *p = &r->change;
  uint32_t other = 1024;
  uint32_t replacement[FIELDS] = {
    0,0,0,0,6,1,UINT32_MAX,UINT32_MAX,UINT32_MAX,UINT32_MAX,
    c->sample == 21 ? 294u : 8500u,0
  };
  for (unsigned i = 0; i < FIELDS; ++i)
    if (!changed(r,r->bytes.p+4*i,4,replacement[i],why[i],controls)) return 0;
  if (!changed(r,p->method,1,0,METHOD,controls) ||
      !changed(r,p->route,1,0,ROUTE,controls) ||
      !changed(r,p->payload,1,0,REQUEST_BODY,controls)) return 0;
  for (unsigned i = 0; i < 5; ++i)
    if (!changed(r,p->fields[i],1,0,HEADERS,controls)) return 0;
  if (c->index > 1) {
    while (other == c->ports.target || other == c->ports.trap) ++other;
    if (!changed(r,r->bytes.p+8,4,other,TARGET_PORT,controls) ||
        !changed(r,r->bytes.p+12,4,other,TRAP_PORT,controls)) return 0;
  }
  if (c->want.sent && !changed(r,p->response,1,0,PEER_BYTES,controls)) return 0;
  if (c->sample >= 14 && c->sample <= 16 &&
      !changed(r,p->fill,1,0,PEER_PAD,controls)) return 0;
  if (c->want.shown && (!changed(r,p->exposed,1,0,SHOWN_BYTES,controls) ||
                        !changed(r,r->bytes.p+44,4,2,CLOSURE,controls))) return 0;
  if (c->sample == 21 && !changed(r,r->bytes.p+40,4,500,DELAY,controls)) return 0;
  return 1;
}
