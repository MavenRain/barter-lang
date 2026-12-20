/* No production parser, price selector, billability or count predicate
   supplies an expectation. History refers only to earlier successful reads. */
typedef struct {
  uint64_t height;
  unsigned cents, verified, worked, sent, releases, confirmed;
} Oracle;

static void observe(Oracle *o, Variant id, char step) {
  if (step == 'P' && id != FIRST_DOWN && id != FIRST_BAD && id != EARLY_LOSS) {
    o->height = id == RAISE || id == LOWER || id == HEIGHT_ONLY ? 4 : 3;
    o->cents = id == RAISE || id == FELL ? 2 : 1;
  }
  if (step == 'Q' && id != FINAL_DOWN && id != FINAL_BAD) {
    o->height = id == HEIGHT_ONLY ? UINT64_MAX : 4;
    o->cents = id == ROSE ? 2 : 1;
  }
  if (step == 'H' && id != REFRESH_DOWN) {
    o->height = 4;
    o->cents = 2;
  }
}

static void exact_terms(const ServeInvoice *i) {
  static const unsigned char expected[] = {
    3,108,189,83,132,44,84,38,99,78,121,41,84,30,194,49,143,61,207,126
  };
  CHECK(i->scheme.len == 5 && !memcmp(i->scheme.bytes,"exact",5));
  CHECK(i->network.len == 12 && !memcmp(i->network.bytes,"eip155:84532",12));
  CHECK(i->name.len == 4 && !memcmp(i->name.bytes,"USDC",4));
  CHECK(i->version.len == 1 && i->version.bytes[0] == '2');
  CHECK(i->method.len == 7 && !memcmp(i->method.bytes,"eip3009",7));
  CHECK(i->flow.len == 13 && !memcmp(i->flow.bytes,"authorization",13));
  CHECK(i->timeout_seconds == 60 && !memcmp(i->asset.bytes,expected,sizeof expected));
  for (size_t j=0; j<20; ++j) CHECK(i->recipient.bytes[j] == 34);
}

static void check_quote(Oracle *o, const Scenario *s, CountTransport via) {
  const ServeInvoice *i = &job.current;
  char path[128], height[32];
  const char *base = via == COUNT_DIRECT ? "https://author.invalid" : "mcp://tool";
  int n = snprintf(path,sizeof path,"%s/%s",base,routes[s->tool]);
  CHECK(n>0 && (size_t)n<sizeof path && i->resource.len == (size_t)n);
  CHECK(!memcmp(i->resource.bytes,path,(size_t)n));
  exact_terms(i);
  CHECK(snprintf(height,sizeof height,"%llu",(unsigned long long)o->height)>0);
  CHECK(i->quote.tool == s->tool && i->quote.cents == o->cents);
  CHECK(!strncmp(i->quote.height,height,sizeof i->quote.height));
  CHECK(!strncmp(i->quote.amount,o->cents == 1 ? "10000" : "20000",sizeof i->quote.amount));
}

static void check_output(Oracle *o, const Scenario *s, CountTransport via) {
  const char *receipt = NULL;
  CHECK(++o->releases == 1 && job.output == s->exposure);
  if (s->exposure == FLOW_ANSWER) {
    CHECK(job.confirmed && o->sent == 1 && o->confirmed == 1);
    receipt = "classified-success";
  } else CHECK(!job.confirmed && !o->confirmed);
  if (s->exposure == FLOW_MISS) {
    CHECK(!o->sent && o->worked && job.evaluation.kind == SERVE_LOOKUP_MISS);
  }
  if (s->exposure == FLOW_OFFER) {
    check_quote(o,s,via);
    CHECK(job.reason == (s->id == DENY_VERIFY ? OFFER_VERIFY_DENIED :
                         s->id == DENY_SETTLE ? OFFER_SETTLE_DENIED : OFFER_UNPAID));
  }
  if (s->id == PENDING) receipt = "classified-pending";
  if (s->id == DENY_SETTLE || s->id == REFRESH_DOWN) receipt = "classified-denial";
  if (receipt) {
    CHECK(job.receipt.len == strlen(receipt));
    CHECK(!memcmp(job.receipt.bytes,receipt,strlen(receipt)));
  } else CHECK(job.receipt.len == 0);
}

static void check_step(Oracle *o, const Scenario *s, CountTransport via, char step) {
  CHECK(job.step.op == operation(step));
  if (step != 'O') CHECK(job.output == FLOW_HIDDEN);
  if (operation(step) == FLOW_RECORD) {
    CountRecord r = job.record;
    CHECK(r.event == event(step) && r.event != COUNT_EVENT_LIMIT);
    CHECK(r.transport == via && r.subject == subjects[s->tool]);
    CHECK(r.height == o->height && r.cents == o->cents);
    if (step == 'f') CHECK(++o->confirmed == 1 && o->sent == 1);
  }
  if (step == 'V') {
    CHECK(++o->verified == 1 && job.reserved && !job.submitted);
    CHECK(job.permit.index<512 && table.entries[job.permit.index].state == RES_WORK);
    check_quote(o,s,via);
  }
  if (step == 'W') CHECK(++o->worked == 1 && o->verified && !o->sent);
  if (step == 'K' || step == 'S') {
    CHECK(o->verified && o->worked && job.permit.index<512);
    CHECK(job.payment.original.len == 8 && !memcmp(job.payment.original.bytes,"retained",8));
    CHECK(job.verified.quote.cents == o->cents);
    exact_terms(&job.verified);
    CHECK(job.verified.quote.tool == s->tool);
    CHECK(!strncmp(job.verified.quote.amount,o->cents == 1 ? "10000" : "20000",7));
    CHECK(job.verified.resource.len == job.current.resource.len);
    CHECK(job.verified.resource.len <= sizeof job.verified.resource.bytes);
    CHECK(!memcmp(job.verified.resource.bytes,job.current.resource.bytes,
                  job.verified.resource.len));
    CHECK(!strncmp(job.verified.quote.height,s->id == HEIGHT_ONLY ? "4" : "3",21));
    check_quote(o,s,via);
  }
  if (step == 'S') {
    CHECK(++o->sent == 1 && job.submitted && !job.confirmed);
    CHECK(table.entries[job.permit.index].state == RES_SENT);
  }
  if (step == 'O') check_output(o,s,via);
}

static void final_state(Oracle *o, const Scenario *s) {
  Variant id = s->id;
  int unresolved = s->exposure == FLOW_UNCERTAIN;
  int halt = unresolved || id == NO_STORAGE || id == MARKER_FAIL ||
             id == VERIFY_LOG_FAIL || id == DISPOSITION_FAIL;
  CHECK(job.step.op == FLOW_DONE && job.output == FLOW_HIDDEN && o->releases == 1);
  CHECK(job.submitted == (int)o->sent && job.confirmed == (int)o->confirmed);
  CHECK(job.halt == halt && table.blocked == (unresolved || id == BLOCKED));
  if (o->sent) {
    ServeReserveState result = o->confirmed ? RES_ACCEPTED :
                               unresolved ? RES_UNKNOWN : RES_DECLINED;
    CHECK(table.entries[0].state == result);
    CHECK(table.entries[0].nonce[31] == 0x53 && table.entries[0].payer.bytes[1] == 0x63);
  } else if (id != FULL && id != REPLAY && id != BLOCKED) {
    CHECK(table.entries[0].state == RES_EMPTY);
  }
  for (unsigned i=0; i<512; ++i) {
    CHECK(table.entries[i].state != RES_SENT && table.entries[i].state != RES_WORK);
    if (id == FULL) CHECK(table.entries[i].state == RES_ACCEPTED);
  }
}
