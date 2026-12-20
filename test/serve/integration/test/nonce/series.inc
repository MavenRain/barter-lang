static ServeNotice ack(const ServeFlow *f, ServeOperation op) {
  ServeNotice n = {0};
  CHECK(f->step.op == op && f->step.job && f->step.number);
  CHECK(op == FLOW_OUTPUT || f->output == FLOW_HIDDEN);
  n.completed = f->step;
  n.ok = 1;
  n.now = now;
  return n;
}

static void advance(ServeFlow *f, ServeNotice *n, ServeOperation next) {
  unsigned before = n->completed.number;
  CHECK(serve_advance(f,&reservations,n) == next);
  CHECK(f->step.op == next && f->step.number == before+1 &&
        f->step.job == n->completed.job);
}

static void record(ServeFlow *f, CountEvent event, ServeOperation next) {
  ServeNotice n = ack(f,FLOW_RECORD);
  CHECK(f->record.event == event && f->record.subject == COUNT_LIST_BASE);
  CHECK(f->record.height == (event == COUNT_RECEIVED ? 0u : 3u));
  CHECK(f->record.cents == (event == COUNT_RECEIVED ? 0u : 1u));
  advance(f,&n,next);
}

static void begin(ServeFlow *f, const ServeMessage *m) {
  ServeNotice n = {0};
  n.completed = (ServeStep){m->job,0,FLOW_START};
  n.config = &cfg;
  n.payment = &m->payment;
  n.now = now;
  n.ok = 1;
  n.tool = m->call.tool;
  n.transport = m->transport;
  advance(f,&n,FLOW_RECORD);
  CHECK(f->record.transport == m->transport);
  record(f,COUNT_RECEIVED,FLOW_PRICE);
  n = ack(f,FLOW_PRICE);
  n.price = (ServePrice){SERVE_PRICE_OK,3,3,{1,5,20},{1,5,20}};
  advance(f,&n,FLOW_RECORD);
}

static void blocked(const ServeMessage *m, ServeExposure expected) {
  ServeFlow f = {0};
  ServeNotice n;
  uint64_t issued = reservations.issued;
  begin(&f,m);
  record(&f,COUNT_UNAVAILABLE,FLOW_OUTPUT);
  CHECK(!f.reserved && !f.submitted && !f.confirmed && f.output == expected);
  n = ack(&f,FLOW_OUTPUT);
  advance(&f,&n,FLOW_RECORD);
  record(&f,COUNT_DELIVERED,FLOW_DONE);
  CHECK(!f.receipt.len && reservations.issued == issued);
}

/* Separately present a complete second selection to the reservation
   guard, even though the active router itself has already refused it. */
static void intersect(CountTransport target, ServeReserveState state) {
  ServeRouter other = {0};
  ServeMessage m;
  ServeReservation saved = reservations.entries[0];
  CHECK(saved.state == state);
  initialize(&other);
  select_call(&other,target,1,&m);
  blocked(&m,FLOW_DUPLICATE);
  CHECK(serve_retire(&other,m.job,now.monotonic_ms));
  CHECK(reservations.entries[0].state == saved.state &&
        reservations.entries[0].serial == saved.serial &&
        reservations.entries[0].release_ms == saved.release_ms &&
        !memcmp(reservations.entries[0].nonce,saved.nonce,sizeof saved.nonce));
  ++retained;
}

static ServeExpectedTransfer expected_transfer(void) {
  ServeExpectedTransfer expected = {0};
  memcpy(expected.payer.bytes,ticket.payer,sizeof ticket.payer);
  expected.network = LIT("eip155:84532");
  expected.amount = LIT("10000");
  return expected;
}

static void peer_decision(ServeFlow *f, Step step, ReplyMode mode, StubReply *reply) {
  char sent[EXCHANGE_CAP];
  PaymentText wanted;
  size_t n = serve_exchange(&f->current,&f->payment,sent,sizeof sent);
  CHECK(fixture_exchange(&ticket,&wanted) && n && n == wanted.len &&
        !memcmp(sent,wanted.data,n));
  CHECK(stub_arm(&peer,step,mode,now.wall_seconds));
  CHECK(stub_decide(&peer,step,(const unsigned char *)sent,n,reply));
  CHECK(reply->approved && reply->code == 200 && reply->size);
}

static void approve_and_evaluate(ServeFlow *f) {
  ServeExpectedTransfer target = expected_transfer();
  StubReply reply;
  ServeNotice n = ack(f,FLOW_VERIFY);
  peer_decision(f,DO_VERIFY,PLAIN,&reply);
  n.verified = serve_verify_reply(&target,reply.code,(McpSpan){reply.bytes,reply.size});
  CHECK(n.verified == VERIFY_PASSED && !peer.spent);
  advance(f,&n,FLOW_WORK);
  ++verifications;
  n = ack(f,FLOW_WORK);
  n.evaluation = (ServeEvaluation){MCP_SUCCESS,SERVE_ANSWER};
  advance(f,&n,FLOW_RECORD);
  ++evaluations;
  record(f,COUNT_COMPLETE,FLOW_RECHECK);
  n = ack(f,FLOW_RECHECK);
  n.price = (ServePrice){SERVE_PRICE_OK,3,3,{1,5,20},{1,5,20}};
  advance(f,&n,FLOW_READY);
  n = ack(f,FLOW_READY);
  advance(f,&n,FLOW_RECORD);
  record(f,COUNT_SUBMIT,FLOW_SETTLE);
}

static ServeExposure settle(ServeFlow *f, ReplyMode mode) {
  ServeNotice n = ack(f,FLOW_SETTLE);
  ServeExpectedTransfer target = expected_transfer();
  StubReply reply;
  peer_decision(f,DO_SETTLE,mode,&reply);
  ++submissions;
  if (mode == DROP) {
    n.ok = 0;
    ++missed;
  } else {
    n.settled = serve_settle_reply(&target,reply.code,
                                   (McpSpan){reply.bytes,reply.size},&n.receipt);
    CHECK(n.receipt.len && n.settled == (mode == PENDING ? SETTLE_PENDING : SETTLE_CONFIRMED));
    if (mode == PENDING) ++unsupported;
    else ++settled;
  }
  advance(f,&n,FLOW_RECORD);
  record(f,mode == PLAIN ? COUNT_CONFIRMED : COUNT_UNRESOLVED,FLOW_OUTPUT);
  n = ack(f,FLOW_OUTPUT);
  if (mode == PLAIN) {
    CHECK(f->output == FLOW_ANSWER && !reservations.blocked &&
          f->confirmed && !f->halt && f->receipt.len);
    advance(f,&n,FLOW_RECORD);
    record(f,COUNT_DELIVERED,FLOW_DONE);
    ++confirmed;
    return FLOW_DUPLICATE;
  }
  CHECK(f->output == FLOW_UNCERTAIN && reservations.blocked && f->halt && !f->confirmed);
  CHECK((f->receipt.len > 0) == (mode == PENDING));
  advance(f,&n,FLOW_DONE);
  return FLOW_UNAVAILABLE;
}
