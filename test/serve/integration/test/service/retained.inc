static void submitted_pair(Pair *p) {
  Facilitator *stub = &local.facilitator;
  const char *name = p->example.tool;
  plan_post(stub,&p->selected,1,DO_SETTLE,HOLD_BODY);
  price_step(&active);
  watch(WATCH_DURABLE,1,NULL);
  watch(WATCH_SETTLE,stub->child.port,NULL);
  on_request(stub);
  before_body(stub);
  REQUIRE(stub->totals.verifies == 1 && stub->totals.accepted == 2 &&
          stub->totals.submissions == 1 && stub->totals.consumed == 1);
  count_line(p->first,name,"submit",&active);
  held(p,1);
  continue_post(stub);
  finish_post(stub,local.api.session);
  check_receipt(stub);
  watch(WATCH_CONFIRMED,1,NULL);
  count_line(p->first,name,"confirmed",&active);
  busy_lines(p);
  read_response(p->caller);
  want_object(p->first,&p->example,stub->proof);
  sent();
  count_line(p->first,name,"delivered",&active);
  check_book(1);
  price_quiet();
  quiet_facilitator(stub);
}

static void retained(Pair *p, const PaymentText *bytes) {
  int fd;
  Facilitator *stub = &local.facilitator;
  record_line(JOURNAL_GATE,bytes == &p->alternate ? "retained-upper" : "retained-lower");
  fd = second(p,bytes);
  price_step(&active);
  read_response(fd);
  want_error(p->other,"503 Service Unavailable",
             "{\"error\":{\"kind\":\"duplicate_payment\","
             "\"message\":\"Payment already reserved\"}}",NULL);
  sent();
  count_line(p->other,p->example.tool,"received",NULL);
  count_line(p->other,p->example.tool,"unavailable",&active);
  count_line(p->other,p->example.tool,"delivered",&active);
  check_book(1);
  price_quiet();
  quiet_facilitator(stub);
  REQUIRE(stub->serial == 1 && stub->totals.verifies == 1 &&
          stub->totals.submissions == 1 && stub->totals.consumed == 1 &&
          stub->totals.accepted == 2 && !stub->totals.denied);
}

static void new_nonce(Pair *p) {
  static const char denial[] =
    "{\"isValid\":false,\"invalidReason\":\"invalid_exact_evm_payload_signature\"}";
  static const char field[] = "\"nonce\":\"0x";
  Facilitator *stub = &local.facilitator;
  Ticket other = p->repeat, requote;
  const char *a, *b;
  PaymentText changed;
  size_t index;
  int fd;
  other.nonce[31] ^= 1;
  REQUIRE(fixture_payload(&other,&changed));
  REQUIRE(changed.len == p->original.len);
  a = strstr(p->original.data,field);
  b = strstr(changed.data,field);
  REQUIRE(a && b && a-p->original.data == b-changed.data);
  index = (size_t)(a-p->original.data)+sizeof field-1+63;
  REQUIRE(index < changed.len && changed.data[index] != p->original.data[index]);
  for (size_t i = 0; i < changed.len; ++i)
    if (i != index) REQUIRE(changed.data[i] == p->original.data[i]);
  record_line(JOURNAL_GATE,"one-new-nonce-digit");
  plan_post(stub,&other,2,DO_VERIFY,REJECT);
  fd = second(p,&changed);
  price_step(&active);
  watch(WATCH_VERIFY,stub->child.port,NULL);
  on_request(stub);
  finish_post(stub,local.api.session);
  REQUIRE(stub->serial == 2 && stub->totals.verifies == 1 &&
          stub->totals.denied == 1 && !stub->totals.accepted &&
          !stub->totals.submissions && !stub->totals.consumed &&
          !strcmp(stub->proof,denial));
  price_step(&active);
  read_response(fd);
  requote = other;
  requote.height = 9;
  want_decline(p->other,&requote,NULL);
  sent();
  count_line(p->other,p->example.tool,"received",NULL);
  count_line(p->other,p->example.tool,"verify",&active);
  count_line(p->other,p->example.tool,"verify-denied",&active);
  count_line(p->other,p->example.tool,"challenge",&active);
  count_line(p->other,p->example.tool,"delivered",&active);
  check_book(1);
  price_quiet();
  quiet_facilitator(stub);
}

static void run_pair(Hop first, Hop other) {
  Pair p = {0};
  p.first = first;
  p.other = other;
  REQUIRE(paid_example(&p.example,ALL_BASE) && p.example.outcome == ANSWER);
  record_bytes(JOURNAL_CASE,&first,sizeof first);
  record_bytes(JOURNAL_CASE,&other,sizeof other);
  begin_stack(price_open());
  select_pair(&p);
  first_verify(&p);
  submitted_pair(&p);
  retained(&p,&p.alternate);
  retained(&p,&p.original);
  new_nonce(&p);
  end_stack();
  price_close();
  check_totals(35,1,1,1);
}

int main(int argc, char **argv) {
  if (argc != 3 || !paid_examples_ready()) return 2;
  for (unsigned i = 0; i < 3; ++i) {
    for (unsigned j = 0; j < 3; ++j) {
      if (i == j || strcmp(argv[1],names[i]) || strcmp(argv[2],names[j])) continue;
      client_begin();
      run_pair((Hop)i,(Hop)j);
      client_finish();
      return printf("retention %s %s busy 2 reserved 2 control 1 verifies 2 "
                    "workers 1 submits 1 consumes 1 rows 35\n",names[i],names[j]) > 0 &&
             !fflush(stdout) ? 0 : 1;
    }
  }
  return 2;
}
