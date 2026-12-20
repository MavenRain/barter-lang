static void answer(CountTransport via, unsigned index) {
  ServeEvaluation e = good_evaluation(index);
  int billable = e.kind != SERVE_LOOKUP_MISS;
  McpSpan raw;
  char original[sizeof expected.object];
  McpPending original_id;
  size_t n, need;
  unsigned old = withheld;
  context(via,types[index]);
  CHECK(paid_example(&expected,(PaidExample)index));
  raw = view(expected.object);
  CHECK(raw.len == expected.object_size);
  memcpy(original,raw.data,raw.len);
  memcpy(&original_id,&id,sizeof id);
  flow.evaluation = e;
  flow.paid = 1;
  flow.step.op = FLOW_WORK;
  hidden(raw,sizeof bytes);
  flow.step.op = FLOW_RECHECK;
  flow.output = billable ? FLOW_ANSWER : FLOW_MISS;
  hidden(raw,sizeof bytes);
  flow.output = FLOW_HIDDEN;
  flow.step.op = FLOW_READY;
  if (billable) {
    CHECK(serve_answer_room(&flow,&id,raw,bytes,sizeof bytes));
    CHECK(!serve_answer_room(&flow,&id,raw,bytes,1));
    flow.step.op = FLOW_OUTPUT;
    flow.output = FLOW_ANSWER;
    hidden(raw,sizeof bytes);
    flow.submitted = 1;
    receipt(success);
    hidden(raw,sizeof bytes);
    flow.confirmed = 1;
    flow.receipt.len = 0;
    hidden(raw,sizeof bytes);
    flow.receipt.len = SERVE_RECEIPT_CAP+1;
    hidden(raw,sizeof bytes);
    receipt(success);
  } else {
    flow.step.op = FLOW_OUTPUT;
    flow.output = FLOW_MISS;
    receipt(success);
    hidden(raw,sizeof bytes);
    receipt("");
  }
  CHECK(serve_response(&flow,&id,raw,bytes,sizeof bytes,&response));
  CHECK(response.body.data == bytes && response.body.len<sizeof bytes);
  n = response.body.len;
  CHECK(head_matches("200 OK",NULL,billable && via == COUNT_DIRECT ? success : NULL,NULL,NULL));
  CHECK(result_matches(via,expected.object,expected.outcome != ANSWER,billable ? success : NULL));
  CHECK(!result_matches(via,expected.object,expected.outcome == ANSWER,billable ? success : NULL));
  memcpy(saved,bytes,n);
  hidden(raw,n-1);
  CHECK(serve_response(&flow,&id,raw,bytes,n,&response));
  CHECK(response.body.len == n && !memcmp(saved,bytes,n));
  if (billable) {
    need = via == COUNT_DIRECT ? n : n-strlen(success)+SERVE_RECEIPT_CAP;
    flow.step.op = FLOW_READY;
    flow.output = FLOW_HIDDEN;
    flow.submitted = flow.confirmed = 0;
    receipt("");
    CHECK(serve_answer_room(&flow,&id,raw,bytes,need));
    CHECK(!serve_answer_room(&flow,&id,raw,bytes,need-1));
  }
  CHECK(withheld-old == (billable ? 7u : 4u));
  CHECK(!memcmp(&original_id,&id,sizeof id) && !memcmp(original,raw.data,raw.len));
  if (via != COUNT_DIRECT && billable) ++metadata;
  ++delivered;
}

static void answer_cases(void) {
  const CountTransport via[] = {COUNT_DIRECT,COUNT_MODERN,COUNT_LEGACY};
  for (unsigned i=0; i<PAID_EXAMPLES; ++i)
    for (unsigned j=0; j<ITEMS(via); ++j) answer(via[j],i);
  CHECK(delivered == 33 && metadata == 18 && withheld == 213);
}
