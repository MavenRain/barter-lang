/* Cross-check all optional confirmed fields against each other. The
   independent client builds four distinct views of one transaction. */
static void field_cases(void) {
  const CountTransport transports[] = {COUNT_DIRECT,COUNT_MODERN,COUNT_LEGACY};
  char payer[43], proof[4][SERVE_RECEIPT_CAP];
  unsigned positives = 0, negatives = 0;
  McpSpan object;
  CHECK(paid_example(&expected,STAMPED));
  object = view(expected.object);
  CHECK(object.len == expected.object_size && expected.outcome == ANSWER);
  CHECK(fixture_ticket(&ticket,VIA_DIRECT,EXAMPLE_CHECK,0,1,100));
  CHECK(fixture_address(ticket.payer,sizeof ticket.payer,payer,sizeof payer));
  CHECK(success[sizeof success-2] == '}');
  for (unsigned i=0; i<ITEMS(proof); ++i) {
    int n = snprintf(proof[i],sizeof proof[i],"%.*s%s%s%s%s}",
                     (int)(sizeof success-2),success,
                     i&1 ? ",\"payer\":\"" : "",i&1 ? payer : "",i&1 ? "\"" : "",
                     i&2 ? ",\"amount\":\"10000\"" : "");
    CHECK(n>0 && (size_t)n<sizeof proof[i]);
  }
  CHECK(!strcmp(success,proof[0]));
  for (unsigned j=0; j<ITEMS(transports); ++j) {
    CountTransport via = transports[j];
    context(via,MCP_CHECK);
    flow.paid = flow.submitted = flow.confirmed = 1;
    flow.evaluation = good_evaluation(STAMPED);
    flow.output = FLOW_ANSWER;
    for (unsigned i=0; i<ITEMS(proof); ++i) {
      receipt(proof[i]);
      CHECK(serve_response(&flow,&id,object,bytes,sizeof bytes,&response));
      CHECK(response.body.data == bytes && response.body.len<sizeof bytes);
      for (unsigned k=0; k<ITEMS(proof); ++k) {
        int head = head_matches("200 OK",NULL,via == COUNT_DIRECT ? proof[k] : NULL,NULL,NULL);
        int body = result_matches(via,expected.object,0,via == COUNT_DIRECT ? NULL : proof[k]);
        CHECK(head == (via != COUNT_DIRECT || i == k));
        CHECK(body == (via == COUNT_DIRECT || i == k));
        if (i == k) ++positives;
        else ++negatives;
      }
    }
  }
  CHECK(positives == 12 && negatives == 36);
}
