static const Change equivalent[] = {
  SWAP("asset", ASSET, "0x036cbd53842c5426634e7929541ec2318f3dcf7e"),
  ALT("from", "\"0xb1", "\"0xB1"), ALT("payTo", "\"0xd2", "\"0xD2"),
  ALT("to", "\"0xd2", "\"0xD2"), SWAP("tool", "check", "\\u0063heck"),
  SWAP("name", "USDC", "U\\u0053DC"), {KEY("accepted"), KEY("\\u0061ccepted")},
  {"\"cents\":1,\"tool\":\"check\"", "\"tool\":\"check\", \"cents\":1"},
  {"\"name\":\"USDC\",\"version\":\"2\"", "\"version\":\"2\",\r\n \"name\":\"USDC\""},
  {"\"type\":\"integer\",\"minimum\":1", "\"minimum\":1,\"type\":\"integer\""},
  {KEY("x402Version"), " \n\t\"x402Version\" : "},
  ALT("signature", "\"0x00", "\"0x01")
};

static void mutate(const Change *v, size_t n, ServeSelectionResult outcome,
                   ServeDecision decision) {
  for (size_t i = 0; i < n; ++i) {
    ++serial;
    replace_one(&payload, &changed, v[i].was, v[i].now);
    read_selection(&changed, NOW, outcome);
    if (outcome == SELECTION_READY) {
      compare_payment(&ticket, decision);
      if (decision == SERVE_MATCH) {
        PaymentText actual;
        inspect_selection(&ticket, &changed);
        CHECK(fixture_exchange(&ticket, &expected));
        replace_one(&expected, &actual, payload.data, changed.data);
        written(1, OFFER_UNPAID, &actual);
      }
    }
  }
}

static void padded(size_t target) {
  CHECK(target <= TEST_BODY && payload.len < target && payload.data[payload.len-1] == '}');
  memcpy(changed.data, payload.data, payload.len-1);
  memset(changed.data + payload.len - 1, ' ', target - payload.len);
  changed.data[target-1] = '}';
  changed.data[target] = 0;
  changed.len = target;
  read_selection(&changed, NOW, target > 12288 ? SELECTION_INVALID : SELECTION_READY);
  if (target <= 12288) {
    PaymentText actual;
    inspect_selection(&ticket, &changed);
    compare_payment(&ticket, SERVE_MATCH);
    CHECK(fixture_exchange(&ticket, &expected));
    replace_one(&expected, &actual, payload.data, changed.data);
    written(1, OFFER_UNPAID, &actual);
  }
}

static void retries(void) {
  CHECK(fixture_ticket(&ticket, VIA_DIRECT, EXAMPLE_CHECK, 3, 1, NOW));
  CHECK(fixture_payload(&ticket, &payload));
  mutate(wrong, COUNT(wrong), SELECTION_INVALID, SERVE_BLOCKED);
  mutate(shapes, COUNT(shapes), SELECTION_INVALID, SERVE_BLOCKED);
  mutate(context, COUNT(context), SELECTION_INVALID, SERVE_BLOCKED);
  CHECK(malformed == 136 && allowed == 320);
  mutate(stale, COUNT(stale), SELECTION_READY, SERVE_REQUOTE);
  mutate(equivalent, COUNT(equivalent), SELECTION_READY, SERVE_MATCH);
  CHECK(requotes == 1131 && allowed == 343);
  ++serial;
  changed = payload;
  changed.data[changed.len++] = 'X';
  read_selection(&changed, NOW, SELECTION_INVALID);
  changed.data[changed.len-1] = 0;
  read_selection(&changed, NOW, SELECTION_INVALID);
  changed.len -= 2;
  read_selection(&changed, NOW, SELECTION_INVALID);
  changed.len = 0;
  read_selection(&changed, NOW, SELECTION_INVALID);
  padded(12287);
  padded(12288);
  padded(12289);
  ticket.carrier = VIA_MCP;
  CHECK(fixture_payload(&ticket, &payload));
  padded(12287);
  padded(12288);
  padded(12289);
  CHECK(malformed == 142 && allowed == 347);
}
