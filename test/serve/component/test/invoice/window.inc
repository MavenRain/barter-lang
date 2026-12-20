static void at(uint64_t now, ServeSelectionResult outcome) {
  ++serial;
  read_selection(&payload, now, outcome);
  if (outcome == SELECTION_READY) {
    inspect_selection(&ticket, &payload);
    compare_payment(&ticket, SERVE_MATCH);
  }
}

static void window(void) {
  CHECK(fixture_ticket(&ticket, VIA_DIRECT, EXAMPLE_FMT, 0, 1, NOW));
  CHECK(fixture_payload(&ticket, &payload));
  at(994, SELECTION_OUTSIDE_WINDOW);
  at(995, SELECTION_OUTSIDE_WINDOW);
  at(996, SELECTION_READY);
  at(1049, SELECTION_READY);
  at(1050, SELECTION_OUTSIDE_WINDOW);
  at(1051, SELECTION_OUTSIDE_WINDOW);
  ticket.after = 0;
  CHECK(fixture_payload(&ticket, &payload));
  at(989, SELECTION_OUTSIDE_WINDOW);
  at(990, SELECTION_READY);
  at(991, SELECTION_READY);
  CHECK(fixture_ticket(&ticket, VIA_MCP, EXAMPLE_EXPLAIN,
                       UINT64_MAX, 20, UINT64_MAX-50));
  CHECK(fixture_payload(&ticket, &payload));
  at(UINT64_MAX-50, SELECTION_READY);
  at(UINT64_MAX-1, SELECTION_READY);
  at(UINT64_MAX, SELECTION_OUTSIDE_WINDOW);
  CHECK(windows == 6 && allowed == 353);
}

static void invalid_offer(void) {
  setup(&config, &quote, &ticket);
  quote.amount[0] = '3';
  memset(&invoice, 0xfe, sizeof invoice);
  CHECK(!serve_invoice(&config, SERVE_MCP, &quote, &invoice));
  CHECK(cleared(&invoice, sizeof invoice));
  written(0, OFFER_UNPAID, NULL);
  setup(&config, &quote, &ticket);
  quote.height[0] = '9';
  CHECK(!serve_invoice(&config, SERVE_MCP, &quote, &invoice));
  CHECK(cleared(&invoice, sizeof invoice));
  setup(&config, &quote, &ticket);
  memset(config.recipient.bytes, 0, sizeof config.recipient.bytes);
  CHECK(!serve_invoice(&config, SERVE_DIRECT, &quote, &invoice));
  CHECK(cleared(&invoice, sizeof invoice));
  CHECK(serve_selected(&invoice, &selection) == SERVE_BLOCKED);
  written(1, OFFER_UNPAID, NULL);
}
