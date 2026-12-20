static void matrix(void) {
  static const uint64_t heights[] = {0, 3, 4, UINT64_MAX};
  static const unsigned cents[] = {1, 2, 19, 20};
  for (unsigned direct = 0; direct <= 1; ++direct) {
    for (unsigned k = 0; k < COUNT(tools); ++k) {
      for (unsigned omit = 0; omit < 8; ++omit) {
        for (unsigned i = 0; i < COUNT(heights); ++i) {
          ++serial;
          CHECK(fixture_ticket(&ticket, direct ? VIA_DIRECT : VIA_MCP,
                               (ExampleTool)(k+1), heights[i], cents[i], NOW));
          ticket.omit_resource = omit & 1;
          ticket.omit_method = (omit >> 1) & 1;
          ticket.omit_flow = (omit >> 2) & 1;
          CHECK(fixture_payload(&ticket, &payload));
          read_selection(&payload, NOW, SELECTION_READY);
          inspect_selection(&ticket, &payload);
          compare_payment(&ticket, SERVE_MATCH);
          offers(&ticket, omit == 0);
          CHECK(fixture_exchange(&ticket, &expected));
          written(1, OFFER_UNPAID, &expected);
          /* Hold the paid input constant across a second observation. */
          Ticket later = ticket;
          later.height = ~ticket.height;
          compare_payment(&later, SERVE_MATCH);
          written(1, OFFER_UNPAID, &expected);
          later.cents = ticket.cents > 10 ? ticket.cents - 1 : ticket.cents + 1;
          compare_payment(&later, SERVE_REQUOTE);
          offers(&later, 0);
          later = ticket;
          later.payee[19] ^= 1;
          compare_payment(&later, SERVE_REQUOTE);
          later = ticket;
          later.tool = (ExampleTool)(1 + (k+1) % COUNT(tools));
          compare_payment(&later, SERVE_REQUOTE);
          later = ticket;
          later.carrier = direct ? VIA_MCP : VIA_DIRECT;
          compare_payment(&later, ticket.omit_resource ? SERVE_MATCH : SERVE_REQUOTE);
          inspect_selection(&ticket, &payload);
          ++roundtrips;
        }
      }
    }
  }
  CHECK(roundtrips == 320 && allowed == 320 && offer_checks == 720);
  CHECK(requotes == 1120 && !malformed && !windows);
}
