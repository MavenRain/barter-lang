/* Alter one occurrence of each profile value. For an exchange, first
   detach the whole client object and convert each half independently. */
static void select_base(const PaymentText *in, PaymentText *out) {
  PaymentText net, domain;
  replace_one(in, &net, "eip155:84532", "eip155:8453");
  replace_one(&net, &domain, "USDC", "USD Coin");
  replace_one(&domain, out, ASSET, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
}

static void other_profile(void) {
  static const unsigned char base[20] = {
    131,53,137,252,214,237,182,224,143,76,124,50,212,247,27,84,189,160,41,19
  };
  static PaymentText main_payment, shell, main_terms, full, main_offer;
  unsigned accepted = 0, refused = 0;
  for (int direct = 0; direct < 2; ++direct) {
    for (unsigned i = 0; i < COUNT(tools); ++i) {
      for (unsigned omit = 0; omit < 8; ++omit) {
        ++serial;
        Ticket t;
        CHECK(fixture_ticket(&t, direct ? VIA_DIRECT : VIA_MCP,
              (ExampleTool)(i + 1), UINT64_MAX, 20, NOW));
        t.omit_resource = omit & 1;
        t.omit_method = (omit >> 1) & 1;
        t.omit_flow = (omit >> 2) & 1;
        CHECK(fixture_payload(&t, &payload));
        select_base(&payload, &main_payment);
        CHECK(fixture_exchange(&t, &expected));
        replace_one(&expected, &shell, payload.data, "\"detached\"");
        select_base(&shell, &main_terms);
        replace_one(&main_terms, &full, "\"detached\"", main_payment.data);
        CHECK(fixture_offer(&t, &expected));
        select_base(&expected, &main_offer);
        setup(&config, &quote, &t);
        memset(&config.profile.network, 0, sizeof config.profile.network);
        FILL(config.profile.network, "eip155:8453");
        FILL(config.profile.domain_name, "USD Coin");
        memcpy(config.profile.asset.bytes, base, 20);
        CHECK(serve_invoice(&config, direct ? SERVE_DIRECT : SERVE_MCP, &quote, &invoice));
        memset(&config, 0x4d, sizeof config);
        memset(&quote, 0xc2, sizeof quote);
        written(0, OFFER_UNPAID, &main_offer);
        ++offer_checks;
        read_selection(&payload, NOW, SELECTION_READY);
        CHECK(serve_selected(&invoice, &selection) == SERVE_REQUOTE);
        written(1, OFFER_UNPAID, NULL);
        ++refused;
        read_selection(&main_payment, NOW, SELECTION_READY);
        CHECK(EQUALS(selection.accepted.network, "eip155:8453"));
        CHECK(EQUALS(selection.accepted.name, "USD Coin"));
        CHECK(EQUALS(selection.accepted.version, "2"));
        CHECK(!memcmp(selection.accepted.asset.bytes, base, 20));
        CHECK(!memcmp(selection.accepted.recipient.bytes, t.payee, 20));
        CHECK(!memcmp(selection.payer.bytes, t.payer, 20));
        CHECK(!memcmp(selection.nonce, t.nonce, 32));
        CHECK(selection.original.len == main_payment.len &&
              !memcmp(selection.original.bytes, main_payment.data, main_payment.len));
        CHECK(serve_selected(&invoice, &selection) == SERVE_MATCH);
        written(1, OFFER_UNPAID, &full);
        ++accepted;
        issue(&t, &invoice);
        CHECK(serve_selected(&invoice, &selection) == SERVE_REQUOTE);
        written(1, OFFER_UNPAID, NULL);
        ++refused;
      }
    }
  }
  CHECK(accepted == 80 && refused == 160 && allowed == 513 && offer_checks == 805);
  printf("base retries %u opposite profiles %u total ready %u offers %u\n",
         accepted, refused, allowed, offer_checks);
}
