/* No outgoing action. Adjust only the three published profile values in
   an independently prepared offer. The recipient is a disposable input. */
static void profile(void) {
  static const unsigned char main_asset[20] = {
    0x83,0x35,0x89,0xfc,0xd6,0xed,0xb6,0xe0,0x8f,0x4c,
    0x7c,0x32,0xd4,0xf7,0x1b,0x54,0xbd,0xa0,0x29,0x13
  };
  Ticket t;
  PaymentText final;
  for (unsigned i = 0; i < COUNT(tools); ++i) {
    ++serial;
    CHECK(fixture_ticket(&t, VIA_DIRECT, (ExampleTool)(i + 1), 7, 3, NOW));
    setup(&config, &quote, &t);
    memset(&config.profile.network, 0, sizeof config.profile.network);
    FILL(config.profile.network, "eip155:8453");
    FILL(config.profile.domain_name, "USD Coin");
    memcpy(config.profile.asset.bytes, main_asset, 20);
    CHECK(serve_invoice(&config, SERVE_DIRECT, &quote, &invoice));
    CHECK(EQUALS(invoice.network, "eip155:8453") && EQUALS(invoice.name, "USD Coin"));
    CHECK(!memcmp(invoice.asset.bytes, main_asset, 20));
    CHECK(fixture_offer(&t, &expected));
    replace_one(&expected, &changed, "eip155:84532", "eip155:8453");
    replace_one(&changed, &expected, "USDC", "USD Coin");
    replace_one(&expected, &final, ASSET, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    written(0, OFFER_UNPAID, &final);
    ++offer_checks;
  }
  CHECK(offer_checks == 725 && requotes == 1131 && allowed == 353 &&
        malformed == 142 && windows == 6);
}
