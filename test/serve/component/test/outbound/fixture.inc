static McpSpan fixture_text(const char *s) {
  return (McpSpan){ s, strlen(s) };
}

static void setup_fixture(ServeConfig *out, ServeTransportPolicy *policy) {
  char base[128], pay[43], a[20], b[20];
  const char *network = tls ? "eip155:8453" : "eip155:84532";
  ServeTokenInput token = {{a,sizeof a}, 6, {"fixture",7}, {"q",1}};
  ServeProfileReference reference = {
    {network,0}, {{b,sizeof b},6,{"fixture",7},{"q",1}}
  };
  ServeSetting fields[7];
  ServeConfigResult status;
  unsigned i;
  int n;
  memset(a, 71, sizeof a);
  memset(b, 71, sizeof b);
  memset(pay, '9', sizeof pay);
  pay[0] = '0';
  pay[1] = 'x';
  pay[42] = 0;
  policy->transport = tls ? SERVE_HTTPS : SERVE_TEST_LOOPBACK;
  policy->assigned_port = tls ? 0u : 49191u;
  n = tls ? snprintf(base, sizeof base, "%s://%s", "https", "dry.invalid:4443/alpha")
          : snprintf(base, sizeof base, "%s://%s:%u", "http", "127.0.0.1",
                     policy->assigned_port);
  REQUIRE(n > 0 && (size_t)n < sizeof base);
  reference.network.len = strlen(network);
  fields[0] = (ServeSetting){SERVE_LISTEN, fixture_text("49189"), NULL};
  fields[1] = (ServeSetting){SERVE_PRICE_PORT, fixture_text("49190"), NULL};
  fields[2] = (ServeSetting){SERVE_ORIGIN, fixture_text("https://caller.invalid"), NULL};
  fields[3] = (ServeSetting){SERVE_FACILITATOR, fixture_text(base), NULL};
  fields[4] = (ServeSetting){SERVE_PAY_TO, fixture_text(pay), NULL};
  fields[5] = (ServeSetting){SERVE_PROFILE, fixture_text(network), &token};
  fields[6] = (ServeSetting){SERVE_COUNTS, fixture_text("/fixture/unused"), NULL};
  status = serve_config_validate(fields, 7, &reference, policy, out);
  REQUIRE(status.reason == SERVE_CFG_OK && status.field == SERVE_NO_FIELD);
  for (i = 0; i < 2; ++i) {
    int written = snprintf(targets[i], sizeof targets[i], "%s/%s",
                           base, i ? "settle" : "verify");
    REQUIRE(written == n+7 && (size_t)written < sizeof targets[i]);
  }
}
