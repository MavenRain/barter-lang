static void replace_one(const PaymentText *src, PaymentText *dst,
                        const char *old, const char *replacement) {
  CHECK(src != dst && *old && src->len <= TEST_BODY && !src->data[src->len]);
  const char *pos = strstr(src->data, old);
  CHECK(pos && !strstr(pos + strlen(old), old));
  size_t start = (size_t)(pos - src->data);
  size_t end = start + strlen(old), n = strlen(replacement);
  CHECK(end <= src->len && n <= TEST_BODY - (src->len - strlen(old)));
  memcpy(dst->data, src->data, start);
  memcpy(dst->data + start, replacement, n);
  memcpy(dst->data + start + n, src->data + end, src->len - end + 1);
  dst->len = start + n + (src->len - end);
}

static void written(int exchange, ServeOfferReason reason, const PaymentText *want) {
  static char output[EXCHANGE_CAP + 9], compare[sizeof output];
  size_t length = want ? want->len : 0;
  CHECK(length < EXCHANGE_CAP);
  memset(compare, '@', sizeof compare);
  for (unsigned k = 0; k < 3; ++k) {
    if (!length && k) break;
    size_t cap = !length || k == 2 ? EXCHANGE_CAP : length - 1 + k;
    memset(output, '@', sizeof output);
    size_t n = exchange ? serve_exchange(&invoice, &selection, output + 4, cap)
                        : serve_offer(&invoice, reason, output + 4, cap);
    if (k && length) {
      CHECK(n == length);
      memcpy(compare + 4, want->data, n);
    } else CHECK(n == 0);
    CHECK(!memcmp(output, compare, sizeof output));
  }
}

static void offers(const Ticket *t, int also_failures) {
  CHECK(fixture_offer(t, &expected));
  written(0, OFFER_UNPAID, &expected);
  ++offer_checks;
  if (also_failures) {
    replace_one(&expected, &changed, "\"x402Version\":2,",
                "\"x402Version\":2,\"error\":\"Verification failed\",");
    written(0, OFFER_VERIFY_DENIED, &changed);
    replace_one(&expected, &changed, "\"x402Version\":2,",
                "\"x402Version\":2,\"error\":\"Settlement failed\",");
    written(0, OFFER_SETTLE_DENIED, &changed);
    offer_checks += 2;
  }
}

static void compare_payment(const Ticket *t, ServeDecision expected_decision) {
  issue(t, &invoice);
  inspect(&invoice, t, 0);
  CHECK(serve_selected(&invoice, &selection) == expected_decision);
  if (expected_decision == SERVE_REQUOTE) {
    ++requotes;
    written(1, OFFER_UNPAID, NULL);
  }
}
