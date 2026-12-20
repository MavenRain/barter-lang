#define WITH_TX(t) "{" OK ",\"transaction\":" t "," NETWORK "}"
#define EXTRA(s) "{" OK "," TX "," NETWORK "," s "}"
#define FAULT(s) "{" NO "," EMPTY "," NETWORK "," s "}"
#define MAYBE(s) "{" NO "," TX "," NETWORK "," WAIT "," s "}"

static void uncertain(void) {
  static const char *const bodies[] = {
    "", "{", "[]", "{}", "null", FULL FULL, FULL "!", SIMPLE " {}",
    "{" TX "," NETWORK "}", "{" OK "," NETWORK "}", "{" OK "," TX "}",
    "{\"success\":1," TX "," NETWORK "}",
    "{\"success\":\"true\"," TX "," NETWORK "}",
    "{\"success\":null," TX "," NETWORK "}",
    "{" OK "," TX ",\"network\":\"eip155:8453\"}",
    "{" OK "," TX ",\"network\":\"eip155:84532\\u0000\"}",
    "{" OK "," TX ",\"network\":84532}",
    WITH_TX("\"\""), WITH_TX("42"), WITH_TX("null"), WITH_TX("\"0x\""),
    WITH_TX("\"0x" HEXA "\""), WITH_TX("\"0x" HEXA HEXB "a\""),
    WITH_TX("\"0x" HEXA "c0c1c2c3c4c5c6c7c8c9cacbcccdcecg\""),
    WITH_TX("\"" HEXA HEXB "\""), WITH_TX("\"0x" HEXA HEXB "\\u0000\""),
    EXTRA(OK), EXTRA(NO), EXTRA(TX), EXTRA("\"succ\\u0065ss\":true"),
    EXTRA(REFUSAL), EXTRA(BAD), EXTRA(WAIT), EXTRA(OTHER),
    EXTRA("\"payer\":\"0xb1\""), EXTRA("\"payer\":true"),
    EXTRA("\"amount\":20000"), EXTRA("\"amount\":\"20001\""),
    EXTRA("\"amount\":\"020000\""), EXTRA("\"amount\":\"2e4\""),
    EXTRA("\"amount\":\"20000\\u0000\""), EXTRA("\"extensions\":true"),
    EXTRA("\"errorReason\":null"), EXTRA("\"debug\":\"upstream-private-sentinel\""),
    FAULT(WAIT), FAULT("\"errorReason\":\"unexpected_settle_error\""),
    FAULT("\"errorReason\":42"), FAULT("\"errorMessage\":{}"),
    FAULT(OTHER), FAULT("\"amount\":\"20001\""),
    "{" NO "," TX "," NETWORK "," REFUSAL "}", "{" NO "," TX "," NETWORK "}",
    "{" NO "," EMPTY ",\"network\":\"eip155:8453\"," REFUSAL "}",
    "{" NO "," TX "," WAIT "}", "{" NO "," NETWORK "," WAIT "}",
    "{" NO ",\"transaction\":\"0x1\"," NETWORK "," WAIT "}",
    MAYBE(OTHER), MAYBE("\"amount\":\"20001\""), MAYBE(REFUSAL), MAYBE(WAIT)
  };
  for (size_t i=0; i<N(bodies); ++i)
    settled(200,bodies[i],strlen(bodies[i]),SETTLE_UNRESOLVED,NULL);
  CHECK(N(bodies) == 60 && settle[SETTLE_UNRESOLVED] == 60);
}
