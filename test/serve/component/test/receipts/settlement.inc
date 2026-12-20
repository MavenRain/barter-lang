static void settlement(void) {
  static const struct {
    const char *body;
    ServeSettled verdict;
    const char *receipt;
  } known[] = {
    {SIMPLE, SETTLE_CONFIRMED, SIMPLE},
    {FULL, SETTLE_CONFIRMED, FULL},
    {"{" PAID "," CAPS "," NETWORK "," TX "," OK "}", SETTLE_CONFIRMED, FULL},
    {"{" OK "," NETWORK "," TX "," META "}", SETTLE_CONFIRMED, SIMPLE},
    {"{" TX "," PAYER "," OK "," NETWORK "}", SETTLE_CONFIRMED,
      "{" OK "," TX "," NETWORK "," PAYER "}"},
    {"{" PAID "," NETWORK "," TX "," OK "}", SETTLE_CONFIRMED,
      "{" OK "," TX "," NETWORK "," PAID "}"},
    {"{ \"succ\\u0065ss\":true,\n" TX "," NETWORK " }", SETTLE_CONFIRMED, SIMPLE},
    {DENIED, SETTLE_DENIED, DENIED},
    {"{" NO "," EMPTY "," NETWORK "," REFUSAL "," BAD "}", SETTLE_DENIED, DENIED},
    {"{" NO "," EMPTY "," NETWORK "," REFUSAL "," META "}", SETTLE_DENIED, DENIED},
    {"{" NO "," EMPTY "," NETWORK "}", SETTLE_DENIED, "{" NO "," EMPTY "," NETWORK "}"},
    {PENDING, SETTLE_PENDING, PENDING},
    {"{" NO "," TX "," NETWORK "," WAIT "," BAD "}", SETTLE_PENDING, PENDING},
    {"{" NO "," TX "," NETWORK "," WAIT "," META "}", SETTLE_PENDING, PENDING}
  };
  for (size_t i=0; i<N(known); ++i)
    settled(200,known[i].body,strlen(known[i].body),known[i].verdict,known[i].receipt);
  CHECK(settle[SETTLE_CONFIRMED] == 7 && settle[SETTLE_DENIED] == 4 &&
        settle[SETTLE_PENDING] == 3);
}
