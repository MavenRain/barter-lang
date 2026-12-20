/* Independent in-memory client. Link only with src/serve/config.c and -Isrc.
   Case IDs are group and one-based call number in the order below. */
#include "serve/config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define SLOT(role) (f.settings[(role) - 1])
#define ANY_FAULT (-1)

static unsigned group, calls, accepted, total, controls;

static void check(int ok, int line) {
  if (!ok) {
    fprintf(stderr, "G%u.%04u failed at line %d\n", group, calls, line);
    exit(1);
  }
}
#define CHECK(x) check(!!(x), __LINE__)

/* One mutable fixture, plus an input snapshot. Each span has a nonzero
   sentinel outside its length. No string in a setting needs a terminator. */
typedef struct {
  char values[8][1026], network[14];
  struct { char asset[22], name[130], version[34]; } token[2];
} Storage;

typedef struct {
  Storage data;
  ServeSetting settings[8];
  ServeTokenInput token;
  ServeProfileReference reference;
  ServeTransportPolicy policy;
} Fixture;

static Fixture f;
static ServeConfig want;
static const ServeConfig empty;
static struct {
  unsigned char left[32];
  ServeConfig value;
  unsigned char right[32];
} box;

static McpSpan store(char *dst, size_t cap, const char *src, size_t n) {
  McpSpan s;
  CHECK(n < cap);
  memset(dst, 0xa5, cap);
  if (n) memcpy(dst, src, n);
  s.data = dst;
  s.len = n;
  return s;
}
#define SAVE(dst, src, n) store((dst), sizeof(dst), (src), (n))

static void set_bytes(ServeConfigField role, const char *src, size_t n) {
  SLOT(role).value = SAVE(f.data.values[role], src, n);
}

static void set_text(ServeConfigField role, const char *src) {
  set_bytes(role, src, strlen(src));
}

static void expect_text(char *dst, size_t cap, size_t *len, McpSpan s) {
  CHECK(s.len <= cap);
  memset(dst, 0, cap);
  memcpy(dst, s.data, s.len);
  *len = s.len;
}
#define OWN(member, s) expect_text(want.member.bytes, sizeof want.member.bytes, \
                                   &want.member.len, (s))

static void url(ServeConfigField role, const char *scheme, const char *rest) {
  char buf[520];
  int n = snprintf(buf, sizeof buf, "%s://%s", scheme, rest);
  CHECK(n > 0 && (size_t)n < sizeof buf);
  set_bytes(role, buf, (size_t)n);
}

static void good_url(ServeConfigField role, const char *scheme, const char *rest) {
  url(role, scheme, rest);
  if (role == SERVE_ORIGIN) OWN(origin, SLOT(role).value);
  else OWN(facilitator, SLOT(role).value);
}

/* The expected address is the generator input, never decoded by the oracle. */
static void encode_recipient(void) {
  static const char lower[] = "0123456789abcdef";
  static const char upper[] = "0123456789ABCDEF";
  char text[42];
  size_t i;
  text[0] = '0';
  text[1] = 'x';
  for (i = 0; i < 20; ++i) {
    unsigned b = want.recipient.bytes[i];
    text[2 + 2*i] = upper[b >> 4];
    text[3 + 2*i] = lower[b & 15];
  }
  set_bytes(SERVE_PAY_TO, text, sizeof text);
}

static void domain(const char *name, const char *version) {
  f.token.domain_name = SAVE(f.data.token[0].name, name, strlen(name));
  f.token.domain_version = SAVE(f.data.token[0].version, version, strlen(version));
  f.reference.token.domain_name = SAVE(f.data.token[1].name, name, strlen(name));
  f.reference.token.domain_version = SAVE(f.data.token[1].version, version, strlen(version));
  if (strlen(name) <= 128 && strlen(version) <= 32) {
    OWN(profile.domain_name, f.token.domain_name);
    OWN(profile.domain_version, f.token.domain_version);
  }
}

static void fixture(int test) {
  const char *network = test ? "eip155:84532" : "eip155:8453";
  unsigned i;
  memset(&f, 0, sizeof f);
  memset(&f.data, 0xa5, sizeof f.data);
  memset(&want, 0, sizeof want);
  for (i = 0; i < 7; ++i) f.settings[i].field = (ServeConfigField)(i+1);
  f.policy.transport = test ? SERVE_TEST_LOOPBACK : SERVE_HTTPS;
  f.policy.assigned_port = test ? 34567 : 0;

  set_text(SERVE_LISTEN, test ? "147" : "12345");
  set_text(SERVE_PRICE_PORT, test ? "802" : "23456");
  want.listen.port = test ? 147 : 12345;
  want.price.port = test ? 802 : 23456;
  want.listen.ipv4[0] = want.price.ipv4[0] = 127;
  want.listen.ipv4[3] = want.price.ipv4[3] = 1;
  good_url(SERVE_ORIGIN, "https", test ? "z.invalid:443" : "a.invalid");
  if (test) good_url(SERVE_FACILITATOR, "http", "127.0.0.1:34567");
  else good_url(SERVE_FACILITATOR, "https", "b.invalid/v1");
  set_text(SERVE_COUNTS, test ? "/unused/b.count" : "/unused/a.count");
  OWN(counts, SLOT(SERVE_COUNTS).value);

  set_text(SERVE_PROFILE, network);
  SLOT(SERVE_PROFILE).token = &f.token;
  f.reference.network = SAVE(f.data.network, network, strlen(network));
  OWN(profile.network, SLOT(SERVE_PROFILE).value);
  f.token.decimals = f.reference.token.decimals = want.profile.decimals = 6;
  domain(test ? "Test Shape" : "Inert Shape", test ? "vB" : "vA");
  for (i = 0; i < 20; ++i) {
    want.recipient.bytes[i] = (unsigned char)((test ? 0x97 : 0xb9) + i);
    want.profile.asset.bytes[i] = (unsigned char)((test ? 71 : 31) + i);
  }
  f.token.asset = SAVE(f.data.token[0].asset, (const char *)want.profile.asset.bytes, 20);
  f.reference.token.asset = SAVE(f.data.token[1].asset,
                                 (const char *)want.profile.asset.bytes, 20);
  encode_recipient();
}

static int same_span(McpSpan a, McpSpan b) {
  return a.data == b.data && a.len == b.len;
}

static int same_token(const ServeTokenInput *a, const ServeTokenInput *b) {
  return a->decimals == b->decimals && same_span(a->asset, b->asset) &&
         same_span(a->domain_name, b->domain_name) &&
         same_span(a->domain_version, b->domain_version);
}

static void unchanged(const Fixture *old) {
  size_t i;
#define UNCHANGED(x) CHECK(!memcmp(old->data.x, f.data.x, sizeof f.data.x))
  UNCHANGED(values);
  UNCHANGED(network);
  for (i = 0; i < 2; ++i) {
    UNCHANGED(token[i].asset);
    UNCHANGED(token[i].name);
    UNCHANGED(token[i].version);
  }
#undef UNCHANGED
  CHECK(old->policy.transport == f.policy.transport);
  CHECK(old->policy.assigned_port == f.policy.assigned_port);
  CHECK(same_span(old->reference.network, f.reference.network));
  CHECK(same_token(&old->reference.token, &f.reference.token));
  CHECK(same_token(&old->token, &f.token));
  for (i = 0; i < COUNT(f.settings); ++i) {
    CHECK(old->settings[i].field == f.settings[i].field);
    CHECK(old->settings[i].token == f.settings[i].token);
    CHECK(same_span(old->settings[i].value, f.settings[i].value));
  }
}

static int same_config(const ServeConfig *a, const ServeConfig *b) {
#define BYTES(x) (!memcmp(a->x, b->x, sizeof a->x))
#define TEXT(x) (a->x.len == b->x.len && BYTES(x.bytes))
  return a->listen.port == b->listen.port && BYTES(listen.ipv4) &&
         a->price.port == b->price.port && BYTES(price.ipv4) &&
         TEXT(origin) && TEXT(facilitator) && BYTES(recipient.bytes) &&
         TEXT(profile.network) && BYTES(profile.asset.bytes) &&
         a->profile.decimals == b->profile.decimals &&
         TEXT(profile.domain_name) && TEXT(profile.domain_version) && TEXT(counts);
#undef TEXT
#undef BYTES
}

static int matches(ServeConfigResult result, const ServeConfig *config,
                   ServeConfigField role, int reason) {
  if (reason == ANY_FAULT) {
    if (result.reason < SERVE_CFG_SHAPE || result.reason > SERVE_CFG_POLICY ||
        (unsigned)result.field > SERVE_POSITIONAL) return 0;
  } else if (result.field != role || (int)result.reason != reason) return 0;
  return !config || same_config(config, reason == SERVE_CFG_OK ? &want : &empty);
}

static void observe(const ServeSetting *items, size_t n,
                    const ServeProfileReference *reference,
                    const ServeTransportPolicy *policy, ServeConfig *out,
                    ServeConfigField role, int reason) {
  Fixture before;
  ServeConfigResult result;
  size_t i;
  ++calls;
  memcpy(&before, &f, sizeof before);
  result = serve_config_validate(items, n, reference, policy, out);
  unchanged(&before);
  for (i = 0; i < sizeof box.left; ++i) {
    CHECK(box.left[i] == 0x3c);
    CHECK(box.right[i] == 0xc3);
  }
  CHECK(matches(result, out, role, reason));
  if (reason == SERVE_CFG_OK) ++accepted;
}

static void run(size_t n, ServeConfigField role, int reason) {
  observe(f.settings, n, &f.reference, &f.policy, &box.value, role, reason);
}

static void good(void) {
  run(7, SERVE_NO_FIELD, SERVE_CFG_OK);
}

static void bad(ServeConfigField role, ServeConfigReason reason) {
  memset(&box.value, 0x5a, sizeof box.value);
  run(7, role, (int)reason);
}

static void finish(unsigned expected, unsigned successes) {
  CHECK(calls == expected && accepted == successes);
  printf("G%u calls=%u accepted=%u refused=%u\n", group, calls, accepted,
         calls - accepted);
  total += calls;
  calls = accepted = 0;
  ++group;
}

/* Each deliberately wrong acceptance must disagree with the same oracle
   used for the real observation. These controls make no validator calls. */
static void wrong_acceptance(int would_accept, const ServeConfig *wrong,
                             ServeConfigField field, ServeConfigReason reason) {
  ServeConfigResult ok = {SERVE_NO_FIELD, SERVE_CFG_OK};
  CHECK(would_accept);
  CHECK(!matches(ok, wrong, field, (int)reason));
  ++controls;
}

static void swap(unsigned i, unsigned j) {
  ServeSetting tmp = f.settings[i];
  f.settings[i] = f.settings[j];
  f.settings[j] = tmp;
}

/* Lexicographic successor, starting from the strictly increasing tags. */
static int next_order(void) {
  unsigned i = 6, j = 6;
  while (i && f.settings[i-1].field > f.settings[i].field) --i;
  if (!i) return 0;
  while (f.settings[j].field < f.settings[i-1].field) --j;
  swap(i-1, j);
  for (j = 6; i < j; ++i, --j) swap(i, j);
  return 1;
}

static void settings_cases(void) {
  static const char *const extras[] = {
    "--unknown", "positional", "--kit", "-", "$ENV", "--price=1",
    "--bind=any", "Forwarded"
  };
  unsigned i;
  fixture(0);
  do {
    good();
  } while (next_order());
  CHECK(calls == 5040);
  fixture(1);
  good();

  for (i = 0; i < 7; ++i) {
    ServeConfigField role = (ServeConfigField)(i+1);
    fixture(0);
    f.settings[i] = f.settings[6];
    run(6, role, SERVE_CFG_MISSING);
    fixture(0);
    f.settings[i].value = (McpSpan){NULL, 0};
    bad(role, SERVE_CFG_NO_VALUE);
    set_text(role, "");
    bad(role, SERVE_CFG_LENGTH);

    fixture(0);
    f.settings[7] = f.settings[i];
    if (!i) {
      /* A last-value-wins reader silently keeps a complete valid set. */
      const ServeSetting *last[8] = {NULL};
      unsigned j;
      for (j = 0; j < 8; ++j) last[f.settings[j].field] = &f.settings[j];
      for (j = 1; j <= 7; ++j) {
        CHECK(last[j] && same_span(last[j]->value, f.settings[j-1].value));
      }
      wrong_acceptance(last[SERVE_LISTEN] == &f.settings[7], &want,
                       SERVE_NO_FIELD, SERVE_CFG_EXCESS);
    }
    run(8, SERVE_NO_FIELD, SERVE_CFG_EXCESS);
    f.settings[7].value = (McpSpan){"9", 1};
    run(8, SERVE_NO_FIELD, SERVE_CFG_EXCESS);
    f.settings[(i+1)%7] = f.settings[i];
    run(7, SERVE_NO_FIELD, ANY_FAULT);
  }
  fixture(0);
  run(0, SERVE_NO_FIELD, ANY_FAULT);
  for (i = 0; i < COUNT(extras); ++i) {
    fixture(0);
    f.settings[7].field = i == 1 ? SERVE_POSITIONAL : SERVE_UNKNOWN;
    f.settings[7].value = SAVE(f.data.values[0], extras[i], strlen(extras[i]));
    run(8, SERVE_NO_FIELD, SERVE_CFG_EXCESS);
    SLOT(SERVE_ORIGIN) = f.settings[7];
    run(7, SERVE_NO_FIELD, ANY_FAULT);
  }
  fixture(0);
  SLOT(SERVE_COUNTS).field = SERVE_NO_FIELD;
  run(7, SERVE_NO_FIELD, ANY_FAULT);
  SLOT(SERVE_COUNTS).field = (ServeConfigField)99;
  run(7, SERVE_NO_FIELD, ANY_FAULT);
  finish(5102, 5041);
}

static void ports(void) {
  static const struct { const char *digits; uint16_t number; } valid[] = {
    {"1", 1}, {"10", 10}, {"100", 100}, {"1000", 1000}, {"65535", 65535}
  };
  static const struct { const char *text; ServeConfigReason why; } invalid[] = {
    {"0", SERVE_CFG_RANGE}, {"65536", SERVE_CFG_RANGE}, {"65537", SERVE_CFG_RANGE},
    {"123456", SERVE_CFG_LENGTH}, {"99999999999999999999999999", SERVE_CFG_LENGTH},
    {"01", SERVE_CFG_SYNTAX}, {"00000", SERVE_CFG_SYNTAX}, {"-1", SERVE_CFG_SYNTAX},
    {"+1", SERVE_CFG_SYNTAX}, {" 1", SERVE_CFG_SYNTAX}, {"1 ", SERVE_CFG_SYNTAX},
    {"1x", SERVE_CFG_SYNTAX}, {"0x10", SERVE_CFG_SYNTAX}, {"1.5", SERVE_CFG_SYNTAX},
    {"\200", SERVE_CFG_SYNTAX}, {"127.0.0.1:80", SERVE_CFG_LENGTH},
    {"0.0.0.0", SERVE_CFG_LENGTH}, {"127.0.0.2", SERVE_CFG_LENGTH},
    {"[::1]:80", SERVE_CFG_LENGTH}, {"remote.invalid:9", SERVE_CFG_LENGTH}
  };
  static const char *const overrides[] = {
    "--bind=0.0.0.0", "--bind=127.0.0.2", "--bind=::1", "--bind=remote.invalid",
    "--price-host=remote.invalid"
  };
  unsigned i, j;
  for (i = 0; i < 2; ++i) {
    ServeConfigField role = i ? SERVE_PRICE_PORT : SERVE_LISTEN;
    for (j = 0; j < COUNT(valid); ++j) {
      fixture(0);
      set_text(role, valid[j].digits);
      if (i) want.price.port = valid[j].number;
      else want.listen.port = valid[j].number;
      good();
    }
    for (j = 0; j < COUNT(invalid); ++j) {
      fixture(0);
      set_text(role, invalid[j].text);
      if (!i && j == 2) {
        McpSpan s = SLOT(role).value;
        ServeConfig narrowed = want;
        unsigned v = 0;
        size_t k;
        for (k = 0; k < s.len; ++k) v = 10*v + (unsigned)(s.data[k] - '0');
        narrowed.listen.port = (uint16_t)v;
        wrong_acceptance(v == 65537 && narrowed.listen.port == 1, &narrowed,
                         role, SERVE_CFG_RANGE);
      }
      bad(role, invalid[j].why);
    }
  }
  fixture(0);
  set_text(SERVE_LISTEN, "23456");
  set_text(SERVE_PRICE_PORT, "12345");
  want.listen.port = 23456;
  want.price.port = 12345;
  good();
  set_text(SERVE_PRICE_PORT, "23456");
  bad(SERVE_PRICE_PORT, SERVE_CFG_CONFLICT);
  for (i = 0; i < COUNT(overrides); ++i) {
    fixture(0);
    f.settings[7].field = SERVE_UNKNOWN;
    f.settings[7].value = SAVE(f.data.values[0], overrides[i], strlen(overrides[i]));
    run(8, SERVE_NO_FIELD, SERVE_CFG_EXCESS);
  }
  finish(57, 11);
}

/* DNS names at the octet limit use three 63-byte labels, a variable
   label and the reserved suffix. Lengths here exclude scheme and port. */
static void dns(char *out, size_t len) {
  memset(out, 'a', len);
  out[63] = out[127] = out[191] = '.';
  memcpy(out + len - 8, ".invalid", 9);
}

static void shared_urls(ServeConfigField role) {
  static const char *const valid[] = {
    "a.invalid", "9.invalid:1", "a-b.c7.invalid:65535", "a.invalid:443"
  };
  static const char *const invalid[] = {
    "", "/a.invalid", ":443", "x@a.invalid", "x:y@a.invalid",
    "a.invalid@b.invalid", "a.invalid\\x", "a.invalid%2f", "a.invalid?x", "a.invalid#x",
    " a.invalid", "a.invalid ", "a\t.invalid", "a\177.invalid", "a\200.invalid",
    "single", ".invalid", "a..invalid", "a.invalid.", "-a.invalid",
    "a-.invalid", "a_b.invalid", "A.invalid", "a.InValid", "a.0invalid",
    "localhost", "a.localhost", "127.0.0.1", "127.1", "[::1]",
    "0x7f000001", "0177.0.0.1", "2130706433", "0x7f.0.0.1", "a.invalid:",
    "a.invalid:01", "a.invalid:0", "a.invalid:65536", "a.invalid:65537", "a.invalid:100000",
    "a.invalid:1x", "a.invalid:+1", "a.invalid: 1", "a.invalid:1:2", "a.invalid::1"
  };
  char buf[270];
  unsigned i;
  fixture(0);
  for (i = 0; i < COUNT(valid); ++i) {
    good_url(role, "https", valid[i]);
    good();
  }
  for (i = 0; i < COUNT(invalid); ++i) {
    url(role, "https", invalid[i]);
    bad(role, SERVE_CFG_SYNTAX);
  }
  url(role, "HTTPS", "a.invalid");
  bad(role, SERVE_CFG_SYNTAX);
  url(role, "http", "a.invalid");
  bad(role, SERVE_CFG_SYNTAX);
  set_text(role, "a.invalid");
  bad(role, SERVE_CFG_SYNTAX);
  set_text(role, "https:/a.invalid");
  bad(role, SERVE_CFG_SYNTAX);
  for (i = 62; i <= 64; ++i) {
    memset(buf, 'b', i);
    memcpy(buf + i, ".invalid", 9);
    if (i == 64) {
      url(role, "https", buf);
      bad(role, SERVE_CFG_SYNTAX);
    } else {
      good_url(role, "https", buf);
      good();
    }
  }
  for (i = 252; i <= 254; ++i) {
    dns(buf, i);
    if (i == 254) {
      url(role, "https", buf);
      bad(role, SERVE_CFG_SYNTAX);
    } else {
      good_url(role, "https", buf);
      good();
    }
  }
}

static void origins(void) {
  static const char *const paths[] = {"a.invalid/", "a.invalid/x", "a.invalid:1/x"};
  char buf[270];
  unsigned i;
  shared_urls(SERVE_ORIGIN);
  for (i = 0; i < COUNT(paths); ++i) {
    url(SERVE_ORIGIN, "https", paths[i]);
    bad(SERVE_ORIGIN, SERVE_CFG_SYNTAX);
  }
  for (i = 252; i <= 254; ++i) {
    dns(buf, i);
    memcpy(buf + i, ":65535", 7);
    if (i == 254) {
      url(SERVE_ORIGIN, "https", buf);
      bad(SERVE_ORIGIN, SERVE_CFG_LENGTH);
    } else {
      good_url(SERVE_ORIGIN, "https", buf);
      good();
    }
  }
  fixture(0);
  SLOT(SERVE_ORIGIN).field = SERVE_UNKNOWN; /* A header with the right value. */
  run(7, SERVE_NO_FIELD, ANY_FAULT);
  finish(66, 10);
}

static void facilitators(void) {
  static const char *const valid[] = {
    "x.invalid/p", "x.invalid:65535/a-_.~9/Z", "x.invalid/verify/x",
    "x.invalid/settled", "x.invalid/a/..."
  };
  static const char *const invalid[] = {
    "x.invalid/", "x.invalid/a/", "x.invalid//b", "x.invalid/a//b", "x.invalid/.",
    "x.invalid/..", "x.invalid/./a", "x.invalid/a/../b", "x.invalid/%2e", "x.invalid/x\\y",
    "x.invalid/x?y", "x.invalid/x#y", "x.invalid/a b", "x.invalid/a@b", "x.invalid/a:b",
    "x.invalid/verify", "x.invalid/settle", "x.invalid/v1/verify", "x.invalid/v1/settle",
    "x.invalid/\200"
  };
  static const char *const test_bad[] = {
    "localhost:34567", "127.0.0.2:34567", "127.1:34567", "0.0.0.0:34567", "[::1]:34567",
    "x.invalid:34567", "127.0.0.1", "127.0.0.1:", "127.0.0.1:034567", "127.0.0.1:0",
    "127.0.0.1:65536", "127.0.0.1:34567/", "127.0.0.1:34567/a", "127.0.0.1:34567?x",
    "127.0.0.1:34567#x", "x@127.0.0.1:34567", "127.0.0.1:34567 ", "127.0.0.1:34567:1",
    "127.0.0.01:34567", "2130706433:34567"
  };
  char buf[513];
  unsigned i;
  shared_urls(SERVE_FACILITATOR);
  for (i = 0; i < COUNT(valid); ++i) {
    good_url(SERVE_FACILITATOR, "https", valid[i]);
    good();
  }
  for (i = 0; i < COUNT(invalid); ++i) {
    url(SERVE_FACILITATOR, "https", invalid[i]);
    bad(SERVE_FACILITATOR, SERVE_CFG_SYNTAX);
  }
  for (i = 511; i <= 513; ++i) {
    memset(buf, 'p', sizeof buf);
    memcpy(buf, "x.invalid/", 10);
    buf[i-8] = 0;
    if (i == 513) {
      url(SERVE_FACILITATOR, "https", buf);
      bad(SERVE_FACILITATOR, SERVE_CFG_LENGTH);
    } else {
      good_url(SERVE_FACILITATOR, "https", buf);
      good();
    }
  }
  fixture(1);
  f.policy.assigned_port = 1;
  good_url(SERVE_FACILITATOR, "http", "127.0.0.1:1");
  good();
  f.policy.assigned_port = 65535;
  good_url(SERVE_FACILITATOR, "http", "127.0.0.1:65535");
  good();
  fixture(1);
  for (i = 0; i < COUNT(test_bad); ++i) {
    url(SERVE_FACILITATOR, "http", test_bad[i]);
    bad(SERVE_FACILITATOR, SERVE_CFG_SYNTAX);
  }
  url(SERVE_FACILITATOR, "https", "x.invalid");
  bad(SERVE_FACILITATOR, SERVE_CFG_SYNTAX);
  url(SERVE_FACILITATOR, "http", "127.0.0.1:34566");
  bad(SERVE_FACILITATOR, SERVE_CFG_POLICY);
  fixture(1);
  f.policy.assigned_port = 0;
  bad(SERVE_FACILITATOR, SERVE_CFG_RANGE);
  f.policy.assigned_port = 65536;
  bad(SERVE_FACILITATOR, SERVE_CFG_RANGE);
  f.policy.assigned_port = 147;
  url(SERVE_FACILITATOR, "http", "127.0.0.1:147");
  bad(SERVE_FACILITATOR, SERVE_CFG_CONFLICT);
  f.policy.assigned_port = 802;
  url(SERVE_FACILITATOR, "http", "127.0.0.1:802");
  bad(SERVE_FACILITATOR, SERVE_CFG_CONFLICT);
  fixture(0);
  f.policy.assigned_port = 34567;
  bad(SERVE_FACILITATOR, SERVE_CFG_POLICY);
  fixture(0);
  f.policy.transport = (ServeTransport)0;
  bad(SERVE_FACILITATOR, SERVE_CFG_POLICY);
  fixture(0);
  url(SERVE_FACILITATOR, "http", "127.0.0.1:34567");
  bad(SERVE_FACILITATOR, SERVE_CFG_SYNTAX);
  finish(118, 17);
}

static void recipients(void) {
  static const char invalid[] = {'+', '-', ' ', '\t', '\200', '\0'};
  unsigned i;
  fixture(0);
  for (i = 0; i < 20; ++i) {
    memset(&want.recipient, 0, sizeof want.recipient);
    want.recipient.bytes[i] = 0xaf;
    encode_recipient();
    good();
  }
  f.data.values[SERVE_PAY_TO][40] = 'a';
  f.data.values[SERVE_PAY_TO][41] = 'F';
  good();
  for (i = 0; i < 40; ++i) {
    encode_recipient();
    f.data.values[SERVE_PAY_TO][2+i] = 'g';
    bad(SERVE_PAY_TO, SERVE_CFG_SYNTAX);
  }
  memset(&want.recipient, 0, sizeof want.recipient);
  encode_recipient();
  bad(SERVE_PAY_TO, SERVE_CFG_RANGE);

  fixture(0);
  SLOT(SERVE_PAY_TO).value.data += 2;
  SLOT(SERVE_PAY_TO).value.len = 40;
  bad(SERVE_PAY_TO, SERVE_CFG_LENGTH);
  encode_recipient();
  SLOT(SERVE_PAY_TO).value.len = 41;
  bad(SERVE_PAY_TO, SERVE_CFG_LENGTH);
  SLOT(SERVE_PAY_TO).value.len = 43;
  f.data.values[SERVE_PAY_TO][42] = 'a';
  bad(SERVE_PAY_TO, SERVE_CFG_LENGTH);
  SLOT(SERVE_PAY_TO).value.len = 44;
  f.data.values[SERVE_PAY_TO][42] = 0;
  f.data.values[SERVE_PAY_TO][43] = 'a';
  bad(SERVE_PAY_TO, SERVE_CFG_LENGTH);

  encode_recipient();
  f.data.values[SERVE_PAY_TO][1] = 'X';
  bad(SERVE_PAY_TO, SERVE_CFG_SYNTAX);
  encode_recipient();
  f.data.values[SERVE_PAY_TO][0] = '1';
  bad(SERVE_PAY_TO, SERVE_CFG_SYNTAX);
  for (i = 0; i < COUNT(invalid); ++i) {
    encode_recipient();
    f.data.values[SERVE_PAY_TO][2] = invalid[i];
    bad(SERVE_PAY_TO, SERVE_CFG_SYNTAX);
  }
  encode_recipient();
  f.data.values[SERVE_PAY_TO][41] = ' ';
  bad(SERVE_PAY_TO, SERVE_CFG_SYNTAX);
  f.data.values[SERVE_PAY_TO][41] = 0;
  bad(SERVE_PAY_TO, SERVE_CFG_SYNTAX);
  finish(76, 21);
}

/* Change one side at a time, including the independent reference. */
static void profile_faults(unsigned side) {
  static const struct { const char *text; ServeConfigReason reason; } nets[] = {
    {"eip155:845", SERVE_CFG_SYNTAX}, {"Eip155:8453", SERVE_CFG_SYNTAX},
    {"xeip155:8453", SERVE_CFG_SYNTAX}, {"eip155:8453x", SERVE_CFG_SYNTAX},
    {"eip155:8454", SERVE_CFG_SYNTAX}, {"eip155:08453", SERVE_CFG_SYNTAX},
    {"eip155:84532", SERVE_CFG_POLICY}, {"eip155:845320", SERVE_CFG_LENGTH}
  };
  static const unsigned scales[] = {0, 5, 7, 262};
  static const char broken[] = {0, '\r', '\n', '\t', '\037', '\177', '\200'};
  ServeTokenInput *token = side ? &f.reference.token : &f.token;
  McpSpan *network = side ? &f.reference.network : &SLOT(SERVE_PROFILE).value;
  McpSpan *parts[] = {network, &token->asset, &token->domain_name, &token->domain_version};
  unsigned i, j;
  for (i = 0; i < COUNT(parts); ++i) {
    fixture(0);
    *parts[i] = (McpSpan){NULL, 0};
    bad(SERVE_PROFILE, SERVE_CFG_NO_VALUE);
    *parts[i] = (McpSpan){NULL, 1};
    bad(SERVE_PROFILE, SERVE_CFG_SHAPE);
    fixture(0);
    parts[i]->len = 0;
    bad(SERVE_PROFILE, SERVE_CFG_LENGTH);
    parts[i]->len = (size_t)-1;
    bad(SERVE_PROFILE, SERVE_CFG_LENGTH);
  }
  for (i = 0; i < COUNT(nets); ++i) {
    const char *s = nets[i].text;
    fixture(0);
    if (side) *network = SAVE(f.data.network, s, strlen(s));
    else set_text(SERVE_PROFILE, s);
    bad(SERVE_PROFILE, nets[i].reason);
  }
  for (i = 0; i < COUNT(scales); ++i) {
    fixture(0);
    token->decimals = scales[i];
    bad(SERVE_PROFILE, SERVE_CFG_RANGE);
  }
  fixture(0);
  token->asset.len = 19;
  bad(SERVE_PROFILE, SERVE_CFG_LENGTH);
  token->asset.len = 21;
  bad(SERVE_PROFILE, SERVE_CFG_LENGTH);
  fixture(0);
  memset(f.data.token[side].asset, 0, 20);
  bad(SERVE_PROFILE, SERVE_CFG_RANGE);
  for (i = 0; i < 20; ++i) {
    fixture(0);
    f.data.token[side].asset[i] ^= 1;
    if (!side && !i) {
      ServeConfig network_only = want;
      McpSpan selection = SLOT(SERVE_PROFILE).value;
      McpSpan ref = f.reference.network;
      memcpy(network_only.profile.asset.bytes, f.token.asset.data, 20);
      CHECK(!same_config(&network_only, &want));
      wrong_acceptance(selection.len == ref.len &&
                       !memcmp(selection.data, ref.data, ref.len),
                       &network_only, SERVE_PROFILE, SERVE_CFG_POLICY);
    }
    bad(SERVE_PROFILE, SERVE_CFG_POLICY);
  }

  for (i = 0; i < 2; ++i) {
    McpSpan *part = i ? &token->domain_version : &token->domain_name;
    char *bytes = i ? f.data.token[side].version : f.data.token[side].name;
    for (j = 0; j < COUNT(broken); ++j) {
      fixture(0);
      bytes[1] = broken[j];
      bad(SERVE_PROFILE, SERVE_CFG_SYNTAX);
    }
    fixture(0);
    bytes[0] = ' ';
    bad(SERVE_PROFILE, SERVE_CFG_SYNTAX);
    fixture(0);
    bytes[part->len-1] = ' ';
    bad(SERVE_PROFILE, SERVE_CFG_SYNTAX);
    fixture(0);
    bytes[0] ^= 32; /* Case is significant for both fields. */
    bad(SERVE_PROFILE, SERVE_CFG_POLICY);
    fixture(0);
    part->len = i ? 33 : 129;
    memset(bytes, 'v', part->len);
    bad(SERVE_PROFILE, SERVE_CFG_LENGTH);
  }
  fixture(0);
  for (i = 0; i < 20; ++i) f.data.token[side].asset[i] = (char)(71+i);
  token->domain_name = SAVE(f.data.token[side].name, "Test Shape", 10);
  token->domain_version = SAVE(f.data.token[side].version, "vB", 2);
  bad(SERVE_PROFILE, SERVE_CFG_POLICY);
}

static void profiles(void) {
  unsigned i, j;
  for (i = 0; i < 2; ++i) {
    unsigned cap = i ? 32 : 128;
    for (j = 0; j < 3; ++j) {
      unsigned width = j ? cap + j - 2 : 1;
      char buf[129];
      fixture(0);
      memset(buf, '!', width);
      buf[width-1] = '~';
      if (width > 1) buf[1] = ' ';
      buf[width] = 0;
      if (i) domain("Inert Shape", buf);
      else domain(buf, "vA");
      good();
    }
  }
  for (i = 0; i < 20; ++i) {
    fixture(1);
    memset(f.data.token[0].asset, 0, 20);
    memset(f.data.token[1].asset, 0, 20);
    memset(want.profile.asset.bytes, 0, 20);
    f.data.token[0].asset[i] = f.data.token[1].asset[i] = (char)0x81;
    want.profile.asset.bytes[i] = 0x81;
    good();
  }
  profile_faults(0);
  profile_faults(1);
  fixture(0);
  SLOT(SERVE_PROFILE).token = NULL;
  bad(SERVE_PROFILE, SERVE_CFG_SHAPE);
  fixture(0);
  observe(f.settings, 7, NULL, &f.policy, &box.value, SERVE_PROFILE, SERVE_CFG_SHAPE);
  SLOT(SERVE_PROFILE).token = &f.reference.token;
  bad(SERVE_PROFILE, SERVE_CFG_POLICY);
  fixture(0);
  SLOT(SERVE_PRICE_PORT).token = &f.token;
  bad(SERVE_PRICE_PORT, SERVE_CFG_SHAPE);
  SLOT(SERVE_PROFILE).token = NULL;
  run(7, SERVE_NO_FIELD, ANY_FAULT);

  fixture(0);
  f.policy.transport = SERVE_TEST_LOOPBACK;
  f.policy.assigned_port = 34567;
  url(SERVE_FACILITATOR, "http", "127.0.0.1:34567");
  bad(SERVE_PROFILE, SERVE_CFG_POLICY);
  fixture(1);
  f.policy.transport = SERVE_HTTPS;
  f.policy.assigned_port = 0;
  good_url(SERVE_FACILITATOR, "https", "x.invalid");
  good();
  f.data.token[0].asset[0] ^= 1;
  bad(SERVE_PROFILE, SERVE_CFG_POLICY);
  finish(182, 27);
}

static void destinations(void) {
  static const char *const valid[] = {
    "/x", "/A9-_.~", "/.../file", "/.hidden/file.v", "/a/b"
  };
  static const char *const invalid[] = {
    "/", ".", "..", "x", "-",
    "//x", "/x/", "/a//b", "/.", "/..",
    "/a/./b", "/a/../b", "/a/..", "/./b", "/../b",
    "/a b", "/a\\b", "/a?b", "/a#", "/%2e",
    "/a@b", "/a:b", "/a\177", "/a\200", "/a\t"
  };
  char buf[1025];
  unsigned i;
  fixture(0);
  for (i = 0; i < COUNT(valid); ++i) {
    set_text(SERVE_COUNTS, valid[i]);
    OWN(counts, SLOT(SERVE_COUNTS).value);
    good();
  }
  for (i = 0; i < COUNT(invalid); ++i) {
    set_text(SERVE_COUNTS, invalid[i]);
    bad(SERVE_COUNTS, SERVE_CFG_SYNTAX);
  }
  url(SERVE_COUNTS, "https", "x.invalid");
  bad(SERVE_COUNTS, SERVE_CFG_SYNTAX);
  url(SERVE_COUNTS, "file", "/unused");
  bad(SERVE_COUNTS, SERVE_CFG_SYNTAX);
  memset(buf, 'a', sizeof buf);
  buf[0] = '/';
  for (i = 1023; i <= 1025; ++i) {
    set_bytes(SERVE_COUNTS, buf, i);
    if (i > 1024) bad(SERVE_COUNTS, SERVE_CFG_LENGTH);
    else {
      OWN(counts, SLOT(SERVE_COUNTS).value);
      good();
    }
  }
  finish(35, 7);
}

static void bounds_and_reuse(void) {
  static const char broken[] = {0, '\r', '\n', '\t', '\001', '\177', '\200'};
  unsigned i, j;
  fixture(0);
  for (i = 1; i <= 7; ++i) f.data.values[i][SLOT(i).value.len] = '9';
  f.data.network[f.reference.network.len] = 'x';
  f.data.token[0].name[f.token.domain_name.len] = 'x';
  f.data.token[1].version[f.reference.token.domain_version.len] = 'y';
  good();
  memset(&f.data, 0, sizeof f.data);
  CHECK(same_config(&box.value, &want));
  /* No reset of the output between these three calls. Fail on the last role. */
  fixture(0);
  set_text(SERVE_COUNTS, "/..");
  run(7, SERVE_COUNTS, SERVE_CFG_SYNTAX);
  fixture(1);
  good();

  observe(NULL, 7, &f.reference, &f.policy, &box.value, SERVE_NO_FIELD, SERVE_CFG_SHAPE);
  observe(NULL, 0, &f.reference, &f.policy, &box.value, SERVE_NO_FIELD, ANY_FAULT);
  observe(NULL, 8, &f.reference, &f.policy, &box.value, SERVE_NO_FIELD, SERVE_CFG_EXCESS);
  observe(NULL, (size_t)-1, &f.reference, &f.policy, &box.value,
          SERVE_NO_FIELD, SERVE_CFG_EXCESS);
  run((size_t)-1, SERVE_NO_FIELD, SERVE_CFG_EXCESS);
  observe(f.settings, 7, &f.reference, NULL, &box.value, SERVE_FACILITATOR, SERVE_CFG_SHAPE);
  observe(f.settings, 7, &f.reference, &f.policy, NULL, SERVE_NO_FIELD, SERVE_CFG_SHAPE);

  for (i = 1; i <= 7; ++i) {
    ServeConfigField role = (ServeConfigField)i;
    fixture(0);
    SLOT(role).value.len = (size_t)-1;
    bad(role, SERVE_CFG_LENGTH);
    SLOT(role).value = (McpSpan){NULL, 1};
    bad(role, SERVE_CFG_SHAPE);
    for (j = 0; j < COUNT(broken); ++j) {
      fixture(0);
      f.data.values[i][SLOT(role).value.len/2] = broken[j];
      bad(role, SERVE_CFG_SYNTAX);
    }
  }
  for (j = 0; j < COUNT(broken); ++j) {
    fixture(1);
    f.data.network[4] = broken[j];
    bad(SERVE_PROFILE, SERVE_CFG_SYNTAX);
    fixture(1);
    f.data.values[SERVE_FACILITATOR][10] = broken[j];
    bad(SERVE_FACILITATOR, SERVE_CFG_SYNTAX);
  }
  finish(87, 2);
}

int main(void) {
  group = 1;
  memset(box.left, 0x3c, sizeof box.left);
  memset(box.right, 0xc3, sizeof box.right);
  settings_cases();
  ports();
  origins();
  facilitators();
  recipients();
  profiles();
  destinations();
  bounds_and_reuse();
  CHECK(group == 9 && controls == 3 && total == 5723);
  printf("calls=%u controls=%u\n", total, controls);
  return 0;
}
