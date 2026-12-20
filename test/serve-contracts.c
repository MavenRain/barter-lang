/* In-memory contracts only. Link with src/serve/contracts.c and -Isrc. */
#include "serve/contracts.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COUNT(xs) (sizeof(xs) / sizeof((xs)[0]))
#define SPAN(s) ((McpSpan){(s), sizeof(s) - 1})
#define MAX_WORD "18446744073709551615"
#define TOO_BIG "18446744073709551616"
#define BASE "price 3 3 1 5 20 2 7 19\n"

static unsigned checks;
static const char *row;
static size_t item;

static void expect(int ok, const char *what, int line) {
  ++checks;
  if (!ok) {
    fprintf(stderr, "%s[%zu] line %d failed %s\n", row, item, line, what);
    exit(1);
  }
}
#define EXPECT(x) expect(!!(x), #x, __LINE__)

static ServePrice read_line(const char *s, size_t n) {
  ServePriceReader r = {0};
  serve_price_feed(&r, s, n);
  return serve_price_finish(&r, SERVE_CLEAN_EOF);
}

static ServePrice price(const char *s) {
  return read_line(s, strlen(s));
}

static void refused(ServePrice p, ServePriceStatus why) {
  ServeQuote q;
  memset(&q, 'X', sizeof q);
  EXPECT(p.status == why);
  EXPECT(!serve_quote(&p, SPAN("check"), &q));
  EXPECT(q.cents == 0 && !q.amount[0] && !q.height[0]);
}

static void base_fields(ServePrice p) {
  EXPECT(p.status == SERVE_PRICE_OK && p.head == 3 && p.at == 3);
  EXPECT(p.current.low == 1 && p.current.build == 5 && p.current.exports == 20);
  EXPECT(p.next.low == 2 && p.next.build == 7 && p.next.exports == 19);
}

static void a01(void) {
  const char *bad[] = {
    "", "\n", "price\n", "price 3 3 1 5 20 2 7\n", "price 3 3 1 5 20 2 7 19 1\n",
    "price 3 3 1 5 20 2 7 19", "price 3 3 1 5 20 2 7 19\r\n",
    "price 3 3 1 5 20 2 7 19 \n", " price 3 3 1 5 20 2 7 19\n",
    "Price 3 3 1 5 20 2 7 19\n", "price\t3 3 1 5 20 2 7 19\n",
    "price  3 3 1 5 20 2 7 19\n", "price 3 3 1 5  20 2 7 19\n",
    "price 3 3 1\t5 20 2 7 19\n", "price 3 3 1 5 20 2 7 \n",
    "price 0x3 3 1 5 20 2 7 19\n", "price 3 3 1 5 20 2 7 1e1\n",
    "price 3 3 1 5 20 2 7 1.0\n", "price -3 3 1 5 20 2 7 19\n",
    "price 3 +3 1 5 20 2 7 19\n", "price 03 3 1 5 20 2 7 19\n",
    "price 3 00 1 5 20 2 7 19\n", "price 3 3 01 5 20 2 7 19\n",
    "price 3 3 1 5 20 2 7 019\n", "price " TOO_BIG " 3 1 5 20 2 7 19\n",
    "price 3 " TOO_BIG " 1 5 20 2 7 19\n", "price 3 3 1 5 20 2 7 " TOO_BIG "\n",
    "price 3 3 18446744073709551617 5 20 2 7 19\n",
    BASE BASE, BASE "x", BASE "\n", BASE "error empty\n"
  };
  const size_t n = sizeof BASE - 1;
  for (item = 0; item <= n; ++item) {
    ServePriceReader r = {0};
    serve_price_feed(&r, BASE, item);
    serve_price_feed(&r, NULL, 0);
    serve_price_feed(&r, &BASE[item], n - item);
    base_fields(serve_price_finish(&r, SERVE_CLEAN_EOF));
    refused(serve_price_finish(&r, SERVE_CLEAN_EOF), SERVE_MALFORMED);
  }
  ServePriceReader one = {0};
  for (item = 0; item < n; ++item) {
    serve_price_feed(&one, &BASE[item], 1);
    refused(read_line(BASE, item), SERVE_MALFORMED);
    char nul[] = BASE;
    nul[item] = 0;
    refused(read_line(nul, n), SERVE_MALFORMED);
  }
  base_fields(serve_price_finish(&one, SERVE_CLEAN_EOF));
  for (item = 0; item < COUNT(bad); ++item)
    refused(price(bad[item]), SERVE_MALFORMED);
  refused(read_line(BASE, n + 1), SERVE_MALFORMED);
  ServePriceReader extra = {0};
  serve_price_feed(&extra, BASE, n);
  serve_price_feed(&extra, BASE, n);
  refused(serve_price_finish(&extra, SERVE_CLEAN_EOF), SERVE_MALFORMED);
  ServePriceReader lost = {0};
  serve_price_feed(&lost, BASE, n);
  refused(serve_price_finish(&lost, SERVE_READ_FAILED), SERVE_UNAVAILABLE);
  ServePriceReader invalid = {0};
  serve_price_feed(&invalid, NULL, 1);
  serve_price_feed(&invalid, BASE, n);
  refused(serve_price_finish(&invalid, SERVE_CLEAN_EOF), SERVE_MALFORMED);

  /* An unknown error code can reach the framing limit, unlike valid prices. */
  char edge[201];
  for (item = 198; item <= sizeof edge; ++item) {
    memset(edge, 'x', sizeof edge);
    memcpy(edge, "error ", 6);
    edge[item - 1] = '\n';
    ServePriceStatus want = item < 200 ? SERVE_REMOTE_ERROR : SERVE_MALFORMED;
    refused(read_line(edge, item), want);
    ServePriceReader r = {0};
    serve_price_feed(&r, edge, item - 1);
    serve_price_feed(&r, "\n", 1);
    refused(serve_price_finish(&r, SERVE_CLEAN_EOF), want);
  }
  ServePriceReader huge = {0};
  serve_price_feed(&huge, "x", 1);
  serve_price_feed(&huge, BASE, (size_t)-1);
  refused(serve_price_finish(&huge, SERVE_CLEAN_EOF), SERVE_MALFORMED);
}

static void a02(void) {
  static const struct {
    const char *line, *height;
    unsigned cents;
  } cases[] = {
    {"price 0 0 1 2 3 12 5 6\n", "0", 1},
    {"price 2 3 4 2 3 18 5 6\n", "2", 4},
    {BASE, "3", 1},
    {"price 3 3 9 5 20 2 7 19\n", "3", 9},
    {"price 3 3 1 5 20 19 7 19\n", "3", 1},
    {"price 4 3 1 5 20 2 7 19\n", "4", 2},
    {"price 4 3 20 5 20 2 7 19\n", "4", 2},
    {"price 4 3 20 5 20 11 7 19\n", "4", 11},
    {"price 9007199254740993 4 9 2 3 13 5 6\n", "9007199254740993", 13},
    {"price " MAX_WORD " " MAX_WORD " 20 2 3 1 5 6\n", MAX_WORD, 20},
    {"price " MAX_WORD " 18446744073709551614 14 2 3 3 5 6\n", MAX_WORD, 3},
    {"price 18446744073709551614 " MAX_WORD " 10 2 3 1 5 6\n",
     "18446744073709551614", 10}
  };
  int always_next = 0, advanced = 0;
  for (item = 0; item < COUNT(cases); ++item) {
    ServePrice p = price(cases[item].line);
    ServeQuote q;
    EXPECT(serve_quote(&p, SPAN("check"), &q));
    EXPECT(q.cents == cases[item].cents);
    EXPECT(!strcmp(q.height, cases[item].height));
    /* Negative controls. Model unsigned wrap explicitly at maximum height. */
    uint64_t later = p.head == UINT64_MAX ? 0 : p.head + 1;
    always_next += p.next.low != cases[item].cents;
    advanced += (later > p.at ? p.next.low : p.current.low) != cases[item].cents;
  }
  EXPECT(always_next == 7 && advanced == 5);
  printf("A02 negative controls always-next=%d advanced-head=%d\n", always_next, advanced);
}

static const struct {
  const char *name;
  McpTool tool;
} tools[] = {
  {"check", MCP_CHECK}, {"fmt", MCP_FMT}, {"explain", MCP_EXPLAIN},
  {"list-base", MCP_LIST_BASE}, {"show-law", MCP_SHOW_LAW}
};

static McpSpan span(const char *s) {
  return (McpSpan){s, strlen(s)};
}

/* Fixed expected decimal strings independent of the implementation. */
static const char *const atoms[] = {
  "", "10000", "20000", "30000", "40000", "50000", "60000", "70000",
  "80000", "90000", "100000", "110000", "120000", "130000", "140000",
  "150000", "160000", "170000", "180000", "190000", "200000"
};

static ServePrice tiers(const char *head, const unsigned v[6]) {
  char line[128];
  int n = snprintf(line, sizeof line, "price %s 3 %u %u %u %u %u %u\n",
                   head, v[0], v[1], v[2], v[3], v[4], v[5]);
  EXPECT(n > 0 && (size_t)n < sizeof line);
  return read_line(line, (size_t)n);
}

static void no_tool(const ServePrice *p, McpSpan name) {
  ServeQuote q;
  EXPECT(serve_quote(p, SPAN("fmt"), &q));
  EXPECT(!serve_quote(p, name, &q));
  EXPECT(!q.cents && !q.amount[0] && !q.height[0]);
}

static void a03(void) {
  const unsigned edges[] = {0, 1, 20, 21};
  for (item = 0; item < 6; ++item) {
    for (size_t i = 0; i < COUNT(edges); ++i) {
      unsigned v[] = {3, 4, 5, 6, 7, 8};
      v[item] = edges[i];
      for (int next = 0; next < 2; ++next) {
        ServePrice p = tiers(next ? "4" : "3", v);
        if (edges[i] == 0 || edges[i] == 21) {
          refused(p, SERVE_OUT_OF_RANGE);
        } else {
          ServeQuote q;
          EXPECT(serve_quote(&p, SPAN("check"), &q));
          EXPECT(q.cents == v[next ? 3 : 0]);
        }
      }
    }
  }
  refused(price("price 3 3 1 5 20 2 7 " MAX_WORD "\n"), SERVE_OUT_OF_RANGE);
  refused(price("price 3 3 4294967297 5 20 2 7 19\n"), SERVE_OUT_OF_RANGE);
  for (item = 1; item <= 20; ++item) {
    for (int next = 0; next < 2; ++next) {
      unsigned v[] = {3, 4, 5, 6, 7, 8};
      v[next ? 3 : 0] = (unsigned)item;
      const char *h = next ? MAX_WORD : "0";
      ServePrice p = tiers(h, v);
      for (size_t t = 0; t < COUNT(tools); ++t) {
        ServeQuote q;
        EXPECT(serve_quote(&p, span(tools[t].name), &q));
        EXPECT(q.tool == tools[t].tool && q.cents == item);
        EXPECT(!strcmp(q.amount, atoms[item]) && !strcmp(q.height, h));
      }
    }
  }
  const char *invalid[] = {
    "", "Check", "ch", "check ", "/check", "build", "export", "noir",
    "tfhe", "bristol", "report", "T1", "T2", "T3", "T4", "T5",
    "barterd", "member", "replay", "verify-t4", "serve", "price", "execute"
  };
  ServePrice p = price(BASE);
  for (item = 0; item < COUNT(invalid); ++item) no_tool(&p, span(invalid[item]));
  no_tool(&p, SPAN("check\0build"));
  no_tool(&p, (McpSpan){NULL, 5});
  ServeQuote q;
  EXPECT(serve_quote(&p, (McpSpan){"fmt?", 3}, &q) && q.tool == MCP_FMT);
}

static void a04(void) {
  static const struct {
    const char *line;
    ServePriceStatus why;
  } errors[] = {
    {"error empty\n", SERVE_EMPTY}, {"error badPrice\n", SERVE_BAD_PRICE},
    {"error io\n", SERVE_IO}, {"error limit\n", SERVE_LIMIT},
    {"error unknownCode\n", SERVE_REMOTE_ERROR}, {"error trap\n", SERVE_REMOTE_ERROR},
    {"error\n", SERVE_MALFORMED}, {"error \n", SERVE_MALFORMED},
    {"error empty \n", SERVE_MALFORMED}, {"error io\r\n", SERVE_MALFORMED},
    {"error io", SERVE_MALFORMED}, {"error io\n" BASE, SERVE_MALFORMED},
    {"error empty\nerror io\n", SERVE_MALFORMED}
  };
  for (item = 0; item < COUNT(errors); ++item) {
    ServeQuote q;
    ServePrice p = price(BASE);
    EXPECT(serve_quote(&p, SPAN("explain"), &q) && q.cents == 1);
    ServePriceReader r = {0};
    serve_price_feed(&r, errors[item].line, 6);
    serve_price_feed(&r, errors[item].line + 6, strlen(errors[item].line) - 6);
    p = serve_price_finish(&r, SERVE_CLEAN_EOF);
    EXPECT(!serve_quote(&p, SPAN("explain"), &q));
    EXPECT(!q.cents && !q.height[0] && !q.amount[0]);
    refused(p, errors[item].why);
  }
  refused(price("error bad_price\n"), SERVE_REMOTE_ERROR);
  refused(price("error Empty\n"), SERVE_REMOTE_ERROR);
  refused(read_line("error io\0x\n", 11), SERVE_MALFORMED);
  base_fields(price(BASE));
}

/* Data after decoding. The byte arrays are unrelated synthetic identities. */
static ServeTerms terms(void) {
  ServeTerms v = {0};
  v.quote.tool = MCP_CHECK;
  v.quote.cents = 2;
  strcpy(v.quote.amount, "20000");
  strcpy(v.quote.height, "4");
  v.network = SPAN("eip155:84532");
  v.asset.bytes[0] = 1;
  v.recipient.bytes[0] = 2;
  v.scheme = SPAN("exact");
  v.flow = SPAN("authorization");
  v.method = SPAN("eip3009");
  v.domain_name = SPAN("Test Token");
  v.domain_version = SPAN("2");
  v.resource = SPAN("mcp://tool/check");
  v.timeout_seconds = 60;
  return v;
}

static const ServeEvaluation success = {MCP_SUCCESS, SERVE_ANSWER};

static void changed(ServeTerms other) {
  const ServeTerms original = terms();
  EXPECT(serve_at_payment(&original, &other) == SERVE_REQUOTE);
  EXPECT(serve_before_settlement(&original, success, &other) != SERVE_MATCH);
  ++item;
}

static void a05(void) {
  ServeTerms now = terms(), paid = now;
  EXPECT(serve_at_payment(&now, &paid) == SERVE_MATCH);
  EXPECT(serve_before_settlement(&paid, success, &now) == SERVE_MATCH);
  paid.quote.cents = 1;
  strcpy(paid.quote.amount, "10000");
  changed(paid);
  EXPECT(serve_before_settlement(&now, success, &paid) == SERVE_REQUOTE);
  paid.quote.cents = 3;
  strcpy(paid.quote.amount, "30000");
  changed(paid);
  EXPECT(serve_before_settlement(&now, success, &paid) == SERVE_REQUOTE);
  paid = now;
  paid.network = SPAN("eip155:8453");
  changed(paid);
  for (size_t i = 0; i < 20; ++i) {
    paid = now;
    paid.asset.bytes[i] ^= 4;
    changed(paid);
    paid = now;
    paid.recipient.bytes[i] ^= 4;
    changed(paid);
  }
  paid = now;
  paid.scheme = SPAN("Exact");
  changed(paid);
  paid = now;
  paid.flow = SPAN("upfront");
  changed(paid);
  paid = now;
  paid.method = SPAN("EIP3009");
  changed(paid);
  paid = now;
  paid.domain_name = SPAN("Test token");
  changed(paid);
  paid = now;
  paid.domain_version = SPAN("20");
  changed(paid);
  paid = now;
  paid.resource = SPAN("mcp://tool/check/");
  changed(paid);
  paid = now;
  paid.quote.tool = MCP_FMT;
  changed(paid);
  paid = now;
  ++paid.timeout_seconds;
  changed(paid);

  /* Different storage, exact lengths, and omitted scheme defaults. */
  char network[] = "eip155:84532!";
  paid = now;
  paid.network = (McpSpan){network, sizeof network - 2};
  paid.flow = (McpSpan){NULL, 0};
  paid.method = (McpSpan){NULL, 0};
  strcpy(paid.quote.height, MAX_WORD);
  EXPECT(serve_at_payment(&now, &paid) == SERVE_MATCH);
  EXPECT(serve_before_settlement(&now, success, &paid) == SERVE_MATCH);
  paid.flow = SPAN("");
  EXPECT(serve_at_payment(&now, &paid) == SERVE_BLOCKED);
  paid = now;
  paid.method = (McpSpan){NULL, 1};
  EXPECT(serve_at_payment(&now, &paid) == SERVE_BLOCKED);
  paid = now;
  paid.resource = SPAN("mcp://tool/check\0");
  EXPECT(serve_at_payment(&now, &paid) == SERVE_BLOCKED);
  paid = now;
  paid.domain_name = (McpSpan){NULL, 0};
  EXPECT(serve_at_payment(&now, &paid) == SERVE_BLOCKED);
  paid = now;
  paid.timeout_seconds = 0;
  EXPECT(serve_at_payment(&paid, &paid) == SERVE_BLOCKED);
  paid = now;
  memset(&paid.recipient, 0, sizeof paid.recipient);
  EXPECT(serve_at_payment(&paid, &paid) == SERVE_BLOCKED);
  paid = now;
  paid.scheme = SPAN("other");
  EXPECT(serve_at_payment(&paid, &paid) == SERVE_BLOCKED);

  /* Matching malformed data on both sides cannot authorize a call. */
  paid = now;
  strcpy(paid.quote.amount, "10000");
  EXPECT(serve_at_payment(&now, &paid) == SERVE_BLOCKED);
  paid = now;
  paid.quote.cents = 1;
  EXPECT(serve_at_payment(&now, &paid) == SERVE_BLOCKED);
  paid = now;
  strcpy(paid.quote.amount, "020000");
  EXPECT(serve_at_payment(&paid, &paid) == SERVE_BLOCKED);
  memset(paid.quote.amount, '1', sizeof paid.quote.amount);
  EXPECT(serve_at_payment(&paid, &paid) == SERVE_BLOCKED);
  paid = now;
  const char *bad_height[] = {"", "00", "+4", "4 ", "4e0", TOO_BIG};
  for (size_t i = 0; i < COUNT(bad_height); ++i) {
    strcpy(paid.quote.height, bad_height[i]);
    EXPECT(serve_at_payment(&now, &paid) == SERVE_BLOCKED);
  }
  memset(paid.quote.height, '9', sizeof paid.quote.height);
  EXPECT(serve_at_payment(&now, &paid) == SERVE_BLOCKED);
  paid = now;
  paid.quote.tool = (McpTool)99;
  EXPECT(serve_at_payment(&paid, &paid) == SERVE_BLOCKED);
  EXPECT(serve_at_payment(NULL, &now) == SERVE_BLOCKED);
  EXPECT(serve_at_payment(&now, NULL) == SERVE_BLOCKED);

  ServePrice p = price(BASE);
  paid = now;
  EXPECT(serve_quote(&p, SPAN("check"), &paid.quote));
  EXPECT(serve_at_payment(&now, &paid) == SERVE_REQUOTE);
  strcpy(paid.quote.height, "4");
  EXPECT(serve_at_payment(&now, &paid) == SERVE_REQUOTE);
  p = price("price 41 39 11 1 9 2 20 1\n");
  EXPECT(serve_quote(&p, SPAN("check"), &paid.quote));
  EXPECT(serve_at_payment(&now, &paid) == SERVE_MATCH);
  EXPECT(serve_before_settlement(&now, success, &paid) == SERVE_MATCH);
  EXPECT(!strcmp(now.quote.height, "4") && !strcmp(paid.quote.height, "41"));
}

static void a06(void) {
  static const struct {
    McpTool tool;
    ServeEvaluation result;
    int billable;
  } cases[] = {
    {MCP_CHECK,     {MCP_SUCCESS,    SERVE_ANSWER},           1},
    {MCP_CHECK,     {MCP_TOOL_ERROR, SERVE_CHECK_DIAGNOSTIC}, 1},
    {MCP_FMT,       {MCP_TOOL_ERROR, SERVE_FMT_DIAGNOSTIC},   1},
    {MCP_EXPLAIN,   {MCP_TOOL_ERROR, SERVE_LOOKUP_MISS},      0},
    {MCP_SHOW_LAW,  {MCP_TOOL_ERROR, SERVE_LOOKUP_MISS},      0},
    {MCP_FMT,       {MCP_TOOL_ERROR, SERVE_INVALID_CALL},     0},
    {MCP_CHECK,     {MCP_TOOL_ERROR, SERVE_MALFORMED_RESULT}, 0},
    {MCP_FMT,       {MCP_INTERNAL,   SERVE_FMT_DIAGNOSTIC},   0},
    {MCP_CHECK,     {MCP_INTERNAL,   SERVE_ANSWER},           0},
    {MCP_CHECK,     {MCP_SUCCESS,    SERVE_CANCELLED},        0},
    {MCP_FMT,       {MCP_TOOL_ERROR, SERVE_TIMEOUT},          0},
    {MCP_CHECK,     {MCP_SUCCESS,    SERVE_INCOMPLETE},       0},
    {MCP_CHECK,     {MCP_TOOL_ERROR, SERVE_FMT_DIAGNOSTIC},   0},
    {MCP_FMT,       {MCP_TOOL_ERROR, SERVE_CHECK_DIAGNOSTIC}, 0},
    {MCP_LIST_BASE, {MCP_TOOL_ERROR, SERVE_CHECK_DIAGNOSTIC}, 0},
    {MCP_CHECK,     {MCP_TOOL_ERROR, SERVE_ANSWER},           0},
    {MCP_FMT,       {MCP_SUCCESS,    SERVE_FMT_DIAGNOSTIC},   0},
    {MCP_SHOW_LAW,  {MCP_SUCCESS,    SERVE_LOOKUP_MISS},      0},
    {(McpTool)99,   {MCP_SUCCESS,    SERVE_ANSWER},           0}
  };
  for (item = 0; item < COUNT(cases); ++item) {
    ServeTerms verified = terms();
    verified.quote.tool = cases[item].tool;
    if (verified.quote.tool == MCP_FMT) verified.resource = SPAN("mcp://tool/fmt");
    ServeEvaluation result = cases[item].result;
    int yes = cases[item].billable;
    EXPECT(serve_billable(verified.quote.tool, result) == yes);
    ServeTerms fresh = verified;
    strcpy(fresh.quote.height, "5");
    EXPECT(serve_before_settlement(&verified, result, &fresh) ==
           (yes ? SERVE_MATCH : SERVE_BLOCKED));
    fresh.quote.cents = 1;
    strcpy(fresh.quote.amount, "10000");
    EXPECT(serve_before_settlement(&verified, result, &fresh) ==
           (yes ? SERVE_REQUOTE : SERVE_BLOCKED));
    EXPECT(serve_before_settlement(&verified, result, NULL) == SERVE_BLOCKED);
    EXPECT(serve_before_settlement(NULL, result, &fresh) == SERVE_BLOCKED);
  }
  for (item = 0; item < COUNT(tools); ++item) {
    ServeTerms v = terms();
    v.quote.tool = tools[item].tool;
    EXPECT(serve_billable(v.quote.tool, success));
    EXPECT(serve_before_settlement(&v, success, &v) == SERVE_MATCH);
  }
  ServeTerms v = terms();
  ServePrice lost = price("error io\n");
  ServeTerms fresh = v;
  EXPECT(!serve_quote(&lost, SPAN("check"), &fresh.quote));
  EXPECT(serve_before_settlement(&v, success, &fresh) == SERVE_BLOCKED);
  EXPECT(serve_challenge(SERVE_DIRECT, SERVE_TOOL_CALL) == SERVE_HTTP_402);
  EXPECT(serve_challenge(SERVE_MCP, SERVE_TOOL_CALL) == SERVE_MCP_TOOL_ERROR);
  EXPECT(serve_challenge(SERVE_MCP, SERVE_DISCOVERY) == SERVE_FREE);
  EXPECT(serve_challenge(SERVE_MCP, SERVE_HANDSHAKE) == SERVE_FREE);
  EXPECT(serve_challenge(SERVE_MCP, SERVE_LIST_TOOLS) == SERVE_FREE);
  EXPECT(serve_challenge(SERVE_MCP, SERVE_LIFECYCLE) == SERVE_FREE);
  EXPECT(serve_challenge(SERVE_DIRECT, SERVE_HANDSHAKE) == SERVE_REJECT);
  EXPECT(serve_challenge(SERVE_MCP, SERVE_INVALID_REQUEST) == SERVE_REJECT);
  EXPECT(serve_challenge(SERVE_DIRECT, SERVE_INVALID_REQUEST) == SERVE_REJECT);
  EXPECT(serve_challenge((ServeCarrier)99, SERVE_TOOL_CALL) == SERVE_REJECT);
}

int main(void) {
  static const struct {
    const char *id;
    void (*run)(void);
  } cases[] = {
    {"A01", a01}, {"A02", a02}, {"A03", a03},
    {"A04", a04}, {"A05", a05}, {"A06", a06}
  };
  for (size_t i = 0; i < COUNT(cases); ++i) {
    row = cases[i].id;
    item = 0;
    unsigned before = checks;
    cases[i].run();
    printf("%s passed %u checks\n", row, checks - before);
  }
  return fflush(stdout) || ferror(stdout) ? 1 : 0;
}
