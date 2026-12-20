/* S15 H4/H5. The client links the ordinary front end, with no RPC,
   catalogue or worker. Compare both wire representations before checking
   the data against the source and the independently reviewed inventory. */
#define _POSIX_C_SOURCE 200809L
#include "mcp-client.h"
#include "mcp/json.h"
#include "front/front.h"
#include "front/fmt.h"
/* Iterate the actual private table without adding a compiler API. */
#include "front/codes.c"
#include "mcp-inventory.h"

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
static McpDocument doc;
static char frame[256 * 1024], copy[sizeof frame];
static Arena arena;
static DeclList domain;
static int modern;
static unsigned serial;

static void begin(int profile, const char *label) {
  modern = profile;
  launch(label);
  if (!modern) {
    send_line(REQUEST("-1","initialize",HELLO("2025-11-25")) "\n" INITIALIZED);
    EXPECT(OK("-1",OLD) "\n");
  }
}

static int contains(const McpValue *s, const char *part) {
  REQUIRE(s && s->kind == MCP_STRING);
  size_t n = strlen(part);
  for (size_t i = 0; i + n <= s->text.len; ++i)
    if (!memcmp(s->text.data + i, part, n)) return 1;
  return 0;
}

static void shape(const McpValue *v, size_t count) {
  REQUIRE(v && v->kind == MCP_OBJECT);
  size_t n = 0;
  for (const McpValue *p = v->child; p; p = p->next) ++n;
  REQUIRE(n == count);
}

static void same(const McpValue *v, const char *field, const char *want) {
  const McpValue *s = mcp_get(v, field);
  if (want ? !mcp_is(s, want) : !s || s->kind != MCP_NULL)
    fail(__LINE__, want ? want : "null", field);
}

static void check_line(const McpValue *v, int line) {
  char number[32];
  int n = snprintf(number, sizeof number, "%d", line);
  REQUIRE(n > 0 && (size_t)n < sizeof number);
  const McpValue *s = mcp_get(v, "line");
  REQUIRE(s && s->kind == MCP_INTEGER && mcp_equal(s->text, number));
}

/* A single request is outstanding. Independently match the literal
   envelope, raw object, quoting and LF, then parse the decoded text again. */
static const McpValue *call(const char *tool, const char *args, int error) {
  char request[1024], prefix[256];
  int n = snprintf(request, sizeof request,
      RPC "\"id\":%u," METHOD("tools/call") ",\"params\":{%s\"name\":\"%s\"%s%s}}\n",
      ++serial, modern ? META "," : "", tool, args ? ",\"arguments\":" : "", args ? args : "");
  REQUIRE(n > 0 && (size_t)n < sizeof request);
  send_line(request);
  size_t used = 0;
  do {
    REQUIRE(used < sizeof frame);
    ssize_t got = receive(out_fd, frame + used, sizeof frame - used);
    REQUIRE(got > 0);
    used += (size_t)got;
  } while (frame[used - 1] != '\n');
  REQUIRE(!memchr(frame, '\n', used - 1) && !memchr(frame, '\r', used));
  n = snprintf(prefix, sizeof prefix, RPC "\"id\":%u,\"result\":{%s\"isError\":%s,\"structuredContent\":",
               serial, modern ? MODERN : "", error ? "true" : "false");
  REQUIRE(n > 0 && (size_t)n < sizeof prefix);
  if (used <= (size_t)n || memcmp(prefix, frame, (size_t)n))
    fail(__LINE__, error ? "tool error" : "tool success", "unexpected envelope");
  memcpy(copy, frame, used);
  REQUIRE(mcp_parse(&doc, copy, used - 1) == MCP_PARSED);
  const McpValue *r = mcp_get(doc.nodes, "result");
  const McpValue *blocks = mcp_get(r, "content");
  REQUIRE(blocks && blocks->kind == MCP_ARRAY && blocks->child && !blocks->child->next);
  const McpValue *s = mcp_get(blocks->child, "text");
  REQUIRE(s && s->kind == MCP_STRING);
  McpSpan text = s->text;
  size_t at = (size_t)n;
  REQUIRE(text.len <= used - at && !memcmp(frame + at, text.data, text.len));
  at += text.len;
  const char middle[] = ",\"content\":[{\"type\":\"text\",\"text\":\"";
  REQUIRE(sizeof middle - 1 <= used - at && !memcmp(frame + at, middle, sizeof middle - 1));
  at += sizeof middle - 1;
  for (size_t i = 0; i < text.len; ++i) {
    char c = text.data[i];
    REQUIRE((unsigned char)c >= 32);
    if (c == '"' || c == '\\') REQUIRE(at < used && frame[at++] == '\\');
    REQUIRE(at < used && frame[at++] == c);
  }
  const char *end = modern ? "\"}]" INFO "}}\n" : "\"}]}}\n";
  REQUIRE(used - at == strlen(end) && !memcmp(frame + at, end, used - at));
  REQUIRE(mcp_parse(&doc, (char *)text.data, text.len) == MCP_PARSED);
  REQUIRE(doc.nodes[0].kind == MCP_OBJECT);
  ++replies;
  return doc.nodes;
}

static const McpValue *lookup(const char *tool, const char *key, const char *value, int error) {
  char args[384];
  fixture = value;
  int n = snprintf(args, sizeof args, "{\"%s\":\"%s\"}", key, value);
  REQUIRE(n > 0 && (size_t)n < sizeof args);
  return call(tool, args, error);
}

static const Decl *declaration(const char *name, DeclKind kind, int law) {
  const Decl *found = NULL;
  for (size_t i = 0; i < domain.count; i++) {
    const Decl *d = &domain.items[i];
    if (strcmp(d->name, name)) continue;
    REQUIRE(!found && d->origin == ORIGIN_DOMAIN && d->line > 0);
    REQUIRE(d->kind == kind && d->is_law == law);
    found = d;
  }
  REQUIRE(found);
  return found;
}

/* The oracle lexes the full canonical declaration. Use the last token
   before := so parameters and all dependent binders must be present. */
static void spelling(const McpValue *v, const Decl *d, int head) {
  FmtText text;
  fmt_text_init(&text, &arena);
  fmt_decl(&text, domain.items, (size_t)(d - domain.items));
  REQUIRE(!text.oom && text.len);
  size_t len = text.len;
  if (head) {
    Diag diag;
    TokenList toks;
    diag_init(&diag);
    REQUIRE(lex_source(&arena, "decl", text.data, len, &toks, &diag));
    size_t i = 0;
    while (i < toks.count && toks.items[i].kind != TOK_DEFINE) ++i;
    REQUIRE(i > 0 && i < toks.count);
    const Token *last = &toks.items[i - 1];
    REQUIRE(last->line == 1 && last->col > 0);
    len = (size_t)(last->col - 1) + last->len;
    REQUIRE(len <= text.len);
  }
  const McpValue *s = mcp_get(v, head ? "signature" : "declaration");
  REQUIRE(s && s->kind == MCP_STRING && s->text.len == len && !memcmp(s->text.data, text.data, len));
  check_line(v, d->line);
}

static void entries(const McpValue *array, const BaseCase *cases, size_t count, int ops) {
  REQUIRE(array && array->kind == MCP_ARRAY);
  const McpValue *v = array->child;
  for (size_t i = 0; i < count; i++, v = v->next) {
    fixture = cases[i].name;
    int law = !strcmp(fixture, "open");
    const Decl *d = declaration(fixture, ops || !strcmp(fixture, "Enc") ? DECL_DEF : DECL_FAMILY, law);
    shape(v, 5);
    same(v, "name", fixture);
    spelling(v, d, 1);
    if (ops) {
      const McpValue *only = mcp_get(v, "lawOnly");
      REQUIRE(only && only->kind == (law ? MCP_TRUE : MCP_FALSE));
    } else {
      same(v, "protectedRead", i < 3 ? "REFUSE_DIV" : i < 9 ? "REFUSE_UNSEAL" : NULL);
    }
    const McpValue *rules = mcp_get(v, "restrictions");
    REQUIRE(rules && rules->kind == MCP_ARRAY && rules->child);
    for (const McpValue *s = rules->child; s; s = s->next)
      REQUIRE(s->kind == MCP_STRING && s->text.len);
    for (size_t j = 0; j < COUNT(cases[i].facts); ++j) {
      const char *fact = cases[i].facts[j];
      if (!fact) break;
      const McpValue *s = rules->child;
      while (s && !contains(s, fact)) s = s->next;
      if (!s) fail(__LINE__, fact, "missing restriction");
    }
    if (!ops && i < 9) REQUIRE(contains(rules->child, "REFUSE_READ"));
    if (!strcmp(fixture, "Sealed") || !strcmp(fixture, "Enc") ||
        !strcmp(fixture, "encBind") || !strcmp(fixture, "encMap")) {
      const McpValue *s = rules->child;
      while (s && !contains(s, "Amount, Height, Token or Sum Unit Unit")) s = s->next;
      REQUIRE(s);
    }
  }
  REQUIRE(!v);
}

static void base(void) {
  REQUIRE(COUNT(types) == 30 && COUNT(operations) == 26);
  for (int profile = 0; profile <= 1; ++profile) {
    begin(profile, "list-base");
    quiet();
    const McpValue *v = call("list-base", profile ? NULL : "{}", 0);
    shape(v, 2);
    entries(mcp_get(v, "types"), types, COUNT(types), 0);
    entries(mcp_get(v, "operations"), operations, COUNT(operations), 1);
    finish(0, NULL);
  }
}

static const char *area(const char *name) {
  const char *found = NULL;
  for (size_t i = 0; i < COUNT(laws); ++i)
    for (size_t j = 0; j < COUNT(laws[i].names) && laws[i].names[j]; ++j)
      if (!strcmp(laws[i].names[j], name)) {
        REQUIRE(!found);
        found = laws[i].group;
      }
  REQUIRE(found);
  return found;
}

/* This full guest check is a separate process and charge. Lookups never
   run it, and no guest counters are derived from domain definitions. */
static void empty_guest(void) {
  Machine machine;
  Diag diag;
  CheckProgress progress = {0};
  diag_init(&diag);
  REQUIRE(check_program_progress(&arena, &domain, &machine, &diag, CHECK_GUEST, &progress));
  REQUIRE(!diag.set && !progress.parsed && !progress.typed &&
          !progress.laws_discharged && !progress.laws_total);
  size_t classified = 0;
  for (uint32_t i = 0; i < machine.def_count; ++i) {
    const DefInfo *d = &machine.defs[i];
    if (!d->law_only) continue;
    fixture = d->name;
    REQUIRE(d->origin == ORIGIN_DOMAIN);
    declaration(d->name, DECL_DEF, 1);
    area(d->name);
    ++classified;
  }
  REQUIRE(classified == 24);
  for (size_t i = 0; i < COUNT(types) + COUNT(operations); i++) {
    int op = i >= COUNT(types);
    fixture = op ? operations[i - COUNT(types)].name : types[i].name;
    unsigned found = 0;
    if (op || !strcmp(fixture, "Enc")) {
      for (uint32_t j = 0; j < machine.def_count; ++j) {
        const DefInfo *d = &machine.defs[j];
        if (strcmp(d->name, fixture)) continue;
        REQUIRE(d->origin == ORIGIN_DOMAIN && d->law_only == !strcmp(fixture, "open"));
        found++;
      }
    } else {
      for (uint32_t j = 0; j < machine.family_count; ++j) {
        const FamilyInfo *f = &machine.families[j];
        if (strcmp(f->name, fixture)) continue;
        REQUIRE(f->origin == ORIGIN_DOMAIN && f->sealed == !strcmp(fixture, "Sealed"));
        found++;
      }
    }
    REQUIRE(found == 1);
  }
}

/* Launch at most eight calls per server. Exercise every entry under both
   profiles without a clock, a sleep or an implicit retry. */
static void definitions(void) {
  for (int profile = 0; profile <= 1; ++profile) {
    size_t count = 0;
    for (size_t i = 0; i < domain.count; ++i) {
      const Decl *d = &domain.items[i];
      if (!d->is_law) continue;
      if (count % 8 == 0) begin(profile, d->name);
      REQUIRE(d->kind == DECL_DEF && d->origin == ORIGIN_DOMAIN);
      const McpValue *v = lookup("show-law", "name", d->name, 0);
      shape(v, 5);
      same(v, "kind", "definition");
      same(v, "name", d->name);
      same(v, "group", area(d->name));
      spelling(v, d, 0);
      if (++count % 8 == 0) finish(0, NULL);
    }
    REQUIRE(count == 24);
  }
}

static void plan(void) {
  REQUIRE(COUNT(obligations) == 15);
  for (int profile = 0; profile <= 1; ++profile) {
    for (size_t i = 0; i < COUNT(obligations); ++i) {
      if (i % 8 == 0) begin(profile, obligations[i].name);
      const McpValue *v = lookup("show-law", "name", obligations[i].name, 0);
      shape(v, 5);
      same(v, "kind", "obligation");
      same(v, "name", obligations[i].name);
      same(v, "bucket", obligations[i].bucket);
      REQUIRE(contains(mcp_get(v, "summary"), obligations[i].topic));
      const McpValue *links = mcp_get(v, "definitions");
      REQUIRE(links && links->kind == MCP_ARRAY);
      const McpValue *link = links->child;
      for (size_t j = 0; j < COUNT(obligations[i].links); ++j) {
        const char *law = obligations[i].links[j];
        if (!law) break;
        REQUIRE(mcp_is(link, law));
        declaration(law, DECL_DEF, 1);
        link = link->next;
      }
      REQUIRE(!link);
      if (i % 8 == 7 || i + 1 == COUNT(obligations)) finish(0, NULL);
    }
  }
}

static void hints(void) {
  REQUIRE(COUNT(HINTS) == 64);
  for (int profile = 0; profile <= 1; ++profile) {
    for (size_t i = 0; i < COUNT(HINTS); ++i) {
      const char *code = HINTS[i].code;
      if (i % 8 == 0) begin(profile, code);
      for (size_t j = 0; j < i; ++j) REQUIRE(strcmp(HINTS[j].code, code));
      const McpValue *v = lookup("explain", "code", code, 0);
      shape(v, 2);
      same(v, "code", code);
      same(v, "hint", HINTS[i].hint);
      if (i % 8 == 7) finish(0, NULL);
    }
  }
}

static void rejected(const McpValue *v, const char *kind) {
  shape(v, 1);
  const McpValue *e = mcp_get(v, "error");
  shape(e, 2);
  same(e, "kind", kind);
  const McpValue *s = mcp_get(e, "message");
  REQUIRE(s && s->kind == MCP_STRING && s->text.len);
  if (!strcmp(kind, "no_hint")) REQUIRE(contains(s, "diagnostic") && contains(s, "list-base"));
}

static void misses(void) {
  const char *miss[] = {"certOpen", "amLe", "s2cross", "s1", "Poseidon",
                        "Keccak256", "Schnorr", "S7"};
  const char *absent[] = {"REFUSE_READ", "FMT_SIZE", "NOT_A_CODE", "HOLD",
                          "EXIT", "TIMEOUT", "BAD_JSON", "FAILED",
                          "NO_RESULT", "SIGNAL", "SHORT", "INVALID",
                          "HUGE", "DUPLICATE", "BLOB"};
  for (int profile = 0; profile <= 1; ++profile) {
    begin(profile, "unknown names");
    for (size_t i = 0; i < COUNT(miss); ++i)
      rejected(lookup("show-law", "name", miss[i], 1), "unknown_name");
    finish(0, NULL);
    begin(profile, "no public hint");
    for (size_t i = 0; i < COUNT(absent); ++i) {
      if (i == 8) {
        finish(0, NULL);
        begin(profile, "production ignores test controls");
      }
      rejected(lookup("explain", "code", absent[i], 1), "no_hint");
    }
    same(lookup("explain", "code", "REFUSE_DIV", 0), "hint", code_hint("REFUSE_DIV"));
    finish(0, NULL);
    begin(profile, "invalid arguments");
    rejected(lookup("explain", "code", "refuse_div", 1), "invalid_arguments");
    rejected(lookup("explain", "code", "_CODE", 1), "invalid_arguments");
    rejected(lookup("show-law", "name", " S1", 1), "invalid_arguments");
    rejected(lookup("show-law", "name", "1x", 1), "invalid_arguments");
    rejected(lookup("show-law", "name", "S1\\u0000", 1), "invalid_arguments");
    rejected(lookup("show-law", "name", "", 1), "invalid_arguments");
    rejected(call("list-base", "{\"path\":\"domain\"}", 1), "invalid_arguments");
    same(lookup("show-law", "name", "\\u00531", 0), "kind", "obligation");
    finish(0, NULL);
  }
}

static void key_limits(void) {
  char key[130];
  for (int code = 0; code <= 1; ++code) {
    begin(code, "decoded lookup length");
    memset(key, 'A', sizeof key);
    for (size_t n = 127; n <= 129; ++n) {
      key[n] = 0;
      rejected(lookup(code ? "explain" : "show-law", code ? "code" : "name", key, 1),
               n > 128 ? "invalid_arguments" : code ? "no_hint" : "unknown_name");
      key[n] = 'A';
    }
    fixture = "after lookup length limit";
    finish(0, NULL);
  }
}

int main(int argc, char **argv) {
  if (argc != 3 || signal(SIGPIPE, SIG_IGN) == SIG_ERR) return 2;
  server = argv[1];
  fixture = group = argv[2];
  int empty = !strcmp(group, "empty");
  arena_init(&arena, (size_t)(empty ? 2560 : 128) << 20);
  Diag diag;
  diag_init(&diag);
  REQUIRE(front_load(&arena, "snippet.lang", "", 0, &domain, &diag) && !diag.set);
  if (empty) empty_guest();
  else if (!strcmp(group, "hints")) hints();
  else if (!strcmp(group, "base")) base();
  else if (!strcmp(group, "definitions")) definitions();
  else if (!strcmp(group, "plan")) plan();
  else if (!strcmp(group, "misses")) misses();
  else if (!strcmp(group, "keys")) key_limits();
  else return 2;
  arena_release(&arena);
  printf("%s passed (%u processes, %u replies)\n", group, sessions, replies);
  return 0;
}
