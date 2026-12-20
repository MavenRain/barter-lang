/* S15 guest and worker client. Check the entire wire representation against
   independently quoted bytes before decoding either result object. */
#define _POSIX_C_SOURCE 200809L
#include "mcp-client.h"
#include "mcp/json.h"

static char *compiler;
static McpDocument document;

static void checked(int n, size_t cap) {
  REQUIRE(n >= 0 && (size_t)n < cap);
}

/* Fixture strings have UTF-8, quotes, backslashes and LF. */
static void escape(char *dst, size_t cap, const char *s) {
  size_t n = 0;
  for (; *s; s++) {
    REQUIRE(n + 2 < cap);
    if (*s == '\n' || *s == '"' || *s == '\\') dst[n++] = '\\';
    else REQUIRE((unsigned char)*s >= 32);
    dst[n++] = *s == '\n' ? 'n' : *s;
  }
  dst[n] = 0;
}

static void result(const char *id, int modern, int failed, const char *object) {
  char quoted[8192], expected[16384], line[sizeof expected];
  escape(quoted, sizeof quoted, object);
  int n = snprintf(expected, sizeof expected,
      RPC "\"id\":%s,\"result\":{%s\"isError\":%s,\"structuredContent\":%s,"
      "\"content\":[{\"type\":\"text\",\"text\":\"%s\"}]%s}}\n",
      id, modern ? MODERN : "", failed ? "true" : "false",
      object, quoted, modern ? INFO : "");
  checked(n, sizeof expected);
  REQUIRE(ready(out_fd, POLLIN, 9000));
  size_t len = 0;
  do {
    REQUIRE(len + 1 < sizeof line);
    if (!receive(out_fd, line + len, 1)) fail(__LINE__, expected, "EOF");
  } while (line[len++] != '\n');
  line[len] = 0;
  if (len != (size_t)n || memcmp(line, expected, len)) {
    size_t i = 0;
    while (i < len && i < (size_t)n && line[i] == expected[i]) i++;
    fail(__LINE__, expected + i, line + i);
  }
  REQUIRE(mcp_parse(&document, line, len - 1) == MCP_PARSED);
  const McpValue *r = mcp_get(document.nodes, "result");
  const McpValue *blocks = mcp_get(r, "content");
  REQUIRE(blocks && blocks->kind == MCP_ARRAY && blocks->child && !blocks->child->next);
  const McpValue *text = mcp_get(blocks->child, "text");
  REQUIRE(text && text->kind == MCP_STRING && mcp_equal(text->text, object));
  McpSpan copy = text->text;
  REQUIRE(mcp_parse(&document, (char *)copy.data, copy.len) == MCP_PARSED);
  REQUIRE(document.nodes[0].kind == MCP_OBJECT);
  replies++;
}

static void initialize(void) {
  send_line(REQUEST("100", "initialize", HELLO("2025-11-25")) "\n" INITIALIZED);
  EXPECT(OK("100", OLD) "\n");
}

static void guest_call(const char *id, const char *name, int modern,
                       const char *source, int failed, const char *object) {
  char quoted[4096], request[8192];
  escape(quoted, sizeof quoted, source);
  checked(snprintf(request, sizeof request,
      RPC "\"id\":%s," METHOD("tools/call") ",\"params\":{%s\"name\":\"%s\","
          "\"arguments\":{\"source\":\"%s\"}}}\n",
      id, modern ? META "," : "", name, quoted), sizeof request);
  send_line(request);
  result(id, modern, failed, object);
}

static void read_fixture(char *path, char *buf, size_t cap) {
  fixture = path;
  FILE *f = fopen(path, "rb");
  REQUIRE(f != NULL);
  size_t n = fread(buf, 1, cap, f);
  REQUIRE(feof(f) && !ferror(f) && n < cap && !memchr(buf, 0, n));
  REQUIRE(fclose(f) == 0);
  buf[n] = 0;
}

static void cli(char *command, char *flag, char *path, int status,
                const char *reason, char *buf, size_t cap) {
  char *saved = server;
  server = compiler;
  start(path, command, flag ? flag : path, flag ? path : NULL);
  REQUIRE(ready(out_fd, POLLIN, 9000));
  size_t n = 0;
  for (;;) {
    REQUIRE(n + 1 < cap);
    ssize_t got = receive(out_fd, buf + n, cap - n - 1);
    if (!got) break;
    n += (size_t)got;
  }
  REQUIRE(!memchr(buf, 0, n));
  buf[n] = 0;
  finish(status, reason);
  server = saved;
}

typedef struct {
  const char *name;
  char *path;
  int modern;
  const char *code;
  const char *kernel;
  const char *definition;
  int line, column;
  int parsed, typed, discharged, total;
} Guest;

static const Guest guests[] = {
  {"accepted", "test/mcp/accepted.lang", 1, NULL, NULL, NULL, 0, 0, 2, 2, 1, 1},
  {"prefix", "test/mcp/prefix.lang", 0, "REFUSE_DIV", "REFUSE_READ", "lotEmpty", 2, 1, 2, 1, 0, 0},
  {"law", "test/mcp/law.lang", 1, "REFUSE_DATA", NULL, "pretend", 1, 1, 1, 0, 0, 0},
  {"open", "test/mcp/open.lang", 0, "REFUSE_OPEN", "REFUSE_LAW", "leakLot", 1, 1, 1, 0, 0, 1},
  {"decimal", "test/mcp/decimal.lang", 1, "REFUSE_CKKS", NULL, NULL, 1, 22, 0, 0, 0, 0},
  {"parse", "test/mcp/parse.lang", 0, "PARSE_EXPECT", NULL, "reserve", 2, 1, 0, 0, 0, 0}
};

static void field(const McpValue *v, const char *name, const char *value) {
  const McpValue *member = mcp_get(v, name);
  if (value ? !mcp_is(member, value) : !member || member->kind != MCP_NULL)
    fail(__LINE__, value ? value : "null", name);
}

static void number(const McpValue *v, const char *key, int value) {
  char s[32];
  checked(snprintf(s, sizeof s, "%d", value), sizeof s);
  const McpValue *member = mcp_get(v, key);
  if (!member || member->kind != MCP_INTEGER || !mcp_equal(member->text, s))
    fail(__LINE__, s, key);
}

/* Full domain checks can be metered as two separate processes. --cli
   enforces the original deadline, exit, stderr and single-line checks.
   --compare consumes that run's exact stdout. The default runs both. */
static void check_guest(const Guest *g, int cli_only, char *reference) {
  char source[1024], out[4096], expected[4096];
  read_fixture(g->path, source, sizeof source);
  if (reference) read_fixture(reference, out, sizeof out);
  else cli("check", "--json", g->path, !!g->code, NULL, out, sizeof out);
  char *lf = strchr(out, '\n');
  REQUIRE(lf && !lf[1]);
  if (cli_only) {
    REQUIRE(fputs(out, stdout) >= 0 && !fflush(stdout));
    return;
  }
  *lf = 0;
  if (g->code) {
    /* Replace only the file field. The rest is the CLI's exact answer. */
    char key[128];
    checked(snprintf(key, sizeof key, "\"file\":\"%s\"", g->path), sizeof key);
    char *file = strstr(out, key);
    REQUIRE(file && !strstr(file + 1, key));
    checked(snprintf(expected, sizeof expected, "%.*s\"file\":\"snippet.lang\"%s",
                     (int)(file - out), out, file + strlen(key)), sizeof expected);
  } else {
    strcpy(expected, out);
  }
  launch(g->path);
  if (!g->modern) initialize();
  guest_call("\"guest\"", "check", g->modern, source, !!g->code, expected);
  const McpValue *progress = mcp_get(document.nodes, "progress");
  number(progress, "parsed", g->parsed);
  number(progress, "typed", g->typed);
  number(progress, "laws_discharged", g->discharged);
  number(progress, "laws_total", g->total);
  const McpValue *all = mcp_get(document.nodes, "diagnostics");
  REQUIRE(all && all->kind == MCP_ARRAY);
  if (g->code) {
    const McpValue *diag = all->child;
    REQUIRE(diag && !diag->next);
    field(diag, "code", g->code);
    field(diag, "kernel", g->kernel);
    field(diag, "file", "snippet.lang");
    field(diag, "def", g->definition);
    number(diag, "line", g->line);
    number(diag, "col", g->column);
    REQUIRE(mcp_get(diag, "hint") && mcp_get(diag, "message"));
  } else {
    REQUIRE(!all->child);
  }
  if (!g->parsed) {
    /* Lex/parse errors are also formatting errors, without progress. */
    char *tail = strstr(expected, ",\"progress\":");
    REQUIRE(tail);
    strcpy(tail, "}");
    guest_call("8", "fmt", g->modern, source, 1, expected);
    REQUIRE(mcp_get(document.nodes, "progress") == NULL);
  }
  finish(0, NULL);
}

/* Isolate the worker's arena measurement from the CLI parity test.
   The same fresh program must discharge exactly its law-only declaration. */
static void worker_check(void) {
  char input[1024];
  read_fixture("test/mcp/accepted.lang", input, sizeof input);
  launch("worker check without a preceding CLI process");
  guest_call("1", "check", 1, input, 0,
             "{\"diagnostics\":[],\"progress\":{\"parsed\":2,\"typed\":2,"
             "\"laws_discharged\":1,\"laws_total\":1}}");
  finish(0, NULL);
}

static void formatting(void) {
  char *path = "test/mcp/format.lang";
  char source[1024], canon[2048], quoted[4096], object[4608], silent[128];
  read_fixture(path, source, sizeof source);
  cli("fmt", NULL, path, 0, NULL, canon, sizeof canon);
  REQUIRE(!strcmp(canon, "-- Keep the \"price\" and the backslash \\ here. λ\n"
                         "def reserve : Amount := amZero\n\n-- End of source\n"));
  cli("fmt", "--check", path, 1, "test/mcp/format.lang:2: not canonical\n",
      silent, sizeof silent);
  REQUIRE(!silent[0]);
  launch(path);
  quiet();
  escape(quoted, sizeof quoted, canon);
  checked(snprintf(object, sizeof object,
      "{\"text\":\"%s\",\"changed\":true,\"firstDifferenceLine\":2}", quoted), sizeof object);
  guest_call("7", "fmt", 1, source, 0, object);
  field(document.nodes, "text", canon);
  initialize();
  checked(snprintf(object, sizeof object,
      "{\"text\":\"%s\",\"changed\":false,\"firstDifferenceLine\":null}", quoted), sizeof object);
  guest_call("\"8\"", "fmt", 0, canon, 0, object);
  field(document.nodes, "text", canon);
  guest_call("9", "fmt", 1, "", 0,
             "{\"text\":\"\",\"changed\":false,\"firstDifferenceLine\":null}");
  guest_call("10", "fmt", 0, "def leakLot : Sealed Amount -> Amount := open Amount\n", 0,
             "{\"text\":\"def leakLot : Sealed Amount -> Amount := open Amount\\n\","
             "\"changed\":false,\"firstDifferenceLine\":null}");
  finish(0, NULL);
}

#include "mcp-lifecycle.h"

#define FMT_START(i) ID(i) METHOD("tools/call") ",\"params\":{" META "," TOOL("fmt") \
                     ",\"arguments\":{\"source\":\""
#define FMT_END "\"}}}\n"
#define COLLAPSED "{\"text\":\"\",\"changed\":true,\"firstDifferenceLine\":1}"

static void boundaries(void) {
  const size_t limit = 1u << 20;
  char *input = malloc(6 * limit);
  REQUIRE(input != NULL);
  launch("decoded source and canonical output limits");
  memset(input, ' ', limit);
  send_line(FMT_START("1"));
  send_bytes(input, limit - 1);
  send_line(FMT_END);
  result("1", 1, 0, COLLAPSED);
  for (size_t i = 0; i < limit; ++i) memcpy(input + 6 * i, "\\u0020", 6);
  send_line(FMT_START("2"));
  send_bytes(input, 6 * limit);
  send_line(FMT_END);
  result("2", 1, 0, COLLAPSED);
  send_line(FMT_START("3"));
  send_bytes(input, 6 * (limit - 1));
  send_line("\\u03bb" FMT_END);
  result("3", 1, 1, "{\"error\":{\"kind\":\"source_limit\","
                     "\"message\":\"Source exceeds 1048576 UTF-8 bytes\"}}");

  memset(input, 'x', limit);
  send_line(FMT_START("4") "--");
  send_bytes(input, limit - 2);
  send_line(FMT_END);
  result("4", 1, 1, "{\"diagnostics\":[{\"code\":\"FMT_SIZE\",\"kernel\":null,"
                    "\"file\":\"snippet.lang\",\"line\":null,\"col\":null,\"def\":null,"
                    "\"message\":\"snippet.lang: canonical text is larger than 1048576 bytes\","
                    "\"hint\":null}]}");
  free(input);
  guest_call("5", "fmt", 1, "", 0,
             "{\"text\":\"\",\"changed\":false,\"firstDifferenceLine\":null}");
  finish(0, NULL);
}

#define WITH_MISSING_SOURCE(id) CALL(id,"{" META "," TOOL("fmt") "}") "\n"

static void rate(void) {
  /* One compact burst. Known calls consume a token before argument checks.
     There is no guest work or inter-request wait in the sending path. */
  launch("rate limit");
  send_line(WITH_MISSING_SOURCE("1") WITH_MISSING_SOURCE("2") WITH_MISSING_SOURCE("3")
            WITH_MISSING_SOURCE("4") WITH_MISSING_SOURCE("5") WITH_MISSING_SOURCE("6")
            WITH_MISSING_SOURCE("7") WITH_MISSING_SOURCE("8") WITH_MISSING_SOURCE("9"));
  for (int i = 1; i <= 8; i++) {
    char id[2] = {(char)('0' + i), 0};
    result(id, 1, 1, "{\"error\":{\"kind\":\"invalid_arguments\","
                     "\"message\":\"Arguments must match the tool input schema\"}}");
  }
  result("9", 1, 1, "{\"error\":{\"kind\":\"rate_limit\",\"message\":\"Too many tool calls\"}}");
  EXCHANGE("ping needs no credit", PING("10"), OK("10","{}"));
  finish(0, NULL);
}

#include "mcp-limits.h"

static const struct {
  const char *name;
  void (*run)(void);
} groups[] = {
  {"entry", entry}, {"frames", frames}, {"collections", collections},
  {"fields", fields}, {"depth", parse_limits}, {"canonical", canonical_limits},
  {"objects", object_limits}, {"credits", credits}, {"production", production_lifetime},
  {"worker", worker_check},
  {"format", formatting}, {"bounds", boundaries}, {"control", control},
  {"shutdown", shutdowns}, {"faults", faults}, {"packets", packets}, {"unsent", unsent},
  {"committed", committed}, {"broken", broken}, {"stalled", stalled}, {"rate", rate}
};

int main(int argc, char **argv) {
  int cli_only = argc == 5 && !strcmp(argv[4], "--cli");
  char *reference = argc == 6 && !strcmp(argv[4], "--compare") ? argv[5] : NULL;
  if ((argc != 4 && !cli_only && !reference) || signal(SIGPIPE, SIG_IGN) == SIG_ERR) return 2;
  server = argv[1];
  compiler = argv[2];
  group = argv[3];
  fixture = group;
  for (size_t i = 0; i < sizeof guests / sizeof guests[0]; i++) {
    if (strcmp(group, guests[i].name)) continue;
    check_guest(&guests[i], cli_only, reference);
    if (cli_only) return 0;
    break;
  }
  for (size_t i = 0; argc == 4 && i < sizeof groups / sizeof groups[0]; i++) {
    if (strcmp(group, groups[i].name)) continue;
    groups[i].run();
    break;
  }
  if (!sessions) return 2;
  printf("%s passed (%u processes, %u replies)\n", group, sessions, replies);
  return 0;
}
