/* S15 authoring walkthrough. Keep full-domain checks in separate phases.
   From the tree, run build/mcpskill build/langc followed by one of
     fences | references
     fmt CASE                        stdout is the canonical source
     cli CASE [CANON]                stdout is the CLI reference
     modern|legacy CASE REF [CANON]  REF must be from that same input
   CANON is the saved fmt output. Omit it to check the original fixture. */
#define _POSIX_C_SOURCE 200809L
#include "mcp-client.h"
#include "mcp/json.h"
#include "mcp/worker.h"

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define MAX_SOURCE 1024
#define MAX_CHECK 4096
/* Full-domain checking can outlast the short reference lookup timeout.
   Allow the server to report its own deadline plus one pipe read. */
static int first_byte_ms(const char *verb) {
  return !strcmp(verb, "check") ? MCP_WORK_MS + 2000 : 9000;
}

#define DIV_HINT "Use the operations of the domain on this word. Do not read its value."

typedef struct {
  const char *name;
  int parsed, typed, discharged, total;
  const char *code, *kernel, *def;
  int line, canonical_line, col;
} Example;

static const Example examples[] = {
  {"literal",  1,1,0,0, NULL, NULL, NULL, 0,0,0},
  {"read",     1,0,0,0, "REFUSE_DIV", "REFUSE_READ", "lotEmpty", 1,1,1},
  {"zero",     1,1,0,0, NULL, NULL, NULL, 0,0,0},
  {"scale",    1,1,0,0, NULL, NULL, NULL, 0,0,0},
  {"cross",    1,1,1,1, NULL, NULL, NULL, 0,0,0},
  {"boundary", 2,2,0,0, NULL, NULL, NULL, 0,0,0},
  {"prefix",   2,1,0,0, "REFUSE_DIV", "REFUSE_READ", "lotEmpty", 2,3,1},
  {"decimal",  0,0,0,0, "REFUSE_CKKS", NULL, NULL, 1,0,22},
  {"law",      1,0,0,0, "REFUSE_DATA", NULL, "lotReflexive", 1,1,1},
  {"open",     1,0,0,1, "REFUSE_OPEN", "REFUSE_LAW", "leakLot", 2,2,1}
};

static void fits(int n, size_t size) {
  REQUIRE(n >= 0 && (size_t)n < size);
}

static void read_file(const char *path, char *s, size_t cap) {
  fixture = path;
  FILE *f = fopen(path, "rb");
  if (!f) fail(__LINE__, "readable file", strerror(errno));
  size_t n = fread(s, 1, cap, f);
  REQUIRE(n && n < cap && feof(f) && !ferror(f) && !memchr(s, 0, n));
  REQUIRE(fclose(f) == 0 && s[n - 1] == '\n');
  s[n] = 0;
}

static void equal_bytes(const char *want, const char *got) {
  if (!strcmp(want, got)) return;
  size_t i = 0;
  while (want[i] == got[i]) i++;
  fprintf(stderr, "First difference at byte %zu\n", i);
  fail(__LINE__, want + i, got + i);
}

/* Only the five marked Barter blocks are programs. The marker names the
   file, so exchanging the two variants or dropping a final LF must fail. */
static void fences(void) {
  static const char *const names[] = {"literal", "read", "zero", "scale", "cross"};
  char md[32768], path[96], mark[128], source[MAX_SOURCE], related[MAX_SOURCE];
  read_file("SKILL.md", md, sizeof md);
  const char front[] = "---\nname: barter-lang\ndescription: ";
  REQUIRE(!strncmp(md, front, sizeof front - 1));
  char *p = md + sizeof front - 1;
  REQUIRE(*p != '\n' && (p = strchr(p, '\n')) && !strncmp(p, "\n---\n", 5));
  for (size_t i = 0; i < COUNT(names); i++) {
    fits(snprintf(path, sizeof path, "test/skill/%s.lang", names[i]), sizeof path);
    read_file(path, source, sizeof source);
    fits(snprintf(mark, sizeof mark, "\n<!-- %s -->\n```barter\n", path), sizeof mark);
    char *start = strstr(p, "\n<!-- test/skill/");
    REQUIRE(start && !strncmp(start, mark, strlen(mark)));
    start += strlen(mark);
    REQUIRE(strstr(p, "\n```barter\n") == start - strlen("\n```barter\n"));
    char *end = strstr(start, "\n```\n");
    REQUIRE(end);
    end[1] = 0;
    equal_bytes(source, start);
    p = end + 4;
    if (!strcmp(names[i], "zero")) {
      read_file("test/skill/boundary.lang", related, sizeof related);
      REQUIRE(!strncmp(related, source, strlen(source)));
    } else if (!strcmp(names[i], "read")) {
      read_file("test/skill/prefix.lang", related, sizeof related);
      equal_bytes(source, strchr(related, '\n') + 1);
    }
  }
  fixture = "SKILL.md";
  REQUIRE(!strstr(p, "\n<!-- test/skill/") && !strstr(p, "\n```barter\n"));
  puts("five marked fences match, including final LF and both grade 2 variants");
}

static McpDocument doc;
static int modern;
static unsigned serial;

static void begin(int profile, const char *name) {
  modern = profile;
  launch(name);
  quiet();
  if (!modern) {
    send_line(REQUEST("0","initialize",HELLO("2025-11-25")) "\n" INITIALIZED);
    EXPECT(OK("0", OLD) "\n");
  }
}

/* Match the raw object to the decoded text, then independently check the
   complete framing and parse the text as JSON. Return the second parse. */
static const McpValue *call(const char *name, const char *args, int error,
                            const char *expected) {
  static char raw[131072], copy[sizeof raw];
  char request[4096], prefix[256];
  fits(snprintf(request, sizeof request, RPC "\"id\":%u," METHOD("tools/call")
       ",\"params\":{%s\"name\":\"%s\",\"arguments\":%s}}\n",
       ++serial, modern ? META "," : "", name, args), sizeof request);
  send_line(request);
  REQUIRE(ready(out_fd, POLLIN, first_byte_ms(name)));
  size_t n = 0;
  do {
    REQUIRE(n < sizeof raw - 1);
    ssize_t r = receive(out_fd, raw + n, sizeof raw - 1 - n);
    REQUIRE(r > 0);
    n += (size_t)r;
  } while (raw[n - 1] != '\n');
  REQUIRE(!memchr(raw, '\n', n - 1) && !memchr(raw, 0, n));
  raw[n] = 0;
  fits(snprintf(prefix, sizeof prefix, RPC "\"id\":%u,\"result\":{%s\"isError\":%s,"
                "\"structuredContent\":", serial, modern ? MODERN : "",
                error ? "true" : "false"), sizeof prefix);
  if (strncmp(raw, prefix, strlen(prefix))) fail(__LINE__, prefix, raw);
  memcpy(copy, raw, n);
  REQUIRE(mcp_parse(&doc, copy, n - 1) == MCP_PARSED);
  const McpValue *blocks = mcp_get(mcp_get(doc.nodes, "result"), "content");
  REQUIRE(blocks && blocks->kind == MCP_ARRAY && blocks->child && !blocks->child->next);
  const McpValue *s = mcp_get(blocks->child, "text");
  REQUIRE(s && s->kind == MCP_STRING);
  McpSpan text = s->text;
  const char *p = raw + strlen(prefix);
  REQUIRE(text.len <= n - strlen(prefix) && !memcmp(p, text.data, text.len));
  p += text.len;
  const char middle[] = ",\"content\":[{\"type\":\"text\",\"text\":\"";
  REQUIRE(!strncmp(p, middle, sizeof middle - 1));
  p += sizeof middle - 1;
  for (size_t i = 0; i < text.len; i++) {
    char c = text.data[i];
    REQUIRE((unsigned char)c >= 32);
    if (c == '"' || c == '\\') REQUIRE(*p++ == '\\');
    REQUIRE(*p++ == c);
  }
  equal_bytes(modern ? "\"}]" INFO "}}\n" : "\"}]}}\n", p);
  if (expected) {
    REQUIRE(fputs(raw, stdout) >= 0 && !fflush(stdout));
    if (!mcp_equal(text, expected)) fail(__LINE__, expected, raw + strlen(prefix));
  }
  REQUIRE(mcp_parse(&doc, (char *)text.data, text.len) == MCP_PARSED);
  REQUIRE(doc.nodes[0].kind == MCP_OBJECT);
  replies++;
  return doc.nodes;
}

static void field(const McpValue *obj, const char *key, const char *want) {
  const McpValue *v = mcp_get(obj, key);
  if (want ? !mcp_is(v, want) : !v || v->kind != MCP_NULL)
    fail(__LINE__, want ? want : "null", key);
}

static void number(const McpValue *obj, const char *key, int want) {
  char value[32];
  fits(snprintf(value, sizeof value, "%d", want), sizeof value);
  const McpValue *v = mcp_get(obj, key);
  if (!v || v->kind != MCP_INTEGER || !mcp_equal(v->text, value))
    fail(__LINE__, value, key);
}

static const McpValue *entry(const McpValue *list, const char *name) {
  REQUIRE(list && list->kind == MCP_ARRAY);
  const McpValue *match = NULL;
  for (const McpValue *p = list->child; p; p = p->next)
    if (mcp_is(mcp_get(p, "name"), name)) {
      REQUIRE(!match);
      match = p;
    }
  if (!match) fail(__LINE__, name, "missing entry");
  const McpValue *rules = mcp_get(match, "restrictions");
  REQUIRE(rules && rules->kind == MCP_ARRAY && rules->child);
  return match;
}

static void references(int profile) {
  begin(profile, "REFUSE_DIV");
  const McpValue *v = call("explain", "{\"code\":\"REFUSE_DIV\"}", 0, NULL);
  field(v, "code", "REFUSE_DIV");
  field(v, "hint", DIV_HINT);
  fixture = "operations for lotEmpty and scaledLot";
  v = call("list-base", "{}", 0, NULL);
  const McpValue *ops = mcp_get(v, "operations");
  field(entry(mcp_get(v, "types"), "Amount"), "protectedRead", "REFUSE_DIV");
  field(entry(ops, "amLe"), "signature", "def amLe : Amount -> Amount -> Sum Unit Unit");
  field(entry(ops, "wLen"), "signature", "def wLen : Window -> Height");
  field(entry(ops, "amScale"), "signature", "def amScale : Height -> Amount -> Amount");
  const McpValue *law = mcp_get(entry(ops, "open"), "lawOnly");
  REQUIRE(law && law->kind == MCP_TRUE);
  fixture = "S2";
  v = call("show-law", "{\"name\":\"S2\"}", 0, NULL);
  field(v, "name", "S2");
  field(v, "kind", "obligation");
  field(v, "bucket", "DISCHARGED");
  REQUIRE(!mcp_get(v, "declaration"));
  const McpValue *links = mcp_get(v, "definitions");
  REQUIRE(links && links->kind == MCP_ARRAY && mcp_is(links->child, "openMap2"));
  REQUIRE(mcp_is(links->child->next, "s2Cross") && !links->child->next->next);
  fixture = "s2Cross";
  v = call("show-law", "{\"name\":\"s2Cross\"}", 0, NULL);
  field(v, "name", "s2Cross");
  field(v, "kind", "definition");
  field(v, "group", "swap");
  number(v, "line", 1924);
  REQUIRE(!mcp_get(v, "bucket"));
  /* Compare the entire theorem type, including the dependent binders. */
  const McpValue *d = mcp_get(v, "declaration");
  char example[MAX_SOURCE];
  read_file("test/skill/cross.lang", example, sizeof example);
  const char *head = "law def s2Cross", *type = strchr(example, ':');
  const char *body = type ? strstr(type, " :=\n") : NULL;
  REQUIRE(body && !strcmp(body, " :=\n  s2Cross\n"));
  size_t len = (size_t)(body + 3 - type);
  REQUIRE(d && d->kind == MCP_STRING && d->text.len > strlen(head) + 1 + len);
  REQUIRE(!memcmp(d->text.data, head, strlen(head)) && d->text.data[strlen(head)] == ' ');
  REQUIRE(!memcmp(d->text.data + strlen(head) + 1, type, len));
  finish(0, NULL);
}

static void cli(char *command, char *flag, char *path, int status, const char *reason,
                char *out, size_t cap) {
  start(path, command, flag ? flag : path, flag ? path : NULL);
  REQUIRE(ready(out_fd, POLLIN, first_byte_ms(command)));
  size_t n = 0;
  for (;;) {
    REQUIRE(n < cap - 1);
    ssize_t r = receive(out_fd, out + n, cap - n - 1);
    if (!r) break;
    n += (size_t)r;
  }
  REQUIRE(!memchr(out, 0, n));
  out[n] = 0;
  if (reason) {
    for (const char *p = reason; *p; p++) {
      char byte;
      REQUIRE(receive(err_fd, &byte, 1) == 1 && byte == *p);
    }
  }
  finish(status, NULL);
}

static const McpValue *source_call(const char *tool, const char *source,
                                   int error, const char *expected) {
  char args[3072];
  McpWriter w = {args, 0, sizeof args - 1, 0};
  mcp_put(&w, "{\"source\":");
  mcp_string(&w, source);
  mcp_put(&w, "}");
  REQUIRE(!w.failed);
  args[w.len] = 0;
  return call(tool, args, error, expected);
}

static void check_format(const char *source, const char *canon, int line) {
  const McpValue *v = source_call("fmt", source, 0, NULL);
  field(v, "text", canon);
  const McpValue *changed = mcp_get(v, "changed");
  REQUIRE(changed && changed->kind == (line ? MCP_TRUE : MCP_FALSE));
  if (line) number(v, "firstDifferenceLine", line);
  else field(v, "firstDifferenceLine", NULL);
}

static void formatting(const Example *e, char *path, const char *source) {
  char canon[MAX_SOURCE], message[256], silent[64];
  cli("fmt", NULL, path, 0, NULL, canon, sizeof canon);
  REQUIRE(canon[0] && canon[strlen(canon) - 1] == '\n');
  int line = 1;
  size_t i = 0;
  while (source[i] && source[i] == canon[i]) {
    if (source[i++] == '\n') line++;
  }
  if (source[i] == canon[i]) line = 0;
  if (!strcmp(e->name, "literal")) {
    REQUIRE(line == 1);
    equal_bytes("def lot : Amount := amSucc amZero\n", canon);
  }
  fits(snprintf(message, sizeof message, "%s:%d: not canonical\n", path, line), sizeof message);
  cli("fmt", "--check", path, !!line, line ? message : NULL, silent, sizeof silent);
  REQUIRE(!silent[0]);
  for (int profile = 0; profile <= 1; profile++) {
    begin(profile, path);
    check_format(source, canon, line);
    check_format(canon, canon, 0);
    finish(0, NULL);
  }
  REQUIRE(fputs(canon, stdout) >= 0 && !fflush(stdout));
}

static void progress(const McpValue *object, const Example *e, const char *path,
                     int canonical) {
  const McpValue *p = mcp_get(object, "progress");
  number(p, "parsed", e->parsed);
  number(p, "typed", e->typed);
  number(p, "laws_discharged", e->discharged);
  number(p, "laws_total", e->total);
  const McpValue *ds = mcp_get(object, "diagnostics");
  REQUIRE(ds && ds->kind == MCP_ARRAY);
  if (!e->code) {
    REQUIRE(!ds->child);
    return;
  }
  const McpValue *d = ds->child;
  REQUIRE(d && !d->next);
  field(d, "file", path);
  field(d, "code", e->code);
  field(d, "kernel", e->kernel);
  field(d, "def", e->def);
  number(d, "line", canonical ? e->canonical_line : e->line);
  number(d, "col", e->col);
  const McpValue *message = mcp_get(d, "message");
  REQUIRE(message && message->kind == MCP_STRING && message->text.len);
  if (!strcmp(e->code, "REFUSE_DIV")) field(d, "hint", DIV_HINT);
}

static void check(const Example *e, char *path, const char *source, char *ref,
                  int canonical) {
  char out[MAX_CHECK], copy[MAX_CHECK], expected[MAX_CHECK];
  if (ref) read_file(ref, out, sizeof out);
  else {
    if (canonical) {
      char silent[64], twice[MAX_SOURCE];
      cli("fmt", "--check", path, 0, NULL, silent, sizeof silent);
      REQUIRE(!silent[0]);
      cli("fmt", NULL, path, 0, NULL, twice, sizeof twice);
      equal_bytes(source, twice);
    }
    cli("check", "--json", path, !!e->code, NULL, out, sizeof out);
    REQUIRE(fputs(out, stdout) >= 0 && !fflush(stdout));
  }
  char *lf = strchr(out, '\n');
  REQUIRE(lf && !lf[1]);
  *lf = 0;
  strcpy(copy, out);
  REQUIRE(mcp_parse(&doc, copy, strlen(copy)) == MCP_PARSED);
  progress(doc.nodes, e, path, canonical);
  if (!ref) return;

  /* Only the filename can differ. Do not replace matches inside a message. */
  if (e->code) {
    char tag[256];
    fits(snprintf(tag, sizeof tag, "\"file\":\"%s\"", path), sizeof tag);
    const char *file = strstr(out, tag);
    REQUIRE(file && !strstr(file + 1, tag));
    fits(snprintf(expected, sizeof expected, "%.*s\"file\":\"snippet.lang\"%s",
                  (int)(file - out), out, file + strlen(tag)), sizeof expected);
  } else strcpy(expected, out);
  begin(!strcmp(group, "modern"), path);
  const McpValue *v = source_call("check", source, !!e->code, expected);
  progress(v, e, "snippet.lang", canonical);
  if (!e->parsed) {
    char *tail = strstr(expected, ",\"progress\":");
    REQUIRE(tail);
    strcpy(tail, "}");
    v = source_call("fmt", source, 1, expected);
    REQUIRE(!mcp_get(v, "progress") && !mcp_get(v, "text"));
  }
  finish(0, NULL);
}

int main(int argc, char **argv) {
  if (argc < 3 || signal(SIGPIPE, SIG_IGN) == SIG_ERR) return 2;
  server = argv[1];
  group = fixture = argv[2];
  if (argc == 3 && !strcmp(group, "fences")) {
    fences();
    return 0;
  }
  if (argc == 3 && !strcmp(group, "references")) {
    references(1);
    references(0);
    printf("references passed (%u processes, %u replies)\n", sessions, replies);
    return 0;
  }

  int fmt = !strcmp(group, "fmt");
  int rpc = !strcmp(group, "modern") || !strcmp(group, "legacy");
  if (!fmt && !rpc && strcmp(group, "cli")) return 2;
  int canonical = argc == 5 + rpc;
  if (argc != 4 + rpc && (!canonical || fmt)) return 2;
  for (size_t i = 0; i < COUNT(examples); i++) {
    const Example *e = &examples[i];
    if (strcmp(e->name, argv[3])) continue;
    if (!e->parsed && (fmt || canonical)) return 2;
    char original[96], source[MAX_SOURCE];
    fits(snprintf(original, sizeof original, "test/skill/%s.lang", e->name), sizeof original);
    char *path = canonical ? argv[argc - 1] : original;
    read_file(path, source, sizeof source);
    if (canonical) {
      char formatted[MAX_SOURCE];
      cli("fmt", NULL, original, 0, NULL, formatted, sizeof formatted);
      equal_bytes(formatted, source);
    }
    if (fmt) formatting(e, path, source);
    else check(e, path, source, rpc ? argv[4] : NULL, canonical);
    return 0;
  }
  return 2;
}
