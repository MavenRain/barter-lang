/* The only negotiated state is the legacy handshake. A request with any
   modern protocol field must stand on its own, even after initialization. */
#include "mcp/rpc.h"

#include <stdio.h>
#include <string.h>

#define MODERN "2026-07-28"
#define LEGACY "2025-11-25"
#define VERSIONS "[\"" MODERN "\",\"" LEGACY "\"]"
#define NS "io.modelcontextprotocol/"
#define SERVER "{\"name\":\"barter-lang\",\"version\":\"0.1.0\"}"
#define CAPABILITIES "\"capabilities\":{\"tools\":{}}"
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define SOURCE_LIMIT ((size_t)1 << 20)

typedef struct {
  McpTool tool;
  const char *name;
  const char *argument;
  const char *description;
} Descriptor;

static const Descriptor tools[] = {
  {MCP_CHECK, "check", "source",
   "Check guest source and report progress and the first refusal. No execution or kit mode."},
  {MCP_FMT, "fmt", "source",
   "Format guest syntax without type checking or writing files."},
  {MCP_EXPLAIN, "explain", "code",
   "Look up a public compiler hint. Historical hints never permit kit mode or guest law declarations."},
  {MCP_LIST_BASE, "list-base", NULL,
   "List implemented guest types and operations with restrictions on their use."},
  {MCP_SHOW_LAW, "show-law", "name",
   "Look up an embedded law definition or a named plan obligation. No proof is rechecked."}
};

typedef struct {
  McpWriter wire;
  McpSpan id; /* NULL data means absent. Even the empty string has a span. */
  int string_id;
  int modern;
} Response;

static int is_kind(const McpValue *v, McpKind kind) {
  return v && v->kind == kind;
}

static void envelope(Response *res) {
  McpWriter *w = &res->wire;
  mcp_put(w, "{\"jsonrpc\":\"2.0\",");
  if (res->id.data) {
    mcp_put(w, "\"id\":");
    if (res->string_id) mcp_quote(w, res->id);
    else mcp_append(w, res->id);
    mcp_put(w, ",");
  }
}

static McpAction rpc_error(Response *res, int code, const char *message,
                           const McpValue *requested) {
  char number[16];
  int n = snprintf(number, sizeof number, "%d", code);
  if (n < 1 || (size_t)n >= sizeof number) return MCP_FATAL;
  McpWriter *w = &res->wire;
  envelope(res);
  mcp_put(w, "\"error\":{\"code\":");
  mcp_put(w, number);
  mcp_put(w, ",\"message\":");
  mcp_string(w, message);
  if (requested) {
    mcp_put(w, ",\"data\":{\"supported\":" VERSIONS ",\"requested\":");
    mcp_quote(w, requested->text);
    mcp_put(w, "}");
  }
  mcp_put(w, "}}\n");
  return MCP_SEND;
}

static McpAction invalid(Response *res, const char *message) {
  return rpc_error(res, -32602, message, NULL);
}

static void begin_result(Response *res) {
  envelope(res);
  mcp_put(&res->wire, "\"result\":{");
  if (res->modern) mcp_put(&res->wire, "\"resultType\":\"complete\",");
}

static McpAction end_result(Response *res) {
  if (res->modern) {
    mcp_put(&res->wire, ",\"_meta\":{\"" NS "serverInfo\":" SERVER "}");
  }
  mcp_put(&res->wire, "}}\n");
  return MCP_SEND;
}

static McpAction list_tools(Response *res) {
  McpWriter *w = &res->wire;
  begin_result(res);
  mcp_put(w, "\"tools\":[");
  for (size_t i = 0; i < COUNT(tools); i++) {
    const Descriptor *d = &tools[i];
    if (i) mcp_put(w, ",");
    mcp_put(w, "{\"name\":");
    mcp_string(w, d->name);
    mcp_put(w, ",\"description\":");
    mcp_string(w, d->description);
    mcp_put(w, ",\"inputSchema\":{\"$schema\":\"https://json-schema.org/draft/2020-12/schema\","
               "\"type\":\"object\",\"properties\":{");
    if (d->argument) {
      mcp_string(w, d->argument);
      mcp_put(w, ":{\"type\":\"string\"}");
    }
    mcp_put(w, "},\"required\":[");
    if (d->argument) mcp_string(w, d->argument);
    mcp_put(w, "],\"additionalProperties\":false}}");
  }
  mcp_put(w, "]");
  return end_result(res);
}

static int optional_string(const McpValue *v, const char *field) {
  const McpValue *member = mcp_get(v, field);
  return !member || member->kind == MCP_STRING;
}

static int valid_client(const McpValue *client) {
  if (!is_kind(mcp_get(client, "name"), MCP_STRING) ||
      !is_kind(mcp_get(client, "version"), MCP_STRING) ||
      !optional_string(client, "title") || !optional_string(client, "description") ||
      !optional_string(client, "websiteUrl")) return 0;
  const McpValue *icons = mcp_get(client, "icons");
  if (!icons) return 1;
  if (icons->kind != MCP_ARRAY) return 0;
  for (const McpValue *v = icons->child; v; v = v->next) {
    const McpValue *theme = mcp_get(v, "theme"), *sizes = mcp_get(v, "sizes");
    if (!is_kind(mcp_get(v, "src"), MCP_STRING) || !optional_string(v, "mimeType") ||
        (theme && !mcp_is(theme, "light") && !mcp_is(theme, "dark"))) return 0;
    if (sizes) {
      if (sizes->kind != MCP_ARRAY) return 0;
      for (const McpValue *size = sizes->child; size; size = size->next) {
        if (size->kind != MCP_STRING) return 0;
      }
    }
  }
  return 1;
}

static int valid_level(const McpValue *level) {
  static const char *const levels[] = {
    "debug", "info", "notice", "warning", "error", "critical", "alert", "emergency"
  };
  for (size_t i = 0; i < COUNT(levels); i++) {
    if (mcp_is(level, levels[i])) return 1;
  }
  return 0;
}

/* Names are ASCII by contract, without case folding or locale dependence. */
static int lookup_key(McpSpan s, int code) {
  if (!s.len || s.len > 128) return 0;
  for (size_t i = 0; i < s.len; i++) {
    char c = s.data[i];
    if ((c >= 'A' && c <= 'Z') || (!code && c >= 'a' && c <= 'z')) continue;
    if (!i || (c != '_' && !(c >= '0' && c <= '9'))) return 0;
  }
  return 1;
}

static McpAction tool_result(Response *res, int error, McpSpan object) {
  McpWriter *w = &res->wire;
  begin_result(res);
  mcp_put(w, error ? "\"isError\":true" : "\"isError\":false");
  mcp_put(w, ",\"structuredContent\":");
  mcp_append(w, object);
  mcp_put(w, ",\"content\":[{\"type\":\"text\",\"text\":");
  mcp_quote(w, object);
  mcp_put(w, "}]");
  return end_result(res);
}

static McpAction tool_error(Response *res, const char *kind, const char *message) {
  char data[256];
  McpWriter w = {data, 0, sizeof data, 0};
  mcp_put(&w, "{\"error\":{\"kind\":");
  mcp_string(&w, kind);
  mcp_put(&w, ",\"message\":");
  mcp_string(&w, message);
  mcp_put(&w, "}}");
  if (w.failed) return MCP_FATAL;
  return tool_result(res, 1, (McpSpan){data, w.len});
}

static McpAction invalid_arguments(Response *res) {
  return tool_error(res, "invalid_arguments", "Arguments must match the tool input schema");
}

/* One credit costs 250 ms. Keep fractions without accumulating past eight. */
static int admit(McpSession *s, int64_t now) {
  const unsigned cost = 250, full = 8 * cost;
  int64_t elapsed = now - s->last_ms;
  if (!s->last_ms || elapsed >= full - s->credit_ms) s->credit_ms = full;
  else s->credit_ms += (unsigned)elapsed;
  s->last_ms = now;
  if (s->credit_ms < cost) return 0;
  s->credit_ms -= cost;
  return 1;
}

static McpAction call_tool(Response *res, McpSession *s, McpScratch *scratch,
                           const McpValue *params, int64_t now) {
  const McpValue *name = mcp_get(params, "name");
  const McpValue *args = mcp_get(params, "arguments");
  const Descriptor *d = NULL;
  for (size_t i = 0; i < COUNT(tools); i++) {
    if (mcp_is(name, tools[i].name)) d = &tools[i];
  }
  if (!d || (args && args->kind != MCP_OBJECT)) return invalid(res, "Invalid params");
  if (!admit(s, now)) return tool_error(res, "rate_limit", "Too many tool calls");

  McpCall call = {d->tool, {NULL, 0}};
  const McpValue *field = args ? args->child : NULL;
  if (d->argument) {
    if (!is_kind(field, MCP_STRING) || field->next || !mcp_equal(field->key, d->argument))
      return invalid_arguments(res);
    call.input = field->text;
    if (d->tool == MCP_CHECK || d->tool == MCP_FMT) {
      if (call.input.len > SOURCE_LIMIT)
        return tool_error(res, "source_limit", "Source exceeds 1048576 UTF-8 bytes");
      if (memchr(call.input.data, 0, call.input.len)) return invalid_arguments(res);
    } else if (!lookup_key(call.input, d->tool == MCP_EXPLAIN)) {
      return invalid_arguments(res);
    }
  } else if (field) {
    return invalid_arguments(res);
  }

  McpPending *p = &s->pending;
  if (p->active) return tool_error(res, "busy", "A tool is already running");
  memcpy(p->id, res->id.data, res->id.len);
  p->len = res->id.len;
  p->string_id = res->string_id;
  p->modern = res->modern;
  p->active = 1;
  scratch->call = call;
  return MCP_START;
}

static int matches(const McpPending *p, McpSpan id, int string_id) {
  if (!p->active || !id.data || p->string_id != string_id) return 0;
  McpSpan active = {p->id, p->len};
  /* JSON integer spellings are unique except for signed zero. Never narrow
     a peer's integer or interpret a string ID as a C string. */
  if (!string_id && (mcp_equal(id, "0") || mcp_equal(id, "-0")))
    return mcp_equal(active, "0") || mcp_equal(active, "-0");
  return p->len == id.len && memcmp(p->id, id.data, id.len) == 0;
}

static int too_long(const McpValue *v) {
  return is_kind(v, MCP_STRING) && v->text.len > MCP_VERSION_MAX;
}

static McpAction route(Response *res, McpSession *s, McpScratch *scratch,
                       const McpValue *method, const McpValue *params, int64_t now) {
  const McpValue *meta = mcp_get(params, "_meta");
  const McpValue *version = mcp_get(meta, NS "protocolVersion");
  const McpValue *caps = mcp_get(meta, NS "clientCapabilities");
  const McpValue *client = mcp_get(meta, NS "clientInfo");
  const McpValue *level = mcp_get(meta, NS "logLevel");
  int discover = mcp_is(method, "server/discover");
  res->modern = discover || version || caps || client || level;
  int bad_params = (params && params->kind != MCP_OBJECT) || (meta && meta->kind != MCP_OBJECT);
  if (too_long(version) || too_long(mcp_get(client, "version"))) return MCP_OVER_LIMIT;
  if (!res->id.data) {
    if (!bad_params && !res->modern && s->legacy == MCP_WAITING &&
        mcp_is(method, "notifications/initialized")) s->legacy = MCP_READY;
    if (!bad_params && mcp_is(method, "notifications/cancelled")) {
      const McpValue *id = mcp_get(params, "requestId");
      const McpValue *reason = mcp_get(params, "reason");
      if (reason && reason->kind != MCP_STRING) return MCP_SILENT;
      if (res->modern && (!mcp_is(version, MODERN) || !is_kind(caps, MCP_OBJECT) ||
                          (client && !valid_client(client)) || (level && !valid_level(level))))
        return MCP_SILENT;
      if (is_kind(id, MCP_STRING) || is_kind(id, MCP_INTEGER)) {
        if (id->text.len > MCP_ID_MAX) return MCP_OVER_LIMIT;
        if (matches(&s->pending, id->text, id->kind == MCP_STRING)) return MCP_CANCEL;
      }
    }
    return MCP_SILENT;
  }
  if (bad_params) return invalid(res, "Invalid params");
  if (res->modern) {
    if (!is_kind(version, MCP_STRING) || !is_kind(caps, MCP_OBJECT) ||
        (client && !valid_client(client)) || (level && !valid_level(level)))
      return invalid(res, "Invalid params");
    if (mcp_is(version, LEGACY)) return invalid(res, "Use initialize for " LEGACY);
    if (!mcp_is(version, MODERN))
      return rpc_error(res, -32022, "Unsupported protocol version", version);
    if (discover) {
      begin_result(res);
      mcp_put(&res->wire, "\"supportedVersions\":" VERSIONS "," CAPABILITIES);
      return end_result(res);
    }
  } else if (mcp_is(method, "initialize")) {
    version = mcp_get(params, "protocolVersion");
    client = mcp_get(params, "clientInfo");
    if (too_long(version) || too_long(mcp_get(client, "version"))) return MCP_OVER_LIMIT;
    if (s->legacy != MCP_FRESH) return invalid(res, "Already initialized");
    if (!is_kind(version, MCP_STRING) || !is_kind(mcp_get(params, "capabilities"), MCP_OBJECT) ||
        !valid_client(client)) return invalid(res, "Invalid params");
    begin_result(res);
    mcp_put(&res->wire, "\"protocolVersion\":\"" LEGACY "\"," CAPABILITIES ",\"serverInfo\":" SERVER);
    s->legacy = MCP_WAITING;
    return end_result(res);
  } else if (mcp_is(method, "ping")) {
    begin_result(res);
    return end_result(res);
  }

  int list = mcp_is(method, "tools/list");
  if (!list && !mcp_is(method, "tools/call"))
    return rpc_error(res, -32601, "Method not found", NULL);
  if (!res->modern && s->legacy != MCP_READY)
    return invalid(res, "Send initialize then notifications/initialized");
  if (list) return mcp_get(params, "cursor") ? invalid(res, "Invalid params") : list_tools(res);
  return call_tool(res, s, scratch, params, now);
}

static McpAction request(Response *res, McpSession *s, McpScratch *scratch,
                         char *line, size_t len, int64_t now) {
  McpParse parsed = mcp_parse(&scratch->document, line, len);
  if (parsed == MCP_LIMIT) return MCP_OVER_LIMIT;
  if (parsed == MCP_MALFORMED) return rpc_error(res, -32700, "Parse error", NULL);
  const McpValue *root = &scratch->document.nodes[0];
  const McpValue *method = mcp_get(root, "method");
  const McpValue *rpc = mcp_get(root, "jsonrpc");
  int response = mcp_get(root, "result") || mcp_get(root, "error");
  unsigned ids = 0;
  if (root->kind == MCP_OBJECT) {
    for (const McpValue *v = root->child; v; v = v->next) {
      if (!mcp_equal(v->key, "id")) continue;
      ids++;
      if (v->kind == MCP_STRING || v->kind == MCP_INTEGER) {
        if (v->text.len > MCP_ID_MAX) return MCP_OVER_LIMIT;
        res->id = v->text;
        res->string_id = v->kind == MCP_STRING;
      }
    }
  }
  if (ids > 1) res->id.data = NULL;
  if (!method && response && mcp_is(rpc, "2.0")) return MCP_SILENT;
  if (matches(&s->pending, res->id, res->string_id)) return MCP_COLLISION;
  if (parsed == MCP_DUPLICATE || !mcp_is(rpc, "2.0") || !is_kind(method, MCP_STRING) ||
      response || (ids && !res->id.data)) return rpc_error(res, -32600, "Invalid Request", NULL);
  return route(res, s, scratch, method, mcp_get(root, "params"), now);
}

McpAction mcp_rpc(McpSession *s, McpScratch *scratch, char *line,
                  size_t len, int64_t now_ms, McpSpan *reply) {
  Response res = {{scratch->control, 0, sizeof scratch->control, 0}, {NULL, 0}, 0, 0};
  McpAction action = request(&res, s, scratch, line, len, now_ms);
  if (action == MCP_FATAL || res.wire.failed) {
    res.wire = (McpWriter){scratch->control, 0, sizeof scratch->control, 0};
    action = rpc_error(&res, -32603, "Internal error", NULL);
    if (res.wire.failed) return MCP_FATAL;
  }
  if (action == MCP_SEND) *reply = (McpSpan){res.wire.data, res.wire.len};
  return action;
}

McpAction mcp_complete(const McpPending *p, McpScratch *scratch,
                       McpOutcome outcome, size_t len, int expired, McpSpan *reply) {
  Response res = {{scratch->wire, 0, sizeof scratch->wire, 0},
                  {p->id, p->len}, p->string_id, p->modern};
  McpAction action = MCP_FATAL;
  char *data = scratch->object;
  if (expired) {
    action = tool_error(&res, "timeout", "Tool deadline exceeded");
  } else if ((outcome == MCP_SUCCESS || outcome == MCP_TOOL_ERROR) &&
             len >= 2 && len <= sizeof scratch->object && data[0] == '{' &&
             data[len - 1] == '}' && !memchr(data, '\n', len) && !memchr(data, '\r', len)) {
    /* Decode a copy. Keep the original object intact for both representations. */
    memcpy(scratch->wire, data, len);
    if (mcp_parse(&scratch->document, scratch->wire, len) == MCP_PARSED)
      action = tool_result(&res, outcome == MCP_TOOL_ERROR, (McpSpan){data, len});
  }
  if (action == MCP_FATAL || res.wire.failed) {
    res.wire = (McpWriter){scratch->fallback, 0, sizeof scratch->fallback, 0};
    action = rpc_error(&res, -32603, "Internal error", NULL);
    if (res.wire.failed) return MCP_FATAL;
  }
  if (action == MCP_SEND) *reply = (McpSpan){res.wire.data, res.wire.len};
  return action;
}
