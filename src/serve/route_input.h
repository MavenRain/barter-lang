/* Helpers for a validated HTTP frame. HTTP permits layout CR and LF,
   while the shared stdio decoder operates on one line. Preserve offsets
   for the native payment copy, including escaped member names. */
static int route_copy(char *dst, McpSpan body) {
  int quoted = 0, escaped = 0;
  for (size_t i = 0; i < body.len; ++i) {
    char c = body.data[i];
    if (c == '\r' || c == '\n') {
      if (quoted) return 0;
      c = ' ';
    }
    dst[i] = c;
    if (escaped) escaped = 0;
    else if (quoted && c == '\\') escaped = 1;
    else if (c == '"') quoted = !quoted;
  }
  return 1;
}

static int route_space(char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/* The first parse established a unique key, an object value and valid
   delimiters. Locate that precise original value without serializing it. */
static int native_object(McpSpan body, const char *copy, const McpValue *v,
                         McpSpan *original) {
  size_t at, start, depth = 0;
  int quoted = 0;
  if (v->kind != MCP_OBJECT || !v->key.data) return 0;
  at = (size_t)(v->key.data-copy);
  if (!at || at >= body.len || body.data[at-1] != '"') return 0;
  while (at < body.len && body.data[at] != '"') {
    if (body.data[at++] == '\\') ++at;
  }
  if (at >= body.len) return 0;
  ++at;
  while (at < body.len && route_space(body.data[at])) ++at;
  if (at >= body.len || body.data[at++] != ':') return 0;
  while (at < body.len && route_space(body.data[at])) ++at;
  if (at >= body.len || body.data[at] != '{') return 0;
  start = at;
  while (at < body.len && at-start < INVOICE_CAP) {
    char c = body.data[at++];
    if (quoted && c == '\\') ++at;
    else if (c == '"') quoted = !quoted;
    else if (!quoted && c == '{') ++depth;
    else if (!quoted && c == '}' && --depth == 0) {
      *original = (McpSpan){body.data+start,at-start};
      return 1;
    }
  }
  return 0;
}

static int name_header(McpSpan header, const McpValue *name) {
  static const char marker[] = "=?base64?";
  char decoded[SERVE_FIELD_BYTES];
  size_t prefix = sizeof marker-1;
  if (!name || name->kind != MCP_STRING || !header.data) return 0;
  if (header.len >= prefix && !memcmp(header.data,marker,prefix)) {
    McpSpan data;
    if (header.len <= prefix+2 || memcmp(header.data+header.len-2,"?=",2)) return 0;
    data = (McpSpan){header.data+prefix,header.len-prefix-2};
    if (!serve_field_decode(data,decoded,sizeof decoded,&header)) return 0;
  }
  return payment_same(header,name->text);
}

static int route_payment(McpSpan raw, uint64_t now, ServeMessage *out) {
  switch (serve_selection(raw,now,&out->payment)) {
    case SELECTION_READY: out->authorization = AUTH_PRESENT; return 1;
    case SELECTION_OUTSIDE_WINDOW: out->authorization = AUTH_EXPIRED; return 1;
    case SELECTION_INVALID: return 0;
  }
  return 0;
}

static int direct_payment(const FrameRequest *frame, ServeMoment now, ServeMessage *out) {
  char bytes[SERVE_FIELD_BYTES];
  McpSpan raw;
  if (!frame->payment.data) return 1;
  return serve_field_decode(frame->payment,bytes,sizeof bytes,&raw) &&
         route_payment(raw,now.wall_seconds,out);
}

/* Validate the original argument object before placing it into a local
   call envelope. Omit only layout whitespace so the extra envelope cannot
   shrink the limit on a valid source. No caller text supplies a method. */
static size_t direct_rpc(char *dst, const char *name, McpSpan body) {
  McpWriter w = {dst,0,MCP_LINE_MAX,0};
  int quoted = 0, escaped = 0;
  mcp_put(&w,"{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"tools/call\","
             "\"params\":{\"name\":");
  mcp_string(&w,name);
  mcp_put(&w,",\"arguments\":");
  for (size_t i = 0; i < body.len; ++i) {
    char c = body.data[i];
    if (!quoted && route_space(c)) continue;
    if (w.len >= w.cap) return 0;
    w.data[w.len++] = c;
    if (escaped) escaped = 0;
    else if (quoted && c == '\\') escaped = 1;
    else if (c == '"') quoted = !quoted;
  }
  mcp_put(&w,"}}");
  return w.failed ? 0 : w.len;
}
