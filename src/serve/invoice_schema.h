/* Compare decoded object members independently of key order. Keep the
   array order and scalar types of the advertised schema exact. Recursion
   is bounded by the small, fixed local schema on the left. */
static const McpValue *member_span(const McpValue *object, McpSpan name) {
  const McpValue *v;
  for (v = object->child; v; v = v->next)
    if (payment_same(v->key, name)) return v;
  return NULL;
}

static int same_schema(const McpValue *want, const McpValue *got) {
  const McpValue *a, *b;
  if (!want || !got || want->kind != got->kind) return 0;
  switch (want->kind) {
    case MCP_STRING:
    case MCP_INTEGER:
    case MCP_NUMBER:
      return payment_same(want->text, got->text);
    case MCP_TRUE:
    case MCP_FALSE:
    case MCP_NULL:
      return 1;
    case MCP_OBJECT:
    case MCP_ARRAY:
      a = want->child;
      b = got->child;
      while (a && b) {
        const McpValue *match = want->kind == MCP_OBJECT ? member_span(got, a->key) : b;
        if (!same_schema(a, match)) return 0;
        a = a->next;
        b = b->next;
      }
      return !a && !b;
  }
  return 0;
}

static int extension_schema(const McpValue *echo) {
  McpDocument local;
  char data[sizeof price_schema];
  memcpy(data, price_schema, sizeof data);
  return mcp_parse(&local, data, sizeof data - 1) == MCP_PARSED &&
         same_schema(&local.nodes[0], echo);
}

static McpSpan payment_text(const McpValue *v) {
  return v && v->kind == MCP_STRING ? v->text : (McpSpan){0};
}

static int payment_integer(const McpValue *v, uint64_t *n) {
  return v && v->kind == MCP_INTEGER && payment_decimal(v->text, n);
}

static int quote_context(const McpValue *ext, ServeQuote *quote) {
  static const char *const keys[] = {"barter-price"};
  static const char *const body[] = {"info", "schema"};
  static const char *const fields[] = {"height", "cents", "tool"};
  static const McpTool tools[] = {
    MCP_CHECK, MCP_FMT, MCP_EXPLAIN, MCP_LIST_BASE, MCP_SHOW_LAW
  };
  const McpValue *details, *info, *tool;
  McpSpan height;
  size_t i;
  uint64_t head, cents;
  if (!payment_object(ext, NAMES(keys))) return 0;
  details = mcp_get(ext, "barter-price");
  if (!payment_object(details, NAMES(body)) ||
      !extension_schema(mcp_get(details, "schema"))) return 0;
  info = mcp_get(details, "info");
  if (!payment_object(info, NAMES(fields))) return 0;
  height = payment_text(mcp_get(info, "height"));
  if (!payment_decimal(height, &head) ||
      !payment_integer(mcp_get(info, "cents"), &cents) ||
      cents < 1 || cents > 20) return 0;
  tool = mcp_get(info, "tool");
  for (i = 0; i < sizeof tools / sizeof tools[0]; ++i) {
    if (mcp_is(tool, tool_label(tools[i]))) {
      quote->tool = tools[i];
      quote->cents = (unsigned)cents;
      memcpy(quote->height, height.data, height.len);
      quote->height[height.len] = 0;
      return 1;
    }
  }
  return 0;
}
