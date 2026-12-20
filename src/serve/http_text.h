/* Bounded HTTP byte views. Header syntax is deliberately ASCII. */
static int http_equal(McpSpan a, const char *literal) {
  size_t n = strlen(literal);
  return a.data && a.len == n && !memcmp(a.data, literal, n);
}

static unsigned http_lower(unsigned c) {
  return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
}

static int folded_equal(McpSpan a, McpSpan b) {
  size_t i;
  if (!a.data || !b.data || a.len != b.len) return 0;
  for (i = 0; i < a.len; ++i)
    if (http_lower((unsigned char)a.data[i]) != http_lower((unsigned char)b.data[i]))
      return 0;
  return 1;
}

static int header_is(McpSpan a, const char *s) {
  return folded_equal(a, (McpSpan){s, strlen(s)});
}

static int http_token(McpSpan s) {
  size_t i;
  if (!s.len) return 0;
  for (i = 0; i < s.len; ++i) {
    unsigned c = (unsigned char)s.data[i];
    if ((c >= '0' && c <= '9') || (http_lower(c) >= 'a' && http_lower(c) <= 'z'))
      continue;
    if (!c || !strchr("!#$%&'*+-.^_|~" "\x60", (int)c)) return 0;
  }
  return 1;
}

static int horizontal(char c) {
  return c == ' ' || c == '\t';
}

static McpSpan http_trim(McpSpan s) {
  while (s.len && horizontal(*s.data)) {
    ++s.data;
    --s.len;
  }
  while (s.len && horizontal(s.data[s.len-1])) --s.len;
  return s;
}

/* Absence of the separator leaves a null remainder, distinct from a
   trailing separator with a present, zero-length remainder. */
static McpSpan http_take(McpSpan *text, char delimiter) {
  McpSpan part = *text;
  const char *end = text->len ? memchr(text->data, delimiter, text->len) : NULL;
  if (!end) {
    *text = (McpSpan){0};
  } else {
    part.len = (size_t)(end - part.data);
    text->data = end + 1;
    text->len -= part.len + 1;
  }
  return part;
}

static int json_content(McpSpan s) {
  McpSpan type = http_trim(http_take(&s, ';')), name;
  if (!header_is(type, "application/json")) return 0;
  if (!s.data) return 1;
  name = http_trim(http_take(&s, '='));
  s = http_trim(s);
  return header_is(name, "charset") &&
         (header_is(s, "utf-8") || header_is(s, "\"utf-8\""));
}
