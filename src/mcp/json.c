/* Bounded JSON for newline-delimited MCP. Keys and values each cost one
   token. Only containers increase depth. No locale or numeric conversions. */
#include "mcp/json.h"

#include <string.h>

int mcp_equal(McpSpan span, const char *literal) {
  return span.len == strlen(literal) && (!span.len || !memcmp(span.data, literal, span.len));
}

int mcp_is(const McpValue *v, const char *literal) {
  return v && v->kind == MCP_STRING && mcp_equal(v->text, literal);
}

const McpValue *mcp_get(const McpValue *object, const char *key) {
  if (!object || object->kind != MCP_OBJECT) return NULL;
  for (const McpValue *v = object->child; v; v = v->next) {
    if (mcp_equal(v->key, key)) return v;
  }
  return NULL;
}

/* Return the width of one shortest-form Unicode scalar, or zero. */
static size_t scalar(const char *s, size_t left) {
  const unsigned char *u = (const unsigned char *)s;
  if (!left) return 0;
  if (u[0] < 0x80) return 1;
  if (u[0] < 0xc2 || u[0] > 0xf4) return 0;
  size_t n = u[0] < 0xe0 ? 2 : u[0] < 0xf0 ? 3 : 4;
  if (n > left) return 0;
  for (size_t i = 1; i < n; i++) {
    if ((u[i] & 0xc0) != 0x80) return 0;
  }
  if ((u[0] == 0xe0 && u[1] < 0xa0) || (u[0] == 0xed && u[1] >= 0xa0) ||
      (u[0] == 0xf0 && u[1] < 0x90) || (u[0] == 0xf4 && u[1] >= 0x90)) return 0;
  return n;
}

typedef struct {
  char *p, *end;
  McpDocument *doc;
  size_t used, tokens;
  int limit, duplicate;
} Reader;

static void space(Reader *r) {
  while (r->p < r->end && (*r->p == ' ' || *r->p == '\t')) r->p++;
}

static int take(Reader *r, char c) {
  if (r->p == r->end || *r->p != c) return 0;
  r->p++;
  return 1;
}

static int quad(Reader *r, unsigned *code) {
  unsigned v = 0;
  if (r->end - r->p < 4) return 0;
  for (int i = 0; i < 4; i++) {
    char c = *r->p++;
    v *= 16;
    if (c >= '0' && c <= '9') v += c - '0';
    else if (c >= 'A' && c <= 'F') v += c - 'A' + 10;
    else if (c >= 'a' && c <= 'f') v += c - 'a' + 10;
    else return 0;
  }
  *code = v;
  return 1;
}

static int escape(Reader *r, unsigned *c) {
  if (r->p == r->end) return 0;
  switch (*r->p++) {
    case '"': *c = '"'; break;
    case '\\': *c = '\\'; break;
    case '/': *c = '/'; break;
    case 'b': *c = '\b'; break;
    case 'f': *c = '\f'; break;
    case 'n': *c = '\n'; break;
    case 'r': *c = '\r'; break;
    case 't': *c = '\t'; break;
    case 'u':
      if (!quad(r, c) || (*c >= 0xdc00 && *c <= 0xdfff)) return 0;
      if (*c >= 0xd800 && *c <= 0xdbff) {
        unsigned low;
        if (!take(r, '\\') || !take(r, 'u') || !quad(r, &low) ||
            low < 0xdc00 || low > 0xdfff) return 0;
        *c = 0x10000 + (*c - 0xd800) * 1024 + low - 0xdc00;
      }
      break;
    default: return 0;
  }
  return 1;
}

/* Every escape consumes at least as many bytes as its UTF-8 expansion. */
static char *encode(char *dst, unsigned c) {
  if (c < 0x80) {
    *dst++ = (char)c;
    return dst;
  }
  if (c >= 0x10000) {
    *dst++ = (char)(0xf0 | (c >> 18));
    *dst++ = (char)(0x80 | ((c >> 12) & 63));
  } else if (c >= 0x800) {
    *dst++ = (char)(0xe0 | (c >> 12));
  } else {
    *dst++ = (char)(0xc0 | (c >> 6));
  }
  if (c >= 0x800) *dst++ = (char)(0x80 | ((c >> 6) & 63));
  *dst++ = (char)(0x80 | (c & 63));
  return dst;
}

static int string(Reader *r, McpSpan *out) {
  if (!take(r, '"')) return 0;
  char *start = r->p, *dst = start;
  while (r->p < r->end) {
    if (take(r, '"')) {
      out->data = start;
      out->len = (size_t)(dst - start);
      return 1;
    }
    if (take(r, '\\')) {
      unsigned c;
      if (!escape(r, &c)) return 0;
      dst = encode(dst, c);
    } else {
      if ((unsigned char)*r->p < 32) return 0;
      size_t n = scalar(r->p, (size_t)(r->end - r->p));
      if (!n) return 0;
      if (dst != r->p) memmove(dst, r->p, n);
      r->p += n;
      dst += n;
    }
  }
  return 0;
}

static int digits(Reader *r) {
  char *start = r->p;
  while (r->p < r->end && *r->p >= '0' && *r->p <= '9') r->p++;
  return r->p != start;
}

static int number(Reader *r, McpValue *v) {
  v->kind = MCP_INTEGER;
  v->text.data = r->p;
  take(r, '-');
  if (!take(r, '0') && !digits(r)) return 0;
  if (take(r, '.')) {
    v->kind = MCP_NUMBER;
    if (!digits(r)) return 0;
  }
  if (take(r, 'e') || take(r, 'E')) {
    v->kind = MCP_NUMBER;
    if (!take(r, '+')) take(r, '-');
    if (!digits(r)) return 0;
  }
  v->text.len = (size_t)(r->p - v->text.data);
  return 1;
}

static int keyword(Reader *r, const char *word) {
  size_t n = strlen(word);
  if (n > (size_t)(r->end - r->p) || memcmp(r->p, word, n)) return 0;
  r->p += n;
  return 1;
}

static int token(Reader *r) {
  if (r->tokens < MCP_TOKENS) {
    r->tokens++;
    return 1;
  }
  r->limit = 1;
  return 0;
}

static McpValue *value(Reader *r, unsigned depth);

static int collection(Reader *r, McpValue *v, unsigned depth) {
  if (depth >= MCP_DEPTH) {
    r->limit = 1;
    return 0;
  }
  int object = *r->p++ == '{';
  char close = object ? '}' : ']';
  v->kind = object ? MCP_OBJECT : MCP_ARRAY;
  McpValue **tail = &v->child;
  unsigned members = 0;
  space(r);
  if (take(r, close)) return 1;
  for (;;) {
    McpSpan key = {NULL, 0};
    if (object) {
      if (!token(r) || !string(r, &key)) return 0;
      if (key.len > MCP_KEY_MAX || ++members > MCP_MEMBERS) {
        r->limit = 1;
        return 0;
      }
      for (const McpValue *p = v->child; p; p = p->next) {
        if (p->key.len == key.len && !memcmp(p->key.data, key.data, key.len)) {
          r->duplicate = 1; /* Finish parsing to locate an unambiguous request ID. */
          break;
        }
      }
      space(r);
      if (!take(r, ':')) return 0;
    }
    McpValue *item = value(r, depth + 1);
    if (!item) return 0;
    item->key = key;
    *tail = item;
    tail = &item->next;
    space(r);
    if (take(r, close)) return 1;
    if (!take(r, ',')) return 0;
    space(r);
  }
}

static McpValue *value(Reader *r, unsigned depth) {
  space(r);
  if (r->p == r->end || !token(r)) return NULL;
  McpValue *v = &r->doc->nodes[r->used++];
  memset(v, 0, sizeof *v);
  switch (*r->p) {
    case '[':
    case '{': return collection(r, v, depth) ? v : NULL;
    case '"': v->kind = MCP_STRING; return string(r, &v->text) ? v : NULL;
    case 't': v->kind = MCP_TRUE; return keyword(r, "true") ? v : NULL;
    case 'f': v->kind = MCP_FALSE; return keyword(r, "false") ? v : NULL;
    case 'n': v->kind = MCP_NULL; return keyword(r, "null") ? v : NULL;
    default: return number(r, v) ? v : NULL;
  }
}

McpParse mcp_parse(McpDocument *doc, char *line, size_t len) {
  if (len > MCP_LINE_MAX) return MCP_LIMIT;
  Reader r = {line, line + len, doc, 0, 0, 0, 0};
  if (!value(&r, 0)) return r.limit ? MCP_LIMIT : MCP_MALFORMED;
  space(&r);
  if (r.p != r.end) return MCP_MALFORMED;
  return r.duplicate ? MCP_DUPLICATE : MCP_PARSED;
}

void mcp_append(McpWriter *w, McpSpan bytes) {
  if (w->failed || bytes.len > w->cap - w->len) {
    w->failed = 1;
    return;
  }
  if (bytes.len) memcpy(w->data + w->len, bytes.data, bytes.len);
  w->len += bytes.len;
}

void mcp_put(McpWriter *w, const char *literal) {
  McpSpan span = {literal, strlen(literal)};
  mcp_append(w, span);
}

void mcp_quote(McpWriter *w, McpSpan text) {
  static const char hex[] = "0123456789abcdef";
  mcp_put(w, "\"");
  size_t start = 0, i = 0;
  while (i < text.len && !w->failed) {
    unsigned char c = (unsigned char)text.data[i];
    if (c >= 32 && c != '"' && c != '\\') {
      size_t width = scalar(text.data + i, text.len - i);
      if (!width) {
        w->failed = 1;
        return;
      }
      i += width;
      continue;
    }
    mcp_append(w, (McpSpan){text.data + start, i - start});
    switch (c) {
      case '"': mcp_put(w, "\\\""); break;
      case '\\': mcp_put(w, "\\\\"); break;
      case '\b': mcp_put(w, "\\b"); break;
      case '\f': mcp_put(w, "\\f"); break;
      case '\n': mcp_put(w, "\\n"); break;
      case '\r': mcp_put(w, "\\r"); break;
      case '\t': mcp_put(w, "\\t"); break;
      default: {
        char escape[6] = {'\\', 'u', '0', '0', hex[c >> 4], hex[c & 15]};
        mcp_append(w, (McpSpan){escape, sizeof escape});
      }
    }
    start = ++i;
  }
  if (start < i) mcp_append(w, (McpSpan){text.data + start, i - start});
  mcp_put(w, "\"");
}

void mcp_string(McpWriter *w, const char *text) {
  mcp_quote(w, (McpSpan){text, strlen(text)});
}
