#ifndef BARTER_SERVE_PAYMENT_BYTES_H
#define BARTER_SERVE_PAYMENT_BYTES_H
#include "serve/contracts.h"
#include <string.h>

/* HTTP JSON can span lines. Adapt the private copy to the line reader,
   preserving quoted bytes and the length of every token. */
static inline int payment_parse(McpDocument *doc, char *copy, McpSpan body) {
  size_t i;
  int quoted = 0, escaped = 0;
  for (i = 0; i < body.len; ++i) {
    char ch = body.data[i];
    if (ch == '\r' || ch == '\n') {
      if (quoted) return 0;
      ch = ' ';
    }
    copy[i] = ch;
    if (escaped) escaped = 0;
    else if (ch == '"') quoted = !quoted;
    else if (quoted && ch == '\\') escaped = 1;
  }
  return mcp_parse(doc, copy, body.len) == MCP_PARSED;
}

static inline int payment_same(McpSpan a, McpSpan b) {
  return a.data && b.data && a.len == b.len && !memcmp(a.data, b.data, a.len);
}

static inline int payment_decimal(McpSpan text, uint64_t *result) {
  uint64_t value = 0;
  size_t i;
  if (!text.data || !text.len || text.len > 20 ||
      (text.len > 1 && text.data[0] == '0')) return 0;
  for (i = 0; i < text.len; ++i) {
    unsigned d = (unsigned char)text.data[i] - (unsigned)'0';
    if (d > 9 || value > (UINT64_MAX - d) / 10) return 0;
    value = value * 10 + d;
  }
  *result = value;
  return 1;
}

static inline unsigned payment_digit(unsigned char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return 16;
}

static inline int payment_hex(const McpValue *v, unsigned char *out, size_t n) {
  size_t i;
  if (!v || v->kind != MCP_STRING || v->text.len != 2 + n * 2 ||
      memcmp(v->text.data, "0x", 2)) return 0;
  for (i = 0; i < n; ++i) {
    unsigned hi = payment_digit((unsigned char)v->text.data[2 + 2 * i]);
    unsigned lo = payment_digit((unsigned char)v->text.data[3 + 2 * i]);
    if (hi > 15 || lo > 15) return 0;
    if (out) out[i] = (unsigned char)(hi * 16 + lo);
  }
  return 1;
}

static inline void payment_put_hex(McpWriter *out, const unsigned char *data,
                                   size_t n) {
  static const char hex[] = "0123456789abcdef";
  size_t i;
  mcp_put(out, "\"0x");
  for (i = 0; i < n; ++i) {
    char pair[2] = {hex[data[i] >> 4], hex[data[i] & 15]};
    mcp_append(out, (McpSpan){pair, 2});
  }
  mcp_put(out, "\"");
}

static inline int payment_object(const McpValue *object,
                                 const char *const *fields, size_t count) {
  const McpValue *v;
  if (!object || object->kind != MCP_OBJECT) return 0;
  for (v = object->child; v; v = v->next) {
    size_t i;
    for (i = 0; i < count && !mcp_equal(v->key, fields[i]); ++i) {}
    if (i == count) return 0;
  }
  return 1;
}
#endif
