#include "serve/field.h"

static const char alphabet[] =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static unsigned digit(unsigned char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  return c == '+' ? 62 : c == '/' ? 63 : 64;
}

int serve_field_decode(McpSpan encoded, char *dst, size_t cap, McpSpan *out) {
  size_t i, end, n, used = 0;
  unsigned bits = 0, width = 0, padding;
  const unsigned char *p = (const unsigned char *)encoded.data;
  if (!out) return 0;
  *out = (McpSpan){0};
  if (!p || !dst || !encoded.len || encoded.len > SERVE_FIELD_WIRE ||
      encoded.len % 4) return 0;
  padding = (p[encoded.len - 1] == '=') + (p[encoded.len - 2] == '=');
  end = encoded.len - padding;
  n = 3 * (encoded.len / 4) - padding;
  if (n > cap) return 0;
  for (i = 0; i < end; ++i)
    if (digit(p[i]) == 64) return 0;
  if ((padding == 2 && (digit(p[end - 1]) & 15)) ||
      (padding == 1 && (digit(p[end - 1]) & 3))) return 0;
  for (i = 0; i < end; ++i) {
    bits = (bits << 6) | digit(p[i]);
    width += 6;
    if (width >= 8) {
      width -= 8;
      ((unsigned char *)dst)[used++] = (unsigned char)(bits >> width);
    }
  }
  *out = (McpSpan){dst, used};
  return 1;
}

int serve_field_encode(McpSpan binary, char *dst, size_t cap, McpSpan *out) {
  size_t i, used = 0;
  const unsigned char *p = (const unsigned char *)binary.data;
  if (!out) return 0;
  *out = (McpSpan){0};
  if (!dst || !p || !binary.len || binary.len > SERVE_FIELD_BYTES ||
      4 * ((binary.len + 2) / 3) > cap) return 0;
  for (i = 0; i < binary.len; i += 3) {
    size_t n = binary.len - i;
    unsigned block = (unsigned)p[i] << 16;
    if (n >= 2) block |= (unsigned)p[i + 1] << 8;
    if (n >= 3) block |= p[i + 2];
    dst[used++] = alphabet[block >> 18];
    dst[used++] = alphabet[(block >> 12) & 63];
    dst[used++] = n >= 2 ? alphabet[(block >> 6) & 63] : '=';
    dst[used++] = n >= 3 ? alphabet[block & 63] : '=';
  }
  *out = (McpSpan){dst, used};
  return 1;
}
