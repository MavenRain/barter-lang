/* No implementation headers, codec library or payment parser. */
#include "field.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VERIFY(ok) do { if (!(ok)) { \
  fprintf(stderr, "field assertion %d at call %u\n", __LINE__, calls); exit(1); \
} } while (0)
#define VIEW(s) (McpSpan){(s), sizeof(s)-1}
#define NELEMS(a) (sizeof(a) / sizeof((a)[0]))
enum { BINARY = 12288, ENCODED = 16384, GUARD = 9 };
typedef int (*Transform)(McpSpan, char *, size_t, McpSpan *);
static const char alphabet[] =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static unsigned calls, pairs, invalid, pad_aliases;
static const McpSpan none = {NULL, 0};

static void exercise(Transform action, McpSpan src, size_t cap, McpSpan want) {
  static char object[ENCODED + 4 + 2 * GUARD], blank[sizeof object];
  McpSpan result = {"must replace", 12};
  int ok;
  char *dst = object + GUARD;
  VERIFY(cap <= sizeof object - 2 * GUARD);
  memset(object, 0x5a, sizeof object);
  memset(blank, 0x5a, sizeof blank);
  ++calls;
  ok = action(src, dst, cap, &result);
  VERIFY(ok == (want.data != NULL));
  if (ok) {
    VERIFY(result.data == dst && result.len == want.len && result.len <= cap);
    VERIFY(!memcmp(dst, want.data, want.len));
    memcpy(blank + GUARD, want.data, want.len);
  } else {
    VERIFY(!result.data && !result.len);
    ++invalid;
  }
  VERIFY(!memcmp(blank, object, sizeof object));
}

static void pair(McpSpan plain, McpSpan text) {
  VERIFY(plain.len && text.len && text.len <= ENCODED && plain.len <= BINARY);
  exercise(serve_field_encode, plain, text.len - 1, none);
  exercise(serve_field_encode, plain, text.len, text);
  exercise(serve_field_encode, plain, text.len + 1, text);
  exercise(serve_field_decode, text, plain.len - 1, none);
  exercise(serve_field_decode, text, plain.len, plain);
  exercise(serve_field_decode, text, plain.len + 1, plain);
  ++pairs;
}

static void refuse(McpSpan text) {
  exercise(serve_field_decode, text, BINARY + 1, none);
}

static void examples(void) {
  pair(VIEW("f"), VIEW("Zg=="));
  pair(VIEW("fo"), VIEW("Zm8="));
  pair(VIEW("foo"), VIEW("Zm9v"));
  pair(VIEW("foob"), VIEW("Zm9vYg=="));
  pair(VIEW("fooba"), VIEW("Zm9vYmE="));
  pair(VIEW("foobar"), VIEW("Zm9vYmFy"));
  pair(VIEW("\xfb\xff\xff"), VIEW("+///"));
  pair(VIEW("\x00\x00\x00"), VIEW("AAAA"));
  pair(VIEW("\xff\x00\xff\x00"), VIEW("/wD/AA=="));
  static const char *const bad[] = {
    "", "A", "AA", "AAA", "=", "==", "===", "====", "====AAAA",
    "AAAA=", "AAAA====", "AA=A", "A=AA", "=AAA", "A===",
    "Zg", "Zg=", "Zg==Zg==", "Zm8", "Zm8=Zm8=", "Zm9v====",
    "AA==AAAA", "AAA=AAAA", "Zm9vZg=A", "Zm9vZh==", "Zm9vZm9=",
    "-___", "A_AA", "Zg==\r\n", " Zg=", "Zg= ", "Zg\t=", "=?base64?Zg==?="
  };
  for (size_t i = 0; i < NELEMS(bad); ++i)
    refuse((McpSpan){bad[i], strlen(bad[i])});
  refuse(VIEW("Zm9v\0AAA"));
  refuse(VIEW("Zm9vAA\x80="));
  refuse(none);
  exercise(serve_field_encode, none, ENCODED, none);
  exercise(serve_field_encode, VIEW(""), ENCODED, none);
}

static void final_bytes(void) {
  for (unsigned i = 0; i < 256; ++i) {
    unsigned char one[] = {(unsigned char)i};
    unsigned char two[] = {0xff, (unsigned char)i};
    char single[] = {alphabet[i / 4], alphabet[(i % 4) * 16], '=', '='};
    char dual[] = {'/', alphabet[48 + i / 16], alphabet[(i % 16) * 4], '='};
    pair((McpSpan){(const char *)one, 1}, (McpSpan){single, 4});
    pair((McpSpan){(const char *)two, 2}, (McpSpan){dual, 4});
    for (unsigned j = 1; j < 16; ++j) {
      single[1] = alphabet[(i % 4) * 16 + j];
      refuse((McpSpan){single, 4});
      ++pad_aliases;
    }
    for (unsigned j = 1; j < 4; ++j) {
      dual[2] = alphabet[(i % 16) * 4 + j];
      refuse((McpSpan){dual, 4});
      ++pad_aliases;
    }
  }
  for (unsigned i = 0; i < 256; ++i) {
    if (i == '=' || memchr(alphabet, (int)i, 64)) continue;
    for (unsigned j = 0; j < 4; ++j) {
      unsigned char bad[] = "Zm9vAAAA";
      bad[4 + j] = (unsigned char)i;
      refuse((McpSpan){(const char *)bad, 8});
    }
  }
}

static void sizes(void) {
  static char zeros[BINARY + 1], encoded[ENCODED + 4];
  memset(encoded, 'A', sizeof encoded);
  refuse((McpSpan){encoded, ENCODED - 1});
  refuse((McpSpan){encoded, ENCODED + 1});
  /* This is a canonical encoding of one byte more than the limit. */
  encoded[ENCODED + 2] = '=';
  encoded[ENCODED + 3] = '=';
  refuse((McpSpan){encoded, ENCODED + 4});
  exercise(serve_field_encode, (McpSpan){zeros, BINARY + 1}, ENCODED + 4, none);
  pair((McpSpan){zeros, BINARY}, (McpSpan){encoded, ENCODED});
  encoded[ENCODED - 1] = '=';
  pair((McpSpan){zeros, BINARY - 1}, (McpSpan){encoded, ENCODED});
  encoded[ENCODED - 2] = '=';
  pair((McpSpan){zeros, BINARY - 2}, (McpSpan){encoded, ENCODED});
  encoded[ENCODED - 3] = 'B';
  refuse((McpSpan){encoded, ENCODED});
  encoded[ENCODED - 3] = 'A';
  encoded[ENCODED - 1] = 'A';
  refuse((McpSpan){encoded, ENCODED});
}

int main(void) {
  examples();
  VERIFY(pairs == 9 && calls == 9 * 6 + 38 && invalid == 9 * 2 + 38);
  final_bytes();
  VERIFY(pairs == 521 && pad_aliases == 4608 &&
         invalid == 521 * 2 + 38 + 4608 + 764);
  sizes();
  VERIFY(pairs == 524 && calls == 8560 && invalid == 6464);
  printf("fields pairs=%u aliases=%u rejected=%u calls=%u\n",
         pairs, pad_aliases, invalid, calls);
  return ferror(stdout) || fflush(stdout) != 0;
}
