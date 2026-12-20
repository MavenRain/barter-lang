#include "examples.h"
#include "catalog.h"
#include <stdio.h>
#include <string.h>

typedef struct {
  const char *tool;
  PaidOutcome outcome;
  const char *request;
  size_t source_size;
  const char *want;
  size_t disk_size;
} Spec;

static const Spec cases[] = {
  {"check", ANSWER,     "stamped.lang",    367, "check-stamped", 88},
  {"check", DIAGNOSTIC, "refused.lang",    460, "check-refused", 427},
  {"fmt",   ANSWER,     "layout.lang",     132, "fmt-layout", 183},
  {"fmt",   ANSWER,     "canonical.lang",  126, "fmt-canonical", 187},
  {"fmt",   DIAGNOSTIC, "incomplete.lang",  62, "fmt-incomplete", 229},
  {"explain", ANSWER,    "{\"code\":\"REFUSE_OPEN\"}", 0, "explain", 82},
  {"explain", FREE_MISS, "{\"code\":\"STAMP_MISSING_16\"}", 0, "missing-hint", 114},
  {"list-base", ANSWER, "{}", 0, NULL, 0},
  {"show-law", ANSWER,    "{\"name\":\"openSeal\"}", 0, "definition", 195},
  {"show-law", ANSWER,    "{\"name\":\"S2\"}", 0, "obligation", 197},
  {"show-law", FREE_MISS, "{\"name\":\"sealedFeeStamp\"}", 0, "missing-name", 113}
};

static int fixture(char *dst, size_t cap, const char *subdir,
                   const char *name, const char *suffix, size_t n) {
  char path[96];
  int k = snprintf(path, sizeof path, "test/paid/%s%s%s", subdir, name, suffix);
  if (k <= 0 || (size_t)k >= sizeof path || !n || n >= cap) return 0;
  FILE *file = fopen(path, "rb");
  if (!file) return 0;
  int ok = fread(dst, 1, n, file) == n && fgetc(file) == EOF &&
           feof(file) && !ferror(file) && dst[n-1] == '\n' && !memchr(dst, 0, n);
  if (fclose(file) || !ok) return 0;
  dst[n] = '\0';
  return 1;
}

/* These guest fixtures contain only visible ASCII and LF. A new input
   alphabet must be accounted for explicitly by the client. */
static int source(char *dst, size_t cap, const Spec *s) {
  char buf[512];
  if (!fixture(buf, sizeof buf, "", s->request, "", s->source_size)) return 0;
  static const char start[] = "{\"source\":\"";
  if (cap < sizeof start + 2) return 0;
  size_t n = sizeof start - 1;
  memcpy(dst, start, n);
  for (size_t i = 0; i < s->source_size; ++i) {
    unsigned char c = (unsigned char)buf[i];
    if (cap - n < 5 || (c < 32 && c != '\n') || c > 126) return 0;
    if (c == '\n' || c == '"' || c == '\\') dst[n++] = '\\';
    dst[n++] = c == '\n' ? 'n' : (char)c;
  }
  memcpy(dst + n, "\"}", 3);
  return 1;
}

int paid_example(PaidExpected *e, PaidExample index) {
  if (!e || (unsigned)index >= PAID_EXAMPLES ||
      sizeof cases / sizeof *cases != PAID_EXAMPLES) return 0;
  const Spec *s = &cases[index];
  memset(e, 0, sizeof *e);
  e->tool = s->tool;
  e->outcome = s->outcome;
  if (s->source_size) {
    if (!source(e->arguments, sizeof e->arguments, s)) return 0;
  } else {
    size_t len = strlen(s->request);
    if (len >= sizeof e->arguments) return 0;
    memcpy(e->arguments, s->request, len + 1);
  }
  e->argument_size = strlen(e->arguments);
  if (index == ALL_BASE) {
    e->object_size = paid_catalog(e->object, sizeof e->object);
  } else {
    if (!s->want || !fixture(e->object, sizeof e->object, "want/",
                            s->want, ".json", s->disk_size)) return 0;
    /* The file terminator is outside the JSON value. LF in a string
       is represented by two bytes inside the object. */
    e->object_size = s->disk_size - 1;
    e->object[e->object_size] = '\0';
  }
  return e->argument_size && e->object_size && e->object[0] == '{' &&
         e->object[e->object_size - 1] == '}' &&
         !memchr(e->object, '\n', e->object_size);
}

int paid_matches(const PaidExpected *e, int is_error,
                 const char *object, size_t length, int mcp,
                 const char *unquoted, size_t text_length) {
  if (!e || !object || !length || length >= sizeof e->object ||
      length != e->object_size || is_error != (e->outcome != ANSWER) ||
      memcmp(object, e->object, length)) return 0;
  if (!mcp) return !unquoted && !text_length;
  return mcp == 1 && unquoted && text_length == length &&
         !memcmp(unquoted, e->object, length);
}

int paid_examples_ready(void) {
  PaidExpected e;
  char altered[sizeof e.object];
  unsigned success = 0, refused = 0, miss = 0;
  for (int i = 0; i < PAID_EXAMPLES; ++i) {
    if (!paid_example(&e, (PaidExample)i)) return 0;
    int err = e.outcome != ANSWER;
    size_t n = e.object_size;
    memcpy(altered, e.object, n + 1);
    if (!paid_matches(&e, err, e.object, n, 0, NULL, 0) ||
        !paid_matches(&e, err, e.object, n, 1, altered, n) ||
        paid_matches(&e, !err, e.object, n, 0, NULL, 0) ||
        paid_matches(&e, err, e.object, n, 0, altered, n) ||
        paid_matches(&e, err, e.object, n, 1, NULL, 0) ||
        paid_matches(&e, err, e.object, n, 1, altered, n - 1) ||
        paid_matches(&e, err, e.object, n + 1, 0, NULL, 0) ||
        paid_matches(&e, err, e.object, n - 1, 0, NULL, 0)) return 0;
    altered[n / 2] ^= 1;
    if (paid_matches(&e, err, altered, n, 0, NULL, 0) ||
        paid_matches(&e, err, e.object, n, 1, altered, n) ||
        paid_matches(&e, err, altered, n, 1, e.object, n)) return 0;
    if (i == ALL_BASE &&
        (paid_catalog(altered, n) || paid_catalog(altered, n + 1) != n ||
         memcmp(altered, e.object, n + 1))) return 0;
    switch (e.outcome) {
      case ANSWER: ++success; break;
      case DIAGNOSTIC: ++refused; break;
      case FREE_MISS: ++miss; break;
    }
  }
  return success == 7 && refused == 2 && miss == 2;
}
