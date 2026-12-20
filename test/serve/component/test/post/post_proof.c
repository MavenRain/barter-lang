/* Independent comparison of a single reviewed local transfer journal.
   Do not link the producer, service, or any networking library. */
#define _DARWIN_C_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum { CAP = 4194304, FIELDS = 12, HEAD = 4*FIELDS, CASES = 24 };
typedef unsigned char Byte;
typedef struct { Byte *p; size_t n; } Span;
typedef struct { unsigned target, trap; } Ports;
typedef struct { unsigned status, code, posted, sent, shown; } Expect;

/* Rows 1 through 24 of EXPECTED.tsv apply to each phase. Row 5 also
   includes the decimal digits of the assigned redirect trap port. */
static const Expect expected[CASES] = {
  {1,200,18,107,17}, {1,200,18,107,17}, {1,200,18,122,17},
  {1,503,18,124,17}, {4,0,18,157,0}, {4,0,18,101,0},
  {4,0,18,139,0}, {4,0,18,75,0}, {4,0,18,131,0},
  {4,0,18,127,0}, {4,0,18,107,0}, {4,0,18,106,0},
  {4,0,18,89,0}, {1,200,18,32784,17}, {1,200,18,32785,17},
  {4,0,18,32786,0}, {1,200,18,65628,65535}, {1,200,18,65629,65536},
  {4,0,18,65630,0}, {2,0,18,0,0}, {3,0,18,0,0}, {5,0,18,0,0},
  {1,200,16384,107,17}, {1,200,18,107,17}
};

typedef enum {
  MATCH, SHORT_FILE, TRAILING, WRONG_ORDER, WRONG_PHASE, TARGET_PORT, TRAP_PORT,
  OUTCOME, HTTP_CODE, REQUEST_SIZE, SENT_SIZE, PLAN_SIZE, EXPOSED_SIZE, DELAY,
  CLOSURE, METHOD, ROUTE, HEADERS, REQUEST_BODY, PEER_BYTES, PEER_PAD,
  SHOWN_BYTES, COMPARISON_ERROR
} Difference;

typedef struct {
  unsigned index, sample;
  Ports ports;
  Expect want;
  char host[48], length[40];
  size_t request;
} Case;

typedef struct {
  Byte *method, *route, *fields[5], *payload, *response, *fill, *exposed;
} Positions;
typedef struct {
  Span bytes;
  Case spec;
  Positions change;
} Record;

static Byte saved[CAP+1];
static Record records[2*CASES];

static uint32_t word(const Byte *p) {
  return ((uint32_t)p[0]<<24) | ((uint32_t)p[1]<<16) |
         ((uint32_t)p[2]<<8) | (uint32_t)p[3];
}

static int take(Span *s, const char *part) {
  size_t n = strlen(part);
  if (n > s->n || memcmp(s->p,part,n)) return 0;
  s->p += n;
  s->n -= n;
  return 1;
}

static int repeated(Span *s, Byte value, size_t n) {
  if (n > s->n) return 0;
  for (size_t i = 0; i < n; ++i)
    if (s->p[i] != value) return 0;
  s->p += n;
  s->n -= n;
  return 1;
}

#include "post_bytes.inc"
#include "post_records.inc"
#include "post_changes.inc"
#include "post_file.inc"

int main(void) {
  size_t size = 0;
  unsigned controls = 0, totals[6] = {0};
  if (!read_copy(&size)) return 1;
  if (compare_file(size) != MATCH) return 2;
  for (size_t i = 0; i < 2*CASES; ++i) {
    const Record *r = records+i;
    unsigned status = word(r->bytes.p+16);
    if (status < 1 || status > 5) return 3;
    ++totals[status];
    if (!check_changes(r,&controls)) return 4;
  }
  if (compare_file(size-1) != SHORT_FILE || compare_file(size) != MATCH) return 5;
  ++controls;
  if (compare_file(size+1) != TRAILING || compare_file(size) != MATCH) return 6;
  ++controls;
  if (totals[1] != 20 || totals[2] != 2 || totals[3] != 2 ||
      totals[4] != 22 || totals[5] != 2 || controls != 1146) return 7;
  if (printf("post journal 48 verify 24 settle 24 received %u invalid %u "
             "offline %u timeout %u canceled %u controls %u\n",
             totals[1],totals[4],totals[2],totals[3],totals[5],controls) < 0 ||
      fflush(stdout)) return 8;
  return 0;
}
