/* bristoltool: the independent checker of the T4 Bristol Fashion circuit
   text of `langc bristol`. This file has no code of the emitter and no
   header of src/. It reads the text with a strict parser, counts the gates
   again, and runs the gate list against an exact integer oracle of the
   relation
     wl*so + hc*m + s*so <= wl*o + hc*so + s*m.

   usage: bristoltool sim FILE
          bristoltool guest FILE

   sim: all input vectors when the circuit has 21 input wires or fewer,
   else a fixed set of vectors. guest: the 10 parity vectors of
   test/tfhe/parity.lang, one result line for each.
   Exit 0: pass. Exit 1: a check failed. Exit 2: usage or input/output. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define AMT_MAX 64u
#define HT_MAX 32u
#define GATE_MAX 131072u
#define FILE_MAX ((size_t)16 << 20)
#define EXHAUST_MAX 21u
#define BATCH 64u
#define EDGE_VECTORS 11u
#define RANDOM_VECTORS 512u
#define NEAR_VECTORS 128u
#define VEC_MAX (EDGE_VECTORS + 6u * HT_MAX + RANDOM_VECTORS + 3u * NEAR_VECTORS)
#define PARITY_COUNT 10u
/* The seed of the pseudo-random vectors. It is not the seed of tfhetool. */
#define VECTOR_SEED 0x7434627269737431ULL

typedef enum { OP_XOR, OP_AND, OP_INV } Op;

typedef struct {
  uint32_t a;
  uint32_t b; /* equal to a for OP_INV */
  Op op;
} Gate;

typedef struct {
  uint32_t amt;
  uint32_t ht;
  uint32_t inputs;
  uint32_t gate_count;
  uint32_t wires;
  uint32_t and_count;
  uint32_t xor_count;
  uint32_t inv_count;
  Gate *gates;
} Circuit;

typedef struct {
  const char *p;
  const char *end;
  uint32_t line;
  const char *why;
} Cur;

/* One input vector, in the order of the guest word:
   decayTest wl s hc o so m. */
typedef struct {
  uint32_t wl;
  uint32_t s;
  uint32_t hc;
  uint64_t o;
  uint64_t so;
  uint64_t m;
} Vec;

/* An unsigned integer of 128 bits in two limbs. */
typedef struct {
  uint64_t hi;
  uint64_t lo;
} Wide;

/* The guest parity vectors: the defs of test/tfhe/parity.lang, same order. */
static const Vec parity[PARITY_COUNT] = {
  {1, 0, 0, 2, 1, 0}, /* parLt */
  {1, 0, 0, 1, 2, 0}, /* parGt */
  {1, 2, 1, 3, 2, 1}, /* parTie */
  {1, 2, 1, 2, 2, 1}, /* parGtOne */
  {1, 1, 1, 3, 2, 1}, /* parLtOne */
  {1, 0, 1, 3, 1, 0}, /* parSwapYes */
  {1, 0, 1, 0, 1, 3}, /* parSwapNo */
  {0, 0, 2, 0, 1, 2}, /* parHcNo */
  {0, 2, 0, 0, 2, 1}, /* parSNo */
  {0, 2, 0, 0, 1, 2}  /* parSYes */
};

static Vec vecs[VEC_MAX];

/* The exact oracle. */

static Wide wide_add(Wide x, Wide y) {
  Wide r;
  r.lo = x.lo + y.lo;
  r.hi = x.hi + y.hi + (r.lo < x.lo ? 1u : 0u);
  return r;
}

/* h * x for a height h below 2^32: the product is below 2^96. */
static Wide wide_mul(uint32_t h, uint64_t x) {
  uint64_t low = (uint64_t)h * (x & 0xffffffffu);
  uint64_t high = (uint64_t)h * (x >> 32);
  Wide r;
  r.lo = low + (high << 32);
  r.hi = (high >> 32) + (r.lo < low ? 1u : 0u);
  return r;
}

static int wide_le(Wide x, Wide y) {
  if (x.hi != y.hi)
    return x.hi < y.hi;
  return x.lo <= y.lo;
}

/* Each side is the sum of three products below 2^96, thus below 2^98. */
static int oracle(const Vec *v) {
  Wide lhs = wide_add(wide_add(wide_mul(v->wl, v->so), wide_mul(v->hc, v->m)), wide_mul(v->s, v->so));
  Wide rhs = wide_add(wide_add(wide_mul(v->wl, v->o), wide_mul(v->hc, v->so)), wide_mul(v->s, v->m));
  return wide_le(lhs, rhs);
}

/* The strict parser. Each line is a fixed text: one space between fields,
   decimal numbers with no leading zero, and one LF after the last field. */

static int fail_at(Cur *c, const char *why) {
  if (c->why == NULL)
    c->why = why;
  return 0;
}

static int is_digit(const Cur *c) {
  return c->p < c->end && *c->p >= '0' && *c->p <= '9';
}

static int number(Cur *c, uint32_t *out) {
  uint32_t v = 0;
  uint32_t digits = 0;
  if (c->p < c->end && *c->p == '0') {
    c->p++;
    if (is_digit(c))
      return fail_at(c, "a number has a leading zero");
    *out = 0;
    return 1;
  }
  while (is_digit(c)) {
    if (digits == 9u)
      return fail_at(c, "a number is too large");
    v = v * 10u + (uint32_t)(*c->p - '0');
    digits++;
    c->p++;
  }
  if (digits == 0u)
    return fail_at(c, "a number is not there");
  *out = v;
  return 1;
}

static int space(Cur *c) {
  if (c->p == c->end || *c->p != ' ')
    return fail_at(c, "one space between two fields is not there");
  c->p++;
  return 1;
}

static int eol(Cur *c) {
  if (c->p == c->end || *c->p != '\n')
    return fail_at(c, "the line does not end after its last field");
  c->p++;
  c->line++;
  return 1;
}

static int word(Cur *c, const char *w) {
  if ((size_t)(c->end - c->p) < 3u || memcmp(c->p, w, 3u) != 0)
    return 0;
  c->p += 3;
  return 1;
}

static int parse_header(Cur *c, Circuit *k) {
  uint32_t f[6];
  uint32_t values = 0;
  uint32_t outs = 0;
  uint32_t width = 0;
  uint32_t i;
  if (!number(c, &k->gate_count) || !space(c) || !number(c, &k->wires))
    return 0;
  if (k->gate_count < 1u || k->gate_count > GATE_MAX)
    return fail_at(c, "the gate count is not in 1..131072");
  if (!eol(c) || !number(c, &values))
    return 0;
  if (values != 6u)
    return fail_at(c, "the count of input values is not 6");
  for (i = 0; i < 6u; i++) {
    if (!space(c) || !number(c, &f[i]))
      return 0;
  }
  if (f[0] < 1u || f[0] > AMT_MAX)
    return fail_at(c, "the amount width is not in 1..64");
  if (f[2] < 1u || f[2] > HT_MAX)
    return fail_at(c, "the height width is not in 1..32");
  if (f[1] != f[0] || f[5] != f[0])
    return fail_at(c, "the three amount widths are not equal");
  if (f[3] != f[2] || f[4] != f[2])
    return fail_at(c, "the three height widths are not equal");
  k->amt = f[0];
  k->ht = f[2];
  k->inputs = 3u * k->amt + 3u * k->ht;
  if (k->wires != k->inputs + k->gate_count)
    return fail_at(c, "the wire count of line 1 is not the input count plus the gate count");
  if (!eol(c) || !number(c, &outs) || !space(c) || !number(c, &width))
    return 0;
  if (outs != 1u || width != 1u)
    return fail_at(c, "the output line is not 1 1");
  if (!eol(c))
    return 0;
  if (c->p == c->end || *c->p != '\n')
    return fail_at(c, "the empty line after the header is not there");
  c->p++;
  c->line++;
  return 1;
}

static int parse_op(Cur *c, uint32_t nin, Op *op) {
  if (nin == 2u && word(c, "XOR")) {
    *op = OP_XOR;
    return 1;
  }
  if (nin == 2u && word(c, "AND")) {
    *op = OP_AND;
    return 1;
  }
  if (nin == 1u && word(c, "INV")) {
    *op = OP_INV;
    return 1;
  }
  return fail_at(c, "the operation is not XOR or AND with 2 inputs, or INV with 1 input");
}

/* Gate INDEX writes wire inputs + INDEX. Each input wire is below it. */
static int parse_gate(Cur *c, const Circuit *k, uint32_t index, Gate *g) {
  uint32_t nin = 0;
  uint32_t nout = 0;
  uint32_t out = 0;
  if (c->p == c->end)
    return fail_at(c, "the file ends before the last gate");
  if (!number(c, &nin) || !space(c) || !number(c, &nout) || !space(c))
    return 0;
  if (nin != 1u && nin != 2u)
    return fail_at(c, "the input count of a gate is not 1 or 2");
  if (nout != 1u)
    return fail_at(c, "the output count of a gate is not 1");
  if (!number(c, &g->a) || !space(c))
    return 0;
  g->b = g->a;
  if (nin == 2u && (!number(c, &g->b) || !space(c)))
    return 0;
  if (!number(c, &out) || !space(c))
    return 0;
  if (out != k->inputs + index)
    return fail_at(c, "the output wire of a gate is not the next wire");
  if (g->a >= out || g->b >= out)
    return fail_at(c, "an input of a gate is not below its output wire");
  if (nin == 2u && g->a == g->b)
    return fail_at(c, "the two inputs of a gate are equal");
  return parse_op(c, nin, &g->op) && eol(c);
}

static void tally(Circuit *k, Op op) {
  switch (op) {
    case OP_XOR: k->xor_count++; break;
    case OP_AND: k->and_count++; break;
    case OP_INV: k->inv_count++; break;
  }
}

static void *need(void *p) {
  if (p == NULL) {
    fprintf(stderr, "bristoltool: out of memory\n");
    exit(2);
  }
  return p;
}

/* Reads the full circuit. Prints one line and returns 0 when a check fails.
   Wire W - 1 is not read by a gate, because each gate input is below the
   output wire of its gate; thus only wires 0 .. W - 2 need the read check. */
static int load_circuit(const char *file, const char *text, size_t len, Circuit *k) {
  Cur c;
  uint8_t *used;
  uint32_t bound;
  uint32_t i;
  int ok;
  c.p = text;
  c.end = text + len;
  c.line = 1;
  c.why = NULL;
  memset(k, 0, sizeof *k);
  if (len > FILE_MAX) {
    fprintf(stderr, "bristoltool: %s: the file is larger than %lu bytes\n", file, (unsigned long)FILE_MAX);
    return 0;
  }
  if (!parse_header(&c, k)) {
    fprintf(stderr, "bristoltool: %s: line %lu: %s\n", file, (unsigned long)c.line, c.why);
    return 0;
  }
  k->gates = need(malloc((size_t)k->gate_count * sizeof *k->gates));
  used = need(calloc(k->wires, 1u));
  ok = 1;
  for (i = 0; ok && i < k->gate_count; i++) {
    Gate *g = &k->gates[i];
    ok = parse_gate(&c, k, i, g);
    if (ok) {
      tally(k, g->op);
      used[g->a] = 1;
      used[g->b] = 1;
    }
  }
  if (ok && c.p != c.end)
    ok = fail_at(&c, "bytes follow the last gate");
  if (!ok) {
    fprintf(stderr, "bristoltool: %s: line %lu: %s\n", file, (unsigned long)c.line, c.why);
    free(used);
    return 0;
  }
  for (i = 0; i + 1u < k->wires; i++) {
    if (!used[i]) {
      fprintf(stderr, "bristoltool: %s: wire %lu is not read\n", file, (unsigned long)i);
      free(used);
      return 0;
    }
  }
  free(used);
  bound = 12u * k->amt * k->ht - k->amt + 5u * k->ht + 4u;
  if (k->and_count > bound) {
    fprintf(stderr, "bristoltool: %s: the AND count %lu is above the bound %lu\n", file,
            (unsigned long)k->and_count, (unsigned long)bound);
    return 0;
  }
  return 1;
}

/* The simulator. Each wire holds one 64-bit word: bit j of the word is the
   value of the wire for vector j of the pass. */

static uint64_t amt_mask(const Circuit *k) {
  return k->amt == 64u ? ~(uint64_t)0 : ((uint64_t)1 << k->amt) - 1u;
}

static uint32_t ht_mask(const Circuit *k) {
  return k->ht == 32u ? 0xffffffffu : ((uint32_t)1 << k->ht) - 1u;
}

/* Puts VALUE into vector SLOT: wire[b] holds bit b (least significant
   bit first). */
static void put(uint64_t *wire, uint32_t width, uint64_t value, uint32_t slot) {
  uint32_t b;
  for (b = 0; b < width; b++)
    wire[b] |= ((value >> b) & 1u) << slot;
}

static uint64_t eval(const Circuit *k, uint64_t *val) {
  uint32_t i;
  for (i = 0; i < k->gate_count; i++) {
    const Gate *g = &k->gates[i];
    uint64_t r = 0;
    switch (g->op) {
      case OP_XOR: r = val[g->a] ^ val[g->b]; break;
      case OP_AND: r = val[g->a] & val[g->b]; break;
      case OP_INV: r = ~val[g->a]; break;
    }
    val[k->inputs + i] = r;
  }
  return val[k->wires - 1u];
}

/* One pass of N vectors (N <= 64). The input wires are in the order o, m,
   wl, s, hc, so. The output is the last wire. Each result must agree with
   the oracle. */
static int run_batch(const char *file, const Circuit *k, const Vec *v, uint32_t n, uint64_t *val, uint8_t *bits) {
  uint32_t a = k->amt;
  uint32_t h = k->ht;
  uint64_t out;
  uint32_t j;
  memset(val, 0, (size_t)k->inputs * sizeof *val);
  for (j = 0; j < n; j++) {
    put(val, a, v[j].o, j);
    put(val + a, a, v[j].m, j);
    put(val + 2u * a, h, v[j].wl, j);
    put(val + 2u * a + h, h, v[j].s, j);
    put(val + 2u * a + 2u * h, h, v[j].hc, j);
    put(val + 2u * a + 3u * h, a, v[j].so, j);
  }
  out = eval(k, val);
  for (j = 0; j < n; j++) {
    int got = (int)((out >> j) & 1u);
    int want = oracle(&v[j]);
    if (got != want) {
      fprintf(stderr,
              "bristoltool: %s: vector wl %lu s %lu hc %lu o %llu so %llu m %llu:"
              " the circuit gives %d, the oracle gives %d\n",
              file, (unsigned long)v[j].wl, (unsigned long)v[j].s, (unsigned long)v[j].hc,
              (unsigned long long)v[j].o, (unsigned long long)v[j].so, (unsigned long long)v[j].m,
              got, want);
      return 0;
    }
    if (bits != NULL)
      bits[j] = (uint8_t)got;
  }
  return 1;
}

static int run_vectors(const char *file, const Circuit *k, const Vec *v, uint32_t n, uint64_t *val, uint8_t *bits) {
  uint32_t done = 0;
  while (done < n) {
    uint32_t part = n - done < BATCH ? n - done : BATCH;
    if (!run_batch(file, k, v + done, part, val, bits == NULL ? NULL : bits + done))
      return 0;
    done += part;
  }
  return 1;
}

/* Input vector INDEX of the full set: the bits of INDEX are the input
   wires, wire 0 first. */
static Vec decode(const Circuit *k, uint64_t index) {
  uint64_t am = amt_mask(k);
  uint64_t hm = ht_mask(k);
  Vec v;
  v.o = index & am;
  index >>= k->amt;
  v.m = index & am;
  index >>= k->amt;
  v.wl = (uint32_t)(index & hm);
  index >>= k->ht;
  v.s = (uint32_t)(index & hm);
  index >>= k->ht;
  v.hc = (uint32_t)(index & hm);
  index >>= k->ht;
  v.so = index & am;
  return v;
}

/* All 2^inputs vectors. The smallest circuit has 6 input wires, thus the
   count is a multiple of 64. */
static int run_all(const char *file, const Circuit *k, uint64_t *val, uint64_t *count) {
  uint64_t total = (uint64_t)1 << k->inputs;
  uint64_t base;
  Vec batch[BATCH];
  for (base = 0; base < total; base += BATCH) {
    uint32_t j;
    for (j = 0; j < BATCH; j++)
      batch[j] = decode(k, base + j);
    if (!run_batch(file, k, batch, BATCH, val, NULL))
      return 0;
  }
  *count = total;
  return 1;
}

static uint32_t push(const Circuit *k, uint32_t n, uint32_t wl, uint32_t s, uint32_t hc, uint64_t o, uint64_t so, uint64_t m) {
  if (n < VEC_MAX) {
    Vec *v = &vecs[n];
    v->wl = wl & ht_mask(k);
    v->s = s & ht_mask(k);
    v->hc = hc & ht_mask(k);
    v->o = o & amt_mask(k);
    v->so = so & amt_mask(k);
    v->m = m & amt_mask(k);
  }
  return n + 1u;
}

/* splitmix64 with a fixed seed: the same vectors in each run. */
static uint64_t next_random(uint64_t *state) {
  uint64_t z = (*state += 0x9E3779B97F4A7C15ULL);
  z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
  z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
  return z ^ (z >> 31);
}

static uint32_t next_height(uint64_t *state) {
  return (uint32_t)(next_random(state) >> 32);
}

/* The fixed vectors for the wide circuits: 11 + 6 * ht + 512 + 384. With
   am = the largest amount and hm = the largest height:
   - 11 edge vectors: zero, all largest, and for each product pair a tie
     and a vector one step from the tie;
   - for each bit of wl, s and hc: only that bit set, one tie and one
     vector with lhs above rhs;
   - 512 pseudo-random vectors;
   - 128 pseudo-random groups of 3: a tie, lhs = rhs + 1, lhs + 1 = rhs.
     The step of 1 is in the wl products or in the hc products. */
static uint32_t fixed_vectors(const Circuit *k) {
  uint64_t am = amt_mask(k);
  uint32_t hm = ht_mask(k);
  uint64_t state = VECTOR_SEED;
  uint32_t n = 0;
  uint32_t b;
  uint32_t i;
  n = push(k, n, 0, 0, 0, 0, 0, 0);
  n = push(k, n, hm, hm, hm, am, am, am);
  n = push(k, n, hm, 0, 0, am, am, 0);
  n = push(k, n, hm, 0, 0, am - 1u, am, 0);
  n = push(k, n, hm, 0, 0, am, am - 1u, 0);
  n = push(k, n, 0, hm, 0, 0, am, am);
  n = push(k, n, 0, hm, 0, 0, am, am - 1u);
  n = push(k, n, 0, 0, hm, 0, am, am);
  n = push(k, n, 0, 0, hm, 0, am - 1u, am);
  n = push(k, n, 1, hm, hm, am, am, am - 1u);
  n = push(k, n, hm, hm, hm, 0, am, am);
  for (b = 0; b < k->ht; b++) {
    uint32_t bit = (uint32_t)1 << b;
    n = push(k, n, bit, 0, 0, am, am, 0);
    n = push(k, n, bit, 0, 0, am - 1u, am, 0);
    n = push(k, n, 0, bit, 0, 0, am, am);
    n = push(k, n, 0, bit, 0, 0, am, am - 1u);
    n = push(k, n, 0, 0, bit, 0, am, am);
    n = push(k, n, 0, 0, bit, 0, am - 1u, am);
  }
  for (i = 0; i < RANDOM_VECTORS; i++) {
    uint64_t o = next_random(&state);
    uint64_t so = next_random(&state);
    uint64_t m = next_random(&state);
    uint32_t wl = next_height(&state);
    uint32_t s = next_height(&state);
    n = push(k, n, wl, s, next_height(&state), o, so, m);
  }
  for (i = 0; i < NEAR_VECTORS; i++) {
    uint32_t wl = next_height(&state);
    uint32_t s = next_height(&state);
    uint32_t hc = next_height(&state);
    uint64_t x = next_random(&state) & am;
    uint64_t up = x == 0u ? 1u : x;
    uint64_t dn = x == am ? am - 1u : x;
    n = push(k, n, wl, s, hc, x, x, x);
    if (i % 2u == 0u) {
      n = push(k, n, 1, s, hc, up - 1u, up, up);
      n = push(k, n, 1, s, hc, dn + 1u, dn, dn);
    } else {
      n = push(k, n, wl, 0, 1, dn, dn, dn + 1u);
      n = push(k, n, wl, 0, 1, up, up, up - 1u);
    }
  }
  return n;
}

static int run_sim(const char *file, const Circuit *k, uint64_t *val) {
  uint64_t count = 0;
  const char *kind = "all";
  if (k->inputs <= EXHAUST_MAX) {
    if (!run_all(file, k, val, &count))
      return 1;
  } else {
    uint32_t n = fixed_vectors(k);
    if (n > VEC_MAX) {
      fprintf(stderr, "bristoltool: %s: the vector table is full\n", file);
      return 1;
    }
    if (!run_vectors(file, k, vecs, n, val, NULL))
      return 1;
    count = n;
    kind = "fixed";
  }
  printf("sim cross: amt %lu ht %lu wires %lu gates %lu and %lu xor %lu inv %lu vectors %llu %s\n",
         (unsigned long)k->amt, (unsigned long)k->ht, (unsigned long)k->wires,
         (unsigned long)k->gate_count, (unsigned long)k->and_count, (unsigned long)k->xor_count,
         (unsigned long)k->inv_count, (unsigned long long)count, kind);
  return 0;
}

static int run_guest(const char *file, const Circuit *k, uint64_t *val) {
  uint8_t bits[PARITY_COUNT];
  uint32_t i;
  for (i = 0; i < PARITY_COUNT; i++) {
    const Vec *v = &parity[i];
    int wide = v->wl > ht_mask(k) || v->s > ht_mask(k) || v->hc > ht_mask(k);
    int big = v->o > amt_mask(k) || v->so > amt_mask(k) || v->m > amt_mask(k);
    if (wide || big) {
      fprintf(stderr, "bristoltool: %s: parity vector %lu is not in the range of the circuit\n", file,
              (unsigned long)i);
      return 1;
    }
  }
  if (!run_vectors(file, k, parity, PARITY_COUNT, val, bits))
    return 1;
  for (i = 0; i < PARITY_COUNT; i++)
    printf("%s\n", bits[i] ? "inr unit" : "inl unit");
  return 0;
}

/* Reads at most FILE_MAX + 1 bytes: a longer file fails the size check. */
static char *read_all(const char *file, size_t *len) {
  FILE *f = fopen(file, "rb");
  char *buf;
  int bad;
  if (f == NULL)
    return NULL;
  buf = need(malloc(FILE_MAX + 1u));
  *len = fread(buf, 1u, FILE_MAX + 1u, f);
  bad = ferror(f);
  if (fclose(f) != 0 || bad) {
    free(buf);
    return NULL;
  }
  return buf;
}

static int usage(void) {
  fprintf(stderr, "usage: bristoltool sim FILE\n"
                  "       bristoltool guest FILE\n");
  return 2;
}

int main(int argc, char **argv) {
  Circuit k;
  char *text;
  uint64_t *val;
  size_t len = 0;
  int guest;
  int rc;
  if (argc != 3)
    return usage();
  guest = strcmp(argv[1], "guest") == 0;
  if (!guest && strcmp(argv[1], "sim") != 0)
    return usage();
  text = read_all(argv[2], &len);
  if (text == NULL) {
    fprintf(stderr, "bristoltool: %s: cannot read the file\n", argv[2]);
    return 2;
  }
  if (!load_circuit(argv[2], text, len, &k)) {
    free(k.gates);
    free(text);
    return 1;
  }
  free(text);
  val = need(malloc((size_t)k.wires * sizeof *val));
  rc = guest ? run_guest(argv[2], &k, val) : run_sim(argv[2], &k, val);
  free(val);
  free(k.gates);
  if (rc == 0 && (fflush(stdout) != 0 || ferror(stdout))) {
    fprintf(stderr, "bristoltool: -: cannot write the result\n");
    return 2;
  }
  return rc;
}
