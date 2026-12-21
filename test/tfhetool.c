/* Host tool for the T3 TFHE export of `langc [--kit] tfhe PROG`. It reads
   one JSON Lines file (test/tfhe/NAME.jsonl) and checks it with no code of
   the emitter:
     tfhetool sim FILE    the strict shape, the wire class, the F1 depth
                          count and the bound, then the circuit against a
                          clear C oracle: all vectors when the input count
                          is at most 21, fixed edge vectors and fixed
                          pseudo-random vectors above it
     tfhetool guest FILE  the fixed guest parity vectors through the oracle
                          and the circuit; one `inr unit` (yes) or
                          `inl unit` (no) line for each vector, in the
                          order of test/tfhe/parity.lang
     tfhetool quotes FILE  the two solver quotes from test/demo/scenario.lang
   The oracle is wl*so + hc*m + s*so <= wl*o + hc*so + s*m in exact unsigned
   128-bit arithmetic on two 64-bit halves (TinyCC has no 128-bit type).
   Wires: sealed o then m (amt_bits each, least significant bit first),
   then public wl, s, hc (ht_bits each), then public so (amt_bits). Gate g
   has the wire index inputs + g. Follows the gavel-lang precedent.
   Exit 0 = pass, 1 = a check failed, 2 = usage or IO. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define GATE_MAX 131072u
#define AMT_MAX 64u
#define HT_MAX 32u
#define SHARE_MAX 1024u
#define EXHAUST_MAX 21u
#define FILE_MAX (64u * 1024u * 1024u)
#define RANDOM_VECTORS 512u
#define NEAR_VECTORS 128u
#define VEC_MAX 2048u
#define PARITY_COUNT 10u

typedef enum { OP_AND, OP_OR, OP_XOR, OP_NAND, OP_NOR, OP_XNOR, OP_NOT } Op;

typedef struct {
  Op op;
  uint32_t a;
  uint32_t b;
} Gate;

typedef struct {
  uint32_t amt;
  uint32_t ht;
  uint32_t committees;
  uint32_t inputs;
  uint32_t gate_count;
  uint32_t nots;
  uint32_t depth;
  uint32_t bound;
  uint32_t out;
  Gate *gates;
} Circuit;

typedef struct {
  const char *start;
  const char *p;
  const char *end;
  const char *why;
} Cur;

typedef struct {
  uint32_t wl;
  uint32_t s;
  uint32_t hc;
  uint64_t o;
  uint64_t so;
  uint64_t m;
} Vec;

typedef struct {
  uint64_t hi;
  uint64_t lo;
} U128;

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

static U128 u128_add(U128 a, U128 b) {
  U128 r;
  r.lo = a.lo + b.lo;
  r.hi = a.hi + b.hi + (r.lo < a.lo ? 1u : 0u);
  return r;
}

/* h * a for a height h below 2^32: the product is below 2^96. */
static U128 u128_mul(uint32_t h, uint64_t a) {
  uint64_t lo = (uint64_t)h * (a & 0xffffffffu);
  uint64_t hi = (uint64_t)h * (a >> 32);
  U128 r;
  r.lo = lo + (hi << 32);
  r.hi = (hi >> 32) + (r.lo < lo ? 1u : 0u);
  return r;
}

static int u128_le(U128 a, U128 b) {
  if (a.hi != b.hi)
    return a.hi < b.hi;
  return a.lo <= b.lo;
}

/* Each side is the sum of three products below 2^96, thus below 2^98. */
static int oracle(const Vec *v) {
  U128 lhs = u128_add(u128_mul(v->wl, v->so), u128_add(u128_mul(v->hc, v->m), u128_mul(v->s, v->so)));
  U128 rhs = u128_add(u128_mul(v->wl, v->o), u128_add(u128_mul(v->hc, v->so), u128_mul(v->s, v->m)));
  return u128_le(lhs, rhs);
}

/* The strict parser. The keys of each line are in sorted order (RFC 8785)
   and each line has a closed set of fields, thus each line is a fixed text
   with numbers and names in fixed places. */

static int fail(Cur *c, const char *why) {
  if (c->why == NULL)
    c->why = why;
  return 0;
}

static int lit(Cur *c, const char *s) {
  size_t n = strlen(s);
  if ((size_t)(c->end - c->p) < n || memcmp(c->p, s, n) != 0)
    return fail(c, s);
  c->p += n;
  return 1;
}

/* A number: decimal digits, no sign, no leading zero, below 2^31. */
static int num(Cur *c, uint32_t *out) {
  const char *s = c->p;
  uint64_t v = 0;
  while (c->p < c->end && *c->p >= '0' && *c->p <= '9') {
    v = v * 10u + (uint64_t)(*c->p - '0');
    if (v > 0x7fffffffu)
      return fail(c, "a number below 2^31");
    c->p++;
  }
  if (c->p == s)
    return fail(c, "a number");
  if (*s == '0' && c->p - s > 1)
    return fail(c, "a number with no leading zero");
  *out = (uint32_t)v;
  return 1;
}

static int parse_op(Cur *c, Op *op) {
  static const char *const names[7] = {"AND", "OR", "XOR", "NAND", "NOR", "XNOR", "NOT"};
  static const Op ops[7] = {OP_AND, OP_OR, OP_XOR, OP_NAND, OP_NOR, OP_XNOR, OP_NOT};
  size_t i;
  for (i = 0; i < 7; i++) {
    size_t n = strlen(names[i]);
    if ((size_t)(c->end - c->p) > n && memcmp(c->p, names[i], n) == 0 && c->p[n] == '"') {
      c->p += n;
      *op = ops[i];
      return 1;
    }
  }
  return fail(c, "a gate name");
}

static int is_name_char(char ch) {
  if (ch >= 'a' && ch <= 'z')
    return 1;
  if (ch >= 'A' && ch <= 'Z')
    return 1;
  if (ch >= '0' && ch <= '9')
    return 1;
  return ch == '_' || ch == '\'';
}

static int parse_name(Cur *c) {
  const char *s = c->p;
  while (c->p < c->end && is_name_char(*c->p))
    c->p++;
  if (c->p == s)
    return fail(c, "a definition name");
  return 1;
}

static int parse_program(Cur *c, Circuit *k) {
  return lit(c, "{\"amt_bits\":") && num(c, &k->amt)
      && lit(c, ",\"barter\":1,\"circuits\":1,\"committees\":") && num(c, &k->committees)
      && lit(c, ",\"gate_max\":131072,\"ht_bits\":") && num(c, &k->ht)
      && lit(c, ",\"kind\":\"program\",\"tfhe_params\":{\"glwe_k\":1,\"keygen\":\"EXTERNAL\"")
      && lit(c, ",\"lwe_n\":918,\"poly_n\":2048,\"q\":\"18446744073709551616\"")
      && lit(c, ",\"set\":\"V1_4_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128\"")
      && lit(c, ",\"share_max\":1024,\"share_noise_bound_bits\":46}}\n");
}

static int parse_gate(Cur *c, Gate *gt) {
  return lit(c, "[\"") && parse_op(c, &gt->op) && lit(c, "\",") && num(c, &gt->a)
      && lit(c, ",") && num(c, &gt->b) && lit(c, "]");
}

static int parse_gates(Cur *c, Circuit *k) {
  uint32_t g;
  if (!lit(c, "["))
    return 0;
  for (g = 0; g < k->gate_count; g++) {
    if (g > 0 && !lit(c, ","))
      return 0;
    if (!parse_gate(c, &k->gates[g]))
      return 0;
  }
  return lit(c, "]");
}

static int parse_circuit(Cur *c, Circuit *k) {
  int head = lit(c, "{\"bound\":") && num(c, &k->bound) && lit(c, ",\"depth\":") && num(c, &k->depth)
      && lit(c, ",\"gate_count\":") && num(c, &k->gate_count);
  if (!head)
    return 0;
  if (k->gate_count > GATE_MAX)
    return fail(c, "a gate_count of 131072 or less");
  k->gates = calloc((size_t)k->gate_count + 1u, sizeof(Gate));
  if (k->gates == NULL)
    return fail(c, "memory for the gates");
  return lit(c, ",\"gates\":") && parse_gates(c, k)
      && lit(c, ",\"inputs\":") && num(c, &k->inputs)
      && lit(c, ",\"kind\":\"circuit\",\"name\":\"cross\",\"nots\":") && num(c, &k->nots)
      && lit(c, ",\"out\":") && num(c, &k->out)
      && lit(c, ",\"public\":[\"wl\",\"s\",\"hc\",\"so\"],\"sealed\":[\"o\",\"m\"]}\n");
}

static int parse_committee(Cur *c) {
  uint32_t n = 0;
  uint32_t q = 0;
  uint32_t t = 0;
  int ok = lit(c, "{\"kind\":\"committee\",\"n\":") && num(c, &n) && lit(c, ",\"name\":\"") && parse_name(c)
      && lit(c, "\",\"q\":") && num(c, &q) && lit(c, ",\"t\":") && num(c, &t) && lit(c, "}\n");
  if (!ok)
    return 0;
  if (n > SHARE_MAX)
    return fail(c, "a committee n of 1024 or less");
  return 1;
}

static int parse_file(Cur *c, Circuit *k) {
  uint32_t i;
  if (!parse_program(c, k) || !parse_circuit(c, k))
    return 0;
  for (i = 0; i < k->committees; i++) {
    if (!parse_committee(c))
      return 0;
  }
  if (c->p != c->end)
    return fail(c, "the end of the file after the committee lines");
  return 1;
}

/* The shape checks. Each returns NULL, or the text of the first defect. */

static const char *check_shape(const Circuit *k) {
  uint32_t g;
  uint32_t nots = 0;
  if (k->amt < 1u || k->amt > AMT_MAX)
    return "amt_bits is not in 1..64";
  if (k->ht < 1u || k->ht > HT_MAX)
    return "ht_bits is not in 1..32";
  if (k->inputs != 3u * k->amt + 3u * k->ht)
    return "inputs is not 3 * amt_bits + 3 * ht_bits";
  for (g = 0; g < k->gate_count; g++) {
    const Gate *gt = &k->gates[g];
    if (gt->a >= k->inputs + g || gt->b >= k->inputs + g)
      return "a gate reads a wire that is not before it";
    if (gt->op == OP_NOT && gt->a != gt->b)
      return "a NOT gate has two different inputs";
    nots += gt->op == OP_NOT ? 1u : 0u;
  }
  if (nots != k->nots)
    return "nots is not the count of the NOT gates";
  if (k->out >= k->inputs + k->gate_count)
    return "out is not a wire";
  return NULL;
}

static uint32_t clog2(uint32_t h) {
  uint32_t l = 0;
  while (((uint32_t)1 << l) < h)
    l++;
  return l;
}

static uint32_t depth_bound(uint32_t amt, uint32_t ht) {
  return 2u * (amt + ht + 2u) + 2u * clog2(ht) + 1u;
}

/* The wire class and the F1 depth of each wire, from the gate list only.
   An input is sealed when it is a bit of o or m. A gate output is sealed
   when one or more inputs are sealed. A gate with two sealed inputs costs
   1; a gate with a public input costs 0; NOT costs 0. */
static void classify(const Circuit *k, uint8_t *sealed, uint32_t *depth) {
  uint32_t g;
  uint32_t w;
  for (w = 0; w < k->inputs; w++) {
    sealed[w] = (uint8_t)(w < 2u * k->amt ? 1 : 0);
    depth[w] = 0;
  }
  for (g = 0; g < k->gate_count; g++) {
    const Gate *gt = &k->gates[g];
    uint32_t top = depth[gt->a] > depth[gt->b] ? depth[gt->a] : depth[gt->b];
    int both = sealed[gt->a] && sealed[gt->b];
    int some = sealed[gt->a] || sealed[gt->b];
    sealed[k->inputs + g] = (uint8_t)(some ? 1 : 0);
    depth[k->inputs + g] = top + (gt->op != OP_NOT && both ? 1u : 0u);
  }
}

static const char *depth_defect(const Circuit *k, uint8_t *sealed, uint32_t *depth) {
  classify(k, sealed, depth);
  if (k->bound != depth_bound(k->amt, k->ht))
    return "bound is not 2 * (amt_bits + ht_bits + 2) + 2 * clog2(ht_bits) + 1";
  if (depth[k->out] != k->depth)
    return "depth is not the F1 depth of out";
  if (k->depth > k->bound)
    return "depth is above bound";
  if (!sealed[k->out])
    return "out is not a sealed wire";
  return NULL;
}

static const char *check_depth(const Circuit *k) {
  size_t total = (size_t)k->inputs + k->gate_count;
  uint8_t *sealed = calloc(total, sizeof(uint8_t));
  uint32_t *depth = calloc(total, sizeof(uint32_t));
  const char *why = "no memory for the depth count";
  if (sealed != NULL && depth != NULL)
    why = depth_defect(k, sealed, depth);
  free(sealed);
  free(depth);
  return why;
}

/* The simulator: 64 vectors for each pass, one bit lane for each vector. */

static void eval_batch(const Circuit *k, uint64_t *val) {
  uint32_t g;
  for (g = 0; g < k->gate_count; g++) {
    const Gate *gt = &k->gates[g];
    uint64_t a = val[gt->a];
    uint64_t b = val[gt->b];
    uint64_t r = 0;
    switch (gt->op) {
      case OP_AND: r = a & b; break;
      case OP_OR: r = a | b; break;
      case OP_XOR: r = a ^ b; break;
      case OP_NAND: r = ~(a & b); break;
      case OP_NOR: r = ~(a | b); break;
      case OP_XNOR: r = ~(a ^ b); break;
      case OP_NOT: r = ~a; break;
    }
    val[k->inputs + g] = r;
  }
}

static void put_word(uint64_t *val, uint32_t width, uint64_t x, uint64_t lane) {
  uint32_t i;
  for (i = 0; i < width; i++) {
    if ((x >> i) & 1u)
      val[i] |= lane;
  }
}

static void load_batch(const Circuit *k, const Vec *v, uint32_t n, uint64_t *val) {
  uint32_t j;
  uint32_t a = k->amt;
  uint32_t h = k->ht;
  memset(val, 0, (size_t)k->inputs * sizeof(uint64_t));
  for (j = 0; j < n; j++) {
    uint64_t lane = (uint64_t)1 << j;
    put_word(val, a, v[j].o, lane);
    put_word(val + a, a, v[j].m, lane);
    put_word(val + 2u * a, h, v[j].wl, lane);
    put_word(val + 2u * a + h, h, v[j].s, lane);
    put_word(val + 2u * a + 2u * h, h, v[j].hc, lane);
    put_word(val + 2u * a + 3u * h, a, v[j].so, lane);
  }
}

static int vec_defect(const char *file, const Vec *v, int got) {
  fprintf(stderr, "tfhetool: %s: wl=%lu s=%lu hc=%lu o=%llu so=%llu m=%llu: the circuit gives %d, the oracle gives %d\n",
          file, (unsigned long)v->wl, (unsigned long)v->s, (unsigned long)v->hc,
          (unsigned long long)v->o, (unsigned long long)v->so, (unsigned long long)v->m, got, got ? 0 : 1);
  return 0;
}

/* Runs the N vectors of V; BITS (when not NULL) gets the oracle bits. */
static int run_vectors(const char *file, const Circuit *k, const Vec *v, uint32_t n, uint64_t *val, uint8_t *bits) {
  uint32_t base;
  uint32_t j;
  for (base = 0; base < n; base += 64u) {
    uint32_t cnt = n - base < 64u ? n - base : 64u;
    load_batch(k, v + base, cnt, val);
    eval_batch(k, val);
    for (j = 0; j < cnt; j++) {
      int want = oracle(&v[base + j]);
      int got = (int)((val[k->out] >> j) & 1u);
      if (got != want)
        return vec_defect(file, &v[base + j], got);
      if (bits != NULL)
        bits[base + j] = (uint8_t)want;
    }
  }
  return 1;
}

static uint64_t amt_mask(const Circuit *k) {
  return k->amt == 64u ? ~(uint64_t)0 : (((uint64_t)1 << k->amt) - 1u);
}

static uint32_t ht_mask(const Circuit *k) {
  return k->ht == 32u ? 0xffffffffu : (((uint32_t)1 << k->ht) - 1u);
}

/* Vector X of the full input space: bit i of X is the input wire i. */
static Vec vec_of_index(const Circuit *k, uint64_t x, uint64_t am, uint32_t hm) {
  Vec v;
  v.o = x & am;
  v.m = (x >> k->amt) & am;
  v.wl = (uint32_t)(x >> (2u * k->amt)) & hm;
  v.s = (uint32_t)(x >> (2u * k->amt + k->ht)) & hm;
  v.hc = (uint32_t)(x >> (2u * k->amt + 2u * k->ht)) & hm;
  v.so = (x >> (2u * k->amt + 3u * k->ht)) & am;
  return v;
}

/* All 2^inputs vectors (inputs is 6..21, thus a multiple of 64 vectors). */
static int run_all(const char *file, const Circuit *k, uint64_t *val, uint64_t *count) {
  static const uint64_t pat[6] = {
    0xAAAAAAAAAAAAAAAAULL, 0xCCCCCCCCCCCCCCCCULL, 0xF0F0F0F0F0F0F0F0ULL,
    0xFF00FF00FF00FF00ULL, 0xFFFF0000FFFF0000ULL, 0xFFFFFFFF00000000ULL
  };
  uint64_t am = amt_mask(k);
  uint32_t hm = ht_mask(k);
  uint64_t total = (uint64_t)1 << k->inputs;
  uint64_t base;
  uint32_t w;
  uint32_t j;
  for (base = 0; base < total; base += 64u) {
    uint64_t want = 0;
    for (w = 0; w < 6u; w++)
      val[w] = pat[w];
    for (w = 6u; w < k->inputs; w++)
      val[w] = ((base >> w) & 1u) ? ~(uint64_t)0 : 0;
    eval_batch(k, val);
    for (j = 0; j < 64u; j++) {
      Vec v = vec_of_index(k, base + j, am, hm);
      want |= (uint64_t)oracle(&v) << j;
    }
    if (val[k->out] != want) {
      uint64_t diff = val[k->out] ^ want;
      Vec v;
      j = 0;
      while (((diff >> j) & 1u) == 0)
        j++;
      v = vec_of_index(k, base + j, am, hm);
      return vec_defect(file, &v, (int)((val[k->out] >> j) & 1u));
    }
  }
  *count = total;
  return 1;
}

static uint32_t push(const Circuit *k, uint32_t n, uint32_t wl, uint32_t s, uint32_t hc, uint64_t o, uint64_t so, uint64_t m) {
  Vec *v;
  if (n >= VEC_MAX)
    return n;
  v = &vecs[n];
  v->wl = wl & ht_mask(k);
  v->s = s & ht_mask(k);
  v->hc = hc & ht_mask(k);
  v->o = o & amt_mask(k);
  v->so = so & amt_mask(k);
  v->m = m & amt_mask(k);
  return n + 1u;
}

/* splitmix64 with a fixed seed: the same vectors in each run. */
static uint64_t next(uint64_t *state) {
  uint64_t z = (*state += 0x9E3779B97F4A7C15ULL);
  z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
  z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
  return z ^ (z >> 31);
}

/* The fixed vectors for the wide circuits. With A = the largest amount and
   H = the largest height:
   - zero, all largest, ties, lhs = rhs + 1, lhs + 1 = rhs;
   - pairs that are yes with (o, m) and no with (m, o);
   - for each bit b of wl, s and hc: only that bit set, one tie (no when a
     partial product row of the right side is not there) and one vector
     with lhs above rhs (yes when a row of the left side is not there);
   - pseudo-random vectors, and pseudo-random ties and near ties. */
static uint32_t fixed_vectors(const Circuit *k) {
  uint64_t am = amt_mask(k);
  uint32_t hm = ht_mask(k);
  uint64_t state = 0x6261727465720a01ULL;
  uint32_t n = 0;
  uint32_t b;
  uint32_t i;
  n = push(k, n, 0, 0, 0, 0, 0, 0);
  n = push(k, n, hm, hm, hm, am, am, am);
  n = push(k, n, hm, hm >> 1, 1, am, am, am);
  n = push(k, n, 1, hm, hm, am - 1u, am, am);
  n = push(k, n, 1, hm, hm, am, am - 1u, am - 1u);
  n = push(k, n, 1, 0, 1, am, 1, 0);
  n = push(k, n, 1, 0, 1, 0, 1, am);
  n = push(k, n, 0, 1, 0, 0, 1, am);
  n = push(k, n, 0, 1, 0, am, 1, 0);
  n = push(k, n, hm, 0, hm, am, am, 0);
  n = push(k, n, hm, 0, hm, 0, am, am);
  for (b = 0; b < k->ht; b++) {
    uint32_t bit = (uint32_t)1 << b;
    n = push(k, n, bit, 0, 0, am, am, 0);
    n = push(k, n, bit, 0, 0, am - 1u, am, 0);
    n = push(k, n, 0, 0, bit, 0, am, am);
    n = push(k, n, 0, 0, bit, 0, am - 1u, am);
    n = push(k, n, 0, bit, 0, 0, am, am);
    n = push(k, n, 0, bit, 0, 0, am, am - 1u);
  }
  for (i = 0; i < RANDOM_VECTORS; i++) {
    uint32_t wl = (uint32_t)next(&state);
    uint32_t s = (uint32_t)next(&state);
    uint32_t hc = (uint32_t)next(&state);
    uint64_t o = next(&state);
    uint64_t so = next(&state);
    n = push(k, n, wl, s, hc, o, so, next(&state));
  }
  for (i = 0; i < NEAR_VECTORS; i++) {
    uint32_t wl = (uint32_t)next(&state);
    uint32_t s = (uint32_t)next(&state);
    uint32_t hc = (uint32_t)next(&state);
    uint64_t x = next(&state) & am;
    uint64_t up = x == 0 ? 1u : x;
    uint64_t dn = x == am ? am - 1u : x;
    n = push(k, n, wl, s, hc, x, x, x);
    n = push(k, n, 1, s, hc, up - 1u, up, up);
    n = push(k, n, 1, s, hc, dn + 1u, dn, dn);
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
    if (n >= VEC_MAX) {
      fprintf(stderr, "tfhetool: %s: the vector table is full\n", file);
      return 1;
    }
    if (!run_vectors(file, k, vecs, n, val, NULL))
      return 1;
    count = n;
    kind = "fixed";
  }
  printf("sim cross: amt %lu ht %lu gates %lu depth %lu bound %lu vectors %llu %s\n",
         (unsigned long)k->amt, (unsigned long)k->ht, (unsigned long)k->gate_count,
         (unsigned long)k->depth, (unsigned long)k->bound, (unsigned long long)count, kind);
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
      fprintf(stderr, "tfhetool: %s: parity vector %lu is not in the range of the circuit\n", file, (unsigned long)i);
      return 1;
    }
  }
  if (!run_vectors(file, k, parity, PARITY_COUNT, val, bits))
    return 1;
  for (i = 0; i < PARITY_COUNT; i++)
    printf("%s\n", bits[i] ? "inr unit" : "inl unit");
  return 0;
}

static char *read_all(const char *file, size_t *len) {
  FILE *f = fopen(file, "rb");
  char *buf = NULL;
  size_t cap = 0;
  size_t n = 0;
  size_t got = 1;
  if (f == NULL)
    return NULL;
  while (got > 0) {
    if (n == cap) {
      size_t ncap = cap == 0 ? 65536u : cap * 2u;
      char *nb = ncap > FILE_MAX ? NULL : realloc(buf, ncap);
      if (nb == NULL) {
        free(buf);
        fclose(f);
        return NULL;
      }
      buf = nb;
      cap = ncap;
    }
    got = fread(buf + n, 1, cap - n, f);
    n += got;
  }
  if (ferror(f)) {
    free(buf);
    fclose(f);
    return NULL;
  }
  fclose(f);
  *len = n;
  return buf;
}

static int parse_defect(const char *file, const Cur *c) {
  char want[49];
  size_t i = 0;
  while (i < 48u && c->why[i] >= ' ' && c->why[i] <= '~') {
    want[i] = c->why[i];
    i++;
  }
  want[i] = '\0';
  fprintf(stderr, "tfhetool: %s: byte %lu: expected %s\n", file, (unsigned long)(c->p - c->start), want);
  return 1;
}

static int shape_defect(const char *file, const char *why) {
  fprintf(stderr, "tfhetool: %s: %s\n", file, why);
  return 1;
}

/* The two quotes in test/demo/scenario.lang, in solver order. Run the
   exported gates, check them against the oracle, then print the wire bits
   in the same representation as the guest compiler. */
static int run_quotes(const char *file, const Circuit *k, uint64_t *val) {
  static const Vec quotes[] = {{2, 1, 2, 3, 4, 2}, {2, 1, 2, 2, 4, 2}};
  if (k->amt < 3 || k->ht < 2)
    return shape_defect(file, "quotes require at least 3 amount and 2 height bits");
  if (!run_vectors(file, k, quotes, 2, val, NULL))
    return 1;
  printf("pair (%s unit) (%s unit)\n", val[k->out] & 1 ? "inr" : "inl",
         val[k->out] & 2 ? "inr" : "inl");
  return 0;
}

static int run(const char *mode, const char *file, const Circuit *k) {
  uint64_t *val = calloc((size_t)k->inputs + k->gate_count, sizeof(uint64_t));
  int rc;
  if (val == NULL)
    return shape_defect(file, "no memory for the wires");
  if (!strcmp(mode, "quotes"))
    rc = run_quotes(file, k, val);
  else
    rc = !strcmp(mode, "sim") ? run_sim(file, k, val) : run_guest(file, k, val);
  free(val);
  return rc;
}

static int check_and_run(const char *mode, const char *file, Cur *c, Circuit *k) {
  const char *why;
  if (!parse_file(c, k))
    return parse_defect(file, c);
  why = check_shape(k);
  if (why == NULL)
    why = check_depth(k);
  if (why != NULL)
    return shape_defect(file, why);
  return run(mode, file, k);
}

int main(int argc, char **argv) {
  Circuit k;
  Cur c;
  char *buf;
  size_t len = 0;
  int rc;
  if (argc != 3 || (strcmp(argv[1], "sim") && strcmp(argv[1], "guest") && strcmp(argv[1], "quotes"))) {
    fprintf(stderr, "usage: tfhetool sim FILE\n       tfhetool guest FILE\n       tfhetool quotes FILE\n");
    return 2;
  }
  buf = read_all(argv[2], &len);
  if (buf == NULL) {
    fprintf(stderr, "tfhetool: %s: cannot read the file\n", argv[2]);
    return 2;
  }
  memset(&k, 0, sizeof k);
  c.start = buf;
  c.p = buf;
  c.end = buf + len;
  c.why = NULL;
  rc = check_and_run(argv[1], argv[2], &c, &k);
  free(k.gates);
  free(buf);
  if (rc == 0 && (fflush(stdout) != 0 || ferror(stdout))) {
    fprintf(stderr, "tfhetool: cannot write the output\n");
    return 2;
  }
  return rc;
}
