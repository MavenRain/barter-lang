/* The C oracle rows (S8b, Q-S8b-7 (a)). Each line is
   `FILE NAME ARGS => RESULT`. FILE is the path of a kit file without `.lang`:
   examples/crypto for the Word ops, test/crypto/crypto for the field ops on
   Fr and Fp and for ptMulC on G1 (S8b2), test/crypto/keccak for keccak256
   (kcBlock, kcHash, kcChal; S8b2, Q-S8b2-14 (a)), test/crypto/poseidon for
   Poseidon (psPermC, psHashC, psHashG; S8b2, Q-S8b2-18 (a)) and for poseidon2C
   (psHashN, psHashD; S8b2, Q-S8b2-30 (a)), test/crypto/schnorr for the
   Schnorr check and the message words (scYes, scNo, scMsgFill, scMsgAmend,
   scMsgWd, scMsgIntent; S8b2, Q-S8b2-23 (a)), test/crypto/pairing for the
   Fp2, Fp6 and Fp12 tower of the BN254 pairing (the prF2, prF6 and prF12
   rows; S8c). NAME is a def of FILE.
   `cryptotool fixtures` prints the fixture block of domain/domain.lang
   (S8b2, Q-S8b2-4 (a)). `cryptotool pairing-fixtures` prints the fixture
   block of test/crypto/pairing.lang (S8c).
   ARGS and RESULT are Word literals (`0x%08xw`) or a Nat. A field row gives
   the inputs and then the value of
   the C oracle, each as 8 Words, least significant first. The def gives 1
   when the field op of the domain file gives the same value. test/gate.sh
   evaluates each line with `langc --kit eval`. The inputs come from a fixed
   seed and from known answers. The field values come from src/crypto/bn254.c
   (quorum-lang 8d1a113, canonical form), the digests from
   src/crypto/keccak.c and src/crypto/poseidon.c. Exit 1 when the C oracle
   does not give a known answer. The self checks of the pairing oracle
   (src/crypto/pairing.c; S8c, Q-S8c-2 (a)) print no row. They compare the
   tower fields, G2 and its subgroup check, the Miller loop, the final power
   and the byte input with plain forms and known identities. A wrong check
   gives exit 1 also. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "crypto/bn254.h"
#include "crypto/keccak.h"
#include "crypto/pairing.h"
#include "crypto/poseidon.h"
#include "eip197.h"
#include "mlkem_acvp.h"

/* The modulus less one and less two, the most significant digit first.
   Source: ratify-lang test/cryptotool.c ORDER_LESS_ONE and PRIME_LESS_TWO.
   field_rows checks each one against BN254_FR and BN254_FP. */
#define FR_LESS_ONE "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000"
#define FR_LESS_TWO "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593efffffff"
#define FP_LESS_ONE "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd46"
#define FP_LESS_TWO "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd45"

/* The Word edge values and the shift counts of the edge rows. */
static const uint32_t EDGE[5] = {0x0u, 0x1u, 0x7fffffffu, 0x80000000u, 0xffffffffu};
static const uint32_t SHIFT[4] = {0u, 31u, 32u, 33u};

/* The state of the fixed-seed generator (splitmix64). */
typedef struct {
  uint64_t s;
} Rng;

static uint64_t next64(Rng *r) {
  uint64_t z;
  r->s += 0x9e3779b97f4a7c15ULL;
  z = r->s;
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
  return z ^ (z >> 31);
}

static uint32_t next32(Rng *r) {
  return (uint32_t)(next64(r) >> 32);
}

/* The Word ops of examples/crypto.lang. A shift count is mod 32 (the Wasm
   i32 rule). A unary op takes Y and does not use it. */
typedef uint32_t (*Op2)(uint32_t x, uint32_t y);

static uint32_t w_add(uint32_t x, uint32_t y) { return x + y; }
static uint32_t w_sub(uint32_t x, uint32_t y) { return x - y; }
static uint32_t w_mul(uint32_t x, uint32_t y) { return x * y; }
static uint32_t w_mulhi(uint32_t x, uint32_t y) { return (uint32_t)(((uint64_t)x * (uint64_t)y) >> 32); }
static uint32_t w_and(uint32_t x, uint32_t y) { return x & y; }
static uint32_t w_or(uint32_t x, uint32_t y) { return x | y; }
static uint32_t w_xor(uint32_t x, uint32_t y) { return x ^ y; }
static uint32_t w_shl(uint32_t x, uint32_t y) { return x << (y & 31u); }
static uint32_t w_shr(uint32_t x, uint32_t y) { return x >> (y & 31u); }

static uint32_t w_rotl(uint32_t x, uint32_t y) {
  uint32_t n = y & 31u;
  return n == 0u ? x : (x << n) | (x >> (32u - n));
}

static uint32_t w_rotr(uint32_t x, uint32_t y) {
  uint32_t n = y & 31u;
  return n == 0u ? x : (x >> n) | (x << (32u - n));
}

static uint32_t w_lt(uint32_t x, uint32_t y) { return x < y ? 1u : 0u; }
static uint32_t w_eq(uint32_t x, uint32_t y) { return x == y ? 1u : 0u; }

static uint32_t w_not(uint32_t x, uint32_t y) {
  (void)y;
  return ~x;
}

static uint32_t w_lit(uint32_t x, uint32_t y) {
  (void)y;
  return x ^ 0xdeadbeefu;
}

/* The argument grid of an op: two edge values, an edge value and a shift
   count, or one edge value. */
typedef enum { ARGS_TWO, ARGS_SHIFT, ARGS_ONE } Args;

/* The result of an op: a Word literal or a Nat. */
typedef enum { OUT_WORD, OUT_NAT } Out;

typedef struct {
  const char *name;
  Op2 op;
  Args args;
  Out out;
} WordOp;

static const WordOp WORD_OPS[] = {
    {"wadd", w_add, ARGS_TWO, OUT_WORD},     {"wsub", w_sub, ARGS_TWO, OUT_WORD},
    {"wmul", w_mul, ARGS_TWO, OUT_WORD},     {"wmulhi", w_mulhi, ARGS_TWO, OUT_WORD},
    {"wand", w_and, ARGS_TWO, OUT_WORD},     {"wor", w_or, ARGS_TWO, OUT_WORD},
    {"wxor", w_xor, ARGS_TWO, OUT_WORD},     {"wshl", w_shl, ARGS_SHIFT, OUT_WORD},
    {"wshr", w_shr, ARGS_SHIFT, OUT_WORD},   {"wrotl", w_rotl, ARGS_SHIFT, OUT_WORD},
    {"wrotr", w_rotr, ARGS_SHIFT, OUT_WORD}, {"wnot", w_not, ARGS_ONE, OUT_WORD},
    {"wlit", w_lit, ARGS_ONE, OUT_WORD},     {"wlt", w_lt, ARGS_TWO, OUT_NAT},
    {"weq", w_eq, ARGS_TWO, OUT_NAT},
};

static void put_word(uint32_t x) {
  printf(" 0x%08xw", (unsigned)x);
}

/* Print the row of the op W on X and Y. */
static void word_row(const WordOp *w, uint32_t x, uint32_t y) {
  uint32_t r = w->op(x, y);
  printf("examples/crypto %s", w->name);
  put_word(x);
  if (w->args != ARGS_ONE)
    put_word(y);
  switch (w->out) {
  case OUT_WORD:
    printf(" =>");
    put_word(r);
    printf("\n");
    break;
  case OUT_NAT:
    printf(" => %u\n", (unsigned)r);
    break;
  }
}

/* The edge rows of each op, then 3 rows from the generator. */
static void word_rows(Rng *rng) {
  size_t i;
  size_t j;
  size_t k;
  for (i = 0u; i < sizeof WORD_OPS / sizeof WORD_OPS[0]; i++) {
    const WordOp *w = &WORD_OPS[i];
    switch (w->args) {
    case ARGS_TWO:
      for (j = 0u; j < 5u; j++)
        for (k = 0u; k < 5u; k++)
          word_row(w, EDGE[j], EDGE[k]);
      break;
    case ARGS_SHIFT:
      for (j = 0u; j < 5u; j++)
        for (k = 0u; k < 4u; k++)
          word_row(w, EDGE[j], SHIFT[k]);
      break;
    case ARGS_ONE:
      for (j = 0u; j < 5u; j++)
        word_row(w, EDGE[j], 0u);
      break;
    }
    for (j = 0u; j < 3u; j++) {
      uint32_t x = next32(rng);
      uint32_t y = next32(rng);
      word_row(w, x, y);
    }
  }
}

/* The field element of the 64 hex digits HEX, the most significant digit
   first. */
static void fe_hex(Fe *out, const char *hex) {
  size_t i;
  memset(out, 0, sizeof *out);
  for (i = 0u; i < 64u; i++) {
    char c = hex[i];
    uint32_t d = c >= 'a' ? (uint32_t)(c - 'a' + 10) : (uint32_t)(c - '0');
    size_t limb = (63u - i) / 8u;
    out->w[limb] = (out->w[limb] << 4) | d;
  }
}

static int same(const Fe *a, const Fe *b) {
  return memcmp(a->w, b->w, sizeof a->w) == 0;
}

/* 1 when A is less than the modulus F. */
static int below(const Fe *a, const Modulus *f) {
  size_t i = BN_LIMBS;
  while (i > 0u) {
    i--;
    if (a->w[i] != f->w[i])
      return a->w[i] < f->w[i];
  }
  return 0;
}

/* A canonical element from the generator: 8 limbs, the top limb less than
   2^30, again while the value is F or more. */
static void fe_random(Fe *out, Rng *rng, const Modulus *f) {
  do {
    size_t i;
    for (i = 0u; i < BN_LIMBS; i++)
      out->w[i] = next32(rng);
    out->w[BN_LIMBS - 1u] &= 0x3fffffffu;
  } while (!below(out, f));
}

typedef enum { FIELD_ADD, FIELD_SUB, FIELD_MUL, FIELD_INV } FieldOp;

typedef struct {
  const char *prefix;
  const Modulus *mod;
} Field;

static void put_fe(const Fe *a) {
  size_t i;
  for (i = 0u; i < BN_LIMBS; i++)
    put_word(a->w[i]);
}

/* Print the row of OP on A and B (FIELD_INV does not use B). OUT gets the
   value of the C oracle. */
static void field_row(const Field *f, FieldOp op, const Fe *a, const Fe *b, Fe *out) {
  switch (op) {
  case FIELD_ADD:
    fe_add(out, a, b, f->mod);
    printf("test/crypto/crypto %sAdd", f->prefix);
    break;
  case FIELD_SUB:
    fe_sub(out, a, b, f->mod);
    printf("test/crypto/crypto %sSub", f->prefix);
    break;
  case FIELD_MUL:
    fe_mul(out, a, b, f->mod);
    printf("test/crypto/crypto %sMul", f->prefix);
    break;
  case FIELD_INV:
    fe_inv(out, a, f->mod);
    printf("test/crypto/crypto %sInv", f->prefix);
    break;
  }
  put_fe(a);
  if (op != FIELD_INV)
    put_fe(b);
  put_fe(out);
  printf(" => 1\n");
}

/* A known-answer row: BAD counts the rows where the C oracle does not give
   WANT. */
static void known(const Field *f, FieldOp op, const Fe *a, const Fe *b, const Fe *want, unsigned *bad) {
  Fe out;
  field_row(f, op, a, b, &out);
  *bad += (unsigned)!same(&out, want);
}

/* The rows of the field F. BAD counts the wrong known answers and the rows
   where the inverse op does not give the input back. */
static void field_rows(const Field *f, const char *less_one, const char *less_two, Rng *rng, unsigned *bad) {
  Fe zero;
  Fe one;
  Fe two;
  Fe m1;
  Fe m2;
  Fe a;
  Fe b;
  Fe out;
  Fe back;
  Fe inv;
  int k;
  fe_from_u64(&zero, 0u);
  fe_from_u64(&one, 1u);
  fe_from_u64(&two, 2u);
  fe_hex(&m1, less_one);
  fe_hex(&m2, less_two);
  back = m1;
  back.w[0] += 1u;
  *bad += (unsigned)(memcmp(back.w, f->mod->w, sizeof back.w) != 0);
  back = m2;
  back.w[0] += 2u;
  *bad += (unsigned)(memcmp(back.w, f->mod->w, sizeof back.w) != 0);
  known(f, FIELD_ADD, &zero, &zero, &zero, bad);
  known(f, FIELD_ADD, &zero, &one, &one, bad);
  known(f, FIELD_ADD, &m1, &one, &zero, bad);
  known(f, FIELD_ADD, &one, &m1, &zero, bad);
  known(f, FIELD_ADD, &m1, &m1, &m2, bad);
  known(f, FIELD_SUB, &zero, &zero, &zero, bad);
  known(f, FIELD_SUB, &one, &zero, &one, bad);
  known(f, FIELD_SUB, &zero, &one, &m1, bad);
  known(f, FIELD_SUB, &one, &one, &zero, bad);
  known(f, FIELD_SUB, &m1, &m1, &zero, bad);
  known(f, FIELD_MUL, &zero, &m1, &zero, bad);
  known(f, FIELD_MUL, &one, &m1, &m1, bad);
  known(f, FIELD_MUL, &two, &m1, &m2, bad);
  known(f, FIELD_MUL, &m1, &m1, &one, bad);
  known(f, FIELD_INV, &one, &zero, &one, bad);
  known(f, FIELD_INV, &m1, &zero, &m1, bad);
  field_row(f, FIELD_INV, &two, &zero, &out);
  fe_mul(&back, &two, &out, f->mod);
  *bad += (unsigned)!same(&back, &one);
  for (k = 0; k < 4; k++) {
    fe_random(&a, rng, f->mod);
    fe_random(&b, rng, f->mod);
    field_row(f, FIELD_ADD, &a, &b, &out);
    fe_sub(&back, &out, &b, f->mod);
    *bad += (unsigned)!same(&back, &a);
  }
  for (k = 0; k < 4; k++) {
    fe_random(&a, rng, f->mod);
    fe_random(&b, rng, f->mod);
    field_row(f, FIELD_SUB, &a, &b, &out);
    fe_add(&back, &out, &b, f->mod);
    *bad += (unsigned)!same(&back, &a);
  }
  for (k = 0; k < 4; k++) {
    fe_random(&a, rng, f->mod);
    fe_random(&b, rng, f->mod);
    field_row(f, FIELD_MUL, &a, &b, &out);
    fe_inv(&inv, &b, f->mod);
    fe_mul(&back, &out, &inv, f->mod);
    *bad += (unsigned)!same(&back, &a);
  }
  for (k = 0; k < 3; k++) {
    fe_random(&a, rng, f->mod);
    field_row(f, FIELD_INV, &a, &zero, &out);
    fe_mul(&back, &a, &out, f->mod);
    *bad += (unsigned)!same(&back, &one);
  }
}

/* A feMulC row (S8b2, Q-S8b-4 (a)). feMulC gives the Montgomery product
   A B R^-1 mod m of the raw inputs, R = 2^256. The C oracle takes the exact
   product by fe_mul, then the product with RINV, the inverse of R mod m. */
static void mulc_row(const Field *f, const Fe *rinv, const Fe *a, const Fe *b) {
  Fe out;
  fe_mul(&out, a, b, f->mod);
  fe_mul(&out, &out, rinv, f->mod);
  printf("test/crypto/crypto %sMulC", f->prefix);
  put_fe(a);
  put_fe(b);
  put_fe(&out);
  printf(" => 1\n");
}

/* The feMulC rows of the field F: each pair of the edges 0, 1 and m - 1,
   then 3 pairs from the generator. The inputs are canonical, so the CIOS
   steps of feMulC give the canonical value. The C oracle does not do the
   CIOS steps, thus a non-canonical input has no row. BAD counts a wrong
   R mod m (2^256 - 1 mod m, plus 1) and a wrong inverse of R. */
static void mulc_rows(const Field *f, const char *less_one, Rng *rng, unsigned *bad) {
  Fe edge[3];
  Fe two;
  Fe ones;
  Fe r;
  Fe rinv;
  Fe a;
  Fe b;
  U256 e;
  size_t i;
  size_t j;
  int k;
  fe_from_u64(&edge[0], 0u);
  fe_from_u64(&edge[1], 1u);
  fe_hex(&edge[2], less_one);
  fe_from_u64(&two, 2u);
  u256_from_u64(&e, 256u);
  fe_pow(&r, &two, &e, f->mod);
  memset(ones.w, 0xff, sizeof ones.w);
  fe_mul(&a, &ones, &edge[1], f->mod);
  fe_add(&a, &a, &edge[1], f->mod);
  *bad += (unsigned)!same(&a, &r);
  fe_inv(&rinv, &r, f->mod);
  fe_mul(&a, &r, &rinv, f->mod);
  *bad += (unsigned)!same(&a, &edge[1]);
  for (i = 0u; i < 3u; i++)
    for (j = 0u; j < 3u; j++)
      mulc_row(f, &rinv, &edge[i], &edge[j]);
  for (k = 0; k < 3; k++) {
    fe_random(&a, rng, f->mod);
    fe_random(&b, rng, f->mod);
    mulc_row(f, &rinv, &a, &b);
  }
}

/* A ptMulC row against the guest ptMul, its specification (S8b2, Q-S8b2-1
   (a), Q-S8b2-8 (a)): K, then P, each coordinate canonical. The def gives 1
   when ptMulC and the guest ptMul give the same point. */
static void pt_guest_row(const Fe *k, const G1 *p) {
  printf("test/crypto/crypto fpPtGuest");
  put_fe(k);
  put_fe(&p->x);
  put_fe(&p->y);
  printf(" => 1\n");
}

/* A ptMulC row against g1_mul of src/crypto/bn254.c (S8b2, Q-S8b2-8 (a)):
   K, P, then K P, each coordinate canonical. */
static void pt_mul_row(const Fe *k, const G1 *p) {
  G1 out;
  U256 e;
  fe_to_u256(&e, k);
  g1_mul(&out, p, &e);
  printf("test/crypto/crypto fpPtMul");
  put_fe(k);
  put_fe(&p->x);
  put_fe(&p->y);
  put_fe(&out.x);
  put_fe(&out.y);
  printf(" => 1\n");
}

static int g1_same(const G1 *a, const G1 *b) {
  return same(&a->x, &b->x) && same(&a->y, &b->y);
}

/* The ptMulC rows on G = (1, 2) and on the point at infinity (0, 0). The
   check of the domain text and one guest ptMul use the same 1 GiB arena of
   the evaluator, and a guest ptMul with k = 2^192 does not fit
   (Q-S8b2-8 (a), Q-S8b2-19 (a)). Thus the guest rows take k 0, 1, 0x1234,
   0xdeadbeef, 2^64 - 1 and 2^160 on G, and r - 1 on the point at infinity.
   The g1_mul rows take k 0, 1, 0x1234, 0xdeadbeef, r - 1 and 2^256 - 1 on
   G, and r - 1 on the point at infinity. BAD counts a wrong known answer of
   g1_mul: 0 G = (0, 0), 1 G = G and (r - 1) G = (1, p - 2). */
static void pt_rows(const char *r_less_one, const char *p_less_two, unsigned *bad) {
  G1 g;
  G1 inf;
  G1 neg;
  G1 out;
  Fe k[8];
  U256 e;
  size_t i;
  memset(&inf, 0, sizeof inf);
  fe_from_u64(&g.x, 1u);
  fe_from_u64(&g.y, 2u);
  fe_from_u64(&neg.x, 1u);
  fe_hex(&neg.y, p_less_two);
  fe_from_u64(&k[0], 0u);
  fe_from_u64(&k[1], 1u);
  fe_from_u64(&k[2], 0x1234u);
  fe_from_u64(&k[3], 0xdeadbeefu);
  fe_from_u64(&k[4], 0xffffffffffffffffu);
  fe_from_u64(&k[5], 0u);
  k[5].w[5] = 1u;
  fe_hex(&k[6], r_less_one);
  memset(k[7].w, 0xff, sizeof k[7].w);
  fe_to_u256(&e, &k[0]);
  g1_mul(&out, &g, &e);
  *bad += (unsigned)!g1_same(&out, &inf);
  fe_to_u256(&e, &k[1]);
  g1_mul(&out, &g, &e);
  *bad += (unsigned)!g1_same(&out, &g);
  fe_to_u256(&e, &k[6]);
  g1_mul(&out, &g, &e);
  *bad += (unsigned)!g1_same(&out, &neg);
  for (i = 0u; i < 6u; i++)
    pt_guest_row(&k[i], &g);
  pt_guest_row(&k[6], &inf);
  for (i = 0u; i < 4u; i++)
    pt_mul_row(&k[i], &g);
  pt_mul_row(&k[6], &g);
  pt_mul_row(&k[7], &g);
  pt_mul_row(&k[6], &inf);
}

/* The Fe of the 32 bytes B, the most significant byte first. */
static void be_fe(Fe *out, const unsigned char *b) {
  size_t i;
  for (i = 0u; i < BN_LIMBS; i++)
    out->w[BN_LIMBS - 1u - i] = (uint32_t)b[4u * i] << 24 | (uint32_t)b[4u * i + 1u] << 16 |
                                (uint32_t)b[4u * i + 2u] << 8 | (uint32_t)b[4u * i + 3u];
}

/* The 32 bytes of A, the most significant byte first (the inverse of be_fe). */
static void fe_be(unsigned char *b, const Fe *a) {
  size_t i;
  for (i = 0u; i < BN_LIMBS; i++) {
    uint32_t x = a->w[BN_LIMBS - 1u - i];
    b[4u * i] = (unsigned char)(x >> 24);
    b[4u * i + 1u] = (unsigned char)(x >> 16);
    b[4u * i + 2u] = (unsigned char)(x >> 8);
    b[4u * i + 3u] = (unsigned char)x;
  }
}

/* The Word of the 4 bytes B, the least significant byte first. */
static uint32_t le_word(const unsigned char *b) {
  return (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
}

/* A less F while A is F or more. A digest is less than 2^256 < 6 r: at most
   5 subtractions, as kcModR (Q-S8b2-13 (a)). */
static void fe_reduce(Fe *a, const Modulus *f) {
  while (!below(a, f)) {
    uint32_t borrow = 0u;
    size_t i;
    for (i = 0u; i < BN_LIMBS; i++) {
      uint64_t d = (uint64_t)a->w[i] - (uint64_t)f->w[i] - (uint64_t)borrow;
      a->w[i] = (uint32_t)d;
      borrow = (uint32_t)(d >> 63);
    }
  }
}

/* A kcBlock row (S8b2, Q-S8b2-11 (a)): the C pads the N bytes of MSG to one
   136-byte block (byte N gets 0x01, byte 135 gets 0x80), then gives the 17
   lanes (each lane lo, then hi) and keccak256 of MSG. N is 135 or less. */
static void kc_block_row(const unsigned char *msg, size_t n) {
  unsigned char block[136];
  unsigned char d[32];
  Fe h;
  size_t j;
  memset(block, 0, sizeof block);
  memcpy(block, msg, n);
  block[n] ^= 0x01u;
  block[135] ^= 0x80u;
  keccak256(msg, n, d);
  be_fe(&h, d);
  printf("test/crypto/keccak kcBlock");
  for (j = 0u; j < 17u; j++) {
    put_word(le_word(block + 8u * j));
    put_word(le_word(block + 8u * j + 4u));
  }
  put_fe(&h);
  printf(" => 1\n");
}

/* A kcHash row and a kcChal row on the five words A (S8b2, Q-S8b-6 (a)):
   keccak256 of the 160 bytes (each word 32 bytes, the most significant byte
   first), then the digest (kcHash) and the digest mod r (kcChal). */
static void kc_hash_rows(const Fe a[5]) {
  unsigned char msg[160];
  unsigned char d[32];
  Fe h;
  Fe e;
  size_t i;
  for (i = 0u; i < 5u; i++)
    fe_be(msg + 32u * i, &a[i]);
  keccak256(msg, sizeof msg, d);
  be_fe(&h, d);
  e = h;
  fe_reduce(&e, &BN254_FR);
  printf("test/crypto/keccak kcHash");
  for (i = 0u; i < 5u; i++)
    put_fe(&a[i]);
  put_fe(&h);
  printf(" => 1\ntest/crypto/keccak kcChal");
  for (i = 0u; i < 5u; i++)
    put_fe(&a[i]);
  put_fe(&e);
  printf(" => 1\n");
}

/* A kcSp row (S8c2): the message is N Words in stream order, Word i = X +
   i * 0x9e3779b9 mod 2^32, 4 bytes for each Word, the top byte first. The
   row gives N, X and keccak256 of the 4 N bytes as 8 Words, the top Word
   first. N is 160 or less. */
static void kc_sp_row(uint32_t n, uint32_t x) {
  unsigned char msg[640];
  unsigned char d[32];
  uint32_t i;
  for (i = 0u; i < n; i++) {
    uint32_t w = x + i * 0x9e3779b9u;
    msg[4u * i] = (unsigned char)(w >> 24);
    msg[4u * i + 1u] = (unsigned char)((w >> 16) & 0xffu);
    msg[4u * i + 2u] = (unsigned char)((w >> 8) & 0xffu);
    msg[4u * i + 3u] = (unsigned char)(w & 0xffu);
  }
  keccak256(msg, 4u * (size_t)n, d);
  printf("test/crypto/keccak kcSp");
  put_word(n);
  put_word(x);
  for (i = 0u; i < 8u; i++)
    put_word(((uint32_t)d[4u * i] << 24) | ((uint32_t)d[4u * i + 1u] << 16) | ((uint32_t)d[4u * i + 2u] << 8) | (uint32_t)d[4u * i + 3u]);
  printf(" => 1\n");
}

/* The keccak rows (S8b2, Q-S8b2-11 (a)): 4 kcBlock rows ("", "abc", 55 and
   135 bytes, byte i = i mod 256), then 3 kcHash and 3 kcChal rows: G, G and
   0x1234; 4 words on Fp and 1 on Fr from the generator; p - 1 four times and
   r - 1. BAD counts the wrong known answers of keccak256("") and
   keccak256("abc"). Then 13 kcSp rows (S8c2) with the Word counts 0, 1, 2,
   7, 8, 33, 34, 35, 67, 68, 69, 136 and 137: a block is 34 Words. */
static void kc_rows(Rng *rng, unsigned *bad) {
  static const char *const KNOWN[2][2] = {
      {"", "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"},
      {"abc", "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"}};
  static const uint32_t SP[13][2] = {{0u, 0x243f6a88u},  {1u, 0x85a308d3u},   {2u, 0x13198a2eu},  {7u, 0x03707344u},  {8u, 0xa4093822u},
                                     {33u, 0x299f31d0u}, {34u, 0x082efa98u},  {35u, 0xec4e6c89u}, {67u, 0x452821e6u}, {68u, 0x38d01377u},
                                     {69u, 0xbe5466cfu}, {136u, 0x34e90c6cu}, {137u, 0xc0ac29b7u}};
  unsigned char msg[135];
  unsigned char d[32];
  Fe h;
  Fe want;
  Fe a[5];
  size_t i;
  for (i = 0u; i < 2u; i++) {
    keccak256((const unsigned char *)KNOWN[i][0], strlen(KNOWN[i][0]), d);
    be_fe(&h, d);
    fe_hex(&want, KNOWN[i][1]);
    if (!same(&h, &want))
      (*bad)++;
  }
  for (i = 0u; i < sizeof msg; i++)
    msg[i] = (unsigned char)(i & 0xffu);
  kc_block_row((const unsigned char *)"", 0u);
  kc_block_row((const unsigned char *)"abc", 3u);
  kc_block_row(msg, 55u);
  kc_block_row(msg, 135u);
  memset(a, 0, sizeof a);
  a[0].w[0] = 1u;
  a[1].w[0] = 2u;
  a[2].w[0] = 1u;
  a[3].w[0] = 2u;
  a[4].w[0] = 0x1234u;
  kc_hash_rows(a);
  for (i = 0u; i < 4u; i++)
    fe_random(&a[i], rng, &BN254_FP);
  fe_random(&a[4], rng, &BN254_FR);
  kc_hash_rows(a);
  for (i = 0u; i < 4u; i++)
    fe_hex(&a[i], FP_LESS_ONE);
  fe_hex(&a[4], FR_LESS_ONE);
  kc_hash_rows(a);
  for (i = 0u; i < sizeof SP / sizeof SP[0]; i++)
    kc_sp_row(SP[i][0], SP[i][1]);
}

/* A psPermC row (S8b2, Q-S8b2-18 (a)): the state S, then poseidon_perm of
   S. */
static void ps_perm_row(const PoseidonParams *p, const Fe s[POSEIDON_WIDTH]) {
  Fe t[POSEIDON_WIDTH];
  size_t i;
  memcpy(t, s, sizeof t);
  poseidon_perm(t, p);
  printf("test/crypto/poseidon psPermC");
  for (i = 0u; i < POSEIDON_WIDTH; i++)
    put_fe(&s[i]);
  for (i = 0u; i < POSEIDON_WIDTH; i++)
    put_fe(&t[i]);
  printf(" => 1\n");
}

/* A psHashC row on A and B: element 0 of poseidon_perm of (0, A, B), then a
   psHashN row (the native poseidon2C, Q-S8b2-30 (a)) on the same values. When
   SPEC is 1, a psHashG row (the guest feMul) on the same values too. */
static void ps_hash_rows(const PoseidonParams *p, const Fe *a, const Fe *b, int spec) {
  Fe t[POSEIDON_WIDTH];
  fe_from_u64(&t[0], 0u);
  t[1] = *a;
  t[2] = *b;
  poseidon_perm(t, p);
  printf("test/crypto/poseidon psHashC");
  put_fe(a);
  put_fe(b);
  put_fe(&t[0]);
  printf(" => 1\n");
  printf("test/crypto/poseidon psHashN");
  put_fe(a);
  put_fe(b);
  put_fe(&t[0]);
  printf(" => 1\n");
  if (spec) {
    printf("test/crypto/poseidon psHashG");
    put_fe(a);
    put_fe(b);
    put_fe(&t[0]);
    printf(" => 1\n");
  }
}

/* A psHashD row on A and B (S8b2, Q-S8b2-30 (a)): the native poseidon2C and
   the guest poseidon2 (the specification) must give the same value. The row
   has no C value. */
static void ps_direct_row(const Fe *a, const Fe *b) {
  printf("test/crypto/poseidon psHashD");
  put_fe(a);
  put_fe(b);
  printf(" => 1\n");
}

/* The Poseidon rows (S8b2, Q-S8b2-18 (a)): 5 psPermC rows ((0, 1, 2),
   (0, 0, 0), (r - 1, r - 1, r - 1) and 2 generator states), 3 psHashC rows
   ((1, 2), (0, 0) and 1 generator pair), a psHashN row after each psHashC
   row, 1 psHashG row on (1, 2) and 3 psHashD rows ((0, 0), (1, 2),
   (r - 1, r - 1); Q-S8b2-30 (a)). BAD counts a wrong known answer: element 0 of the permutation of (0, 1, 2) is
   0x115cc0f5..189a (circomlib Poseidon of 1 and 2). */
static void ps_rows(Rng *rng, unsigned *bad) {
  static PoseidonParams p;
  static const Fe KNOWN = {{0x4417189au, 0x9e19607au, 0x74324551u, 0x2a3617f2u, 0x9662e9cfu, 0x3df64c6bu, 0xe7d69041u,
                            0x115cc0f5u}};
  Fe s[POSEIDON_WIDTH];
  Fe t[POSEIDON_WIDTH];
  Fe a;
  Fe b;
  size_t i;
  size_t k;
  poseidon_params(&p, &BN254_FR);
  for (i = 0u; i < POSEIDON_WIDTH; i++)
    fe_from_u64(&s[i], (uint64_t)i);
  memcpy(t, s, sizeof t);
  poseidon_perm(t, &p);
  *bad += (unsigned)!same(&t[0], &KNOWN);
  ps_perm_row(&p, s);
  for (i = 0u; i < POSEIDON_WIDTH; i++)
    fe_from_u64(&s[i], 0u);
  ps_perm_row(&p, s);
  for (i = 0u; i < POSEIDON_WIDTH; i++)
    fe_hex(&s[i], FR_LESS_ONE);
  ps_perm_row(&p, s);
  for (k = 0u; k < 2u; k++) {
    for (i = 0u; i < POSEIDON_WIDTH; i++)
      fe_random(&s[i], rng, &BN254_FR);
    ps_perm_row(&p, s);
  }
  fe_from_u64(&a, 1u);
  fe_from_u64(&b, 2u);
  ps_hash_rows(&p, &a, &b, 1);
  fe_from_u64(&a, 0u);
  fe_from_u64(&b, 0u);
  ps_hash_rows(&p, &a, &b, 0);
  fe_random(&a, rng, &BN254_FR);
  fe_random(&b, rng, &BN254_FR);
  ps_hash_rows(&p, &a, &b, 0);
  fe_from_u64(&a, 0u);
  fe_from_u64(&b, 0u);
  ps_direct_row(&a, &b);
  fe_from_u64(&a, 1u);
  fe_from_u64(&b, 2u);
  ps_direct_row(&a, &b);
  fe_hex(&a, FR_LESS_ONE);
  fe_hex(&b, FR_LESS_ONE);
  ps_direct_row(&a, &b);
}

/* The Schnorr rows and the domain fixtures (S8b2, Q-S8b-6 (a), Q-S8b2-3 (a),
   Q-S8b2-22 (a), Q-S8b2-25 (a)). poseidon2(A, B) is element 0 of
   poseidon_perm of (0, A, B). */
static void sc_p2(Fe *out, const PoseidonParams *p, const Fe *a, const Fe *b) {
  Fe t[POSEIDON_WIDTH];
  fe_from_u64(&t[0], 0u);
  t[1] = *a;
  t[2] = *b;
  poseidon_perm(t, p);
  *out = t[0];
}

/* The message word of tag T on X and Y: poseidon2(T, poseidon2(X, Y)), as
   msWord. */
static void sc_msg_word(Fe *out, const PoseidonParams *p, uint64_t t, const Fe *x, const Fe *y) {
  Fe tag;
  Fe in;
  fe_from_u64(&tag, t);
  sc_p2(&in, p, x, y);
  sc_p2(out, p, &tag, &in);
}

/* msFill (tag 0) and msAmend (tag 1) on the Nat values X and Y. */
static void sc_msg_pair(Fe *out, const PoseidonParams *p, uint64_t t, uint64_t x, uint64_t y) {
  Fe a;
  Fe b;
  fe_from_u64(&a, x);
  fe_from_u64(&b, y);
  sc_msg_word(out, p, t, &a, &b);
}

/* msWithdraw (tag 2): kh = poseidon2(x mod r, y mod r) on the canonical
   coordinates of PK, then poseidon2(TOK, poseidon2(AMT, H)). */
static void sc_msg_withdraw(Fe *out, const PoseidonParams *p, const G1 *pk, uint64_t tok, uint64_t amt,
                            uint64_t h) {
  Fe x = pk->x;
  Fe y = pk->y;
  Fe kh;
  Fe a;
  Fe b;
  Fe c;
  fe_reduce(&x, &BN254_FR);
  fe_reduce(&y, &BN254_FR);
  sc_p2(&kh, p, &x, &y);
  fe_from_u64(&a, amt);
  fe_from_u64(&b, h);
  sc_p2(&c, p, &a, &b);
  fe_from_u64(&a, tok);
  sc_p2(&b, p, &a, &c);
  sc_msg_word(out, p, 2u, &kh, &b);
}

/* msIntent (tag 3) on V = nf, tin, tout, st, ws, wl, dl: nf and the
   right-nested chain poseidon2(tin, poseidon2(tout, ... poseidon2(wl, dl))). */
static void sc_msg_intent(Fe *out, const PoseidonParams *p, const uint64_t v[7]) {
  Fe c;
  Fe a;
  Fe nf;
  size_t i;
  fe_from_u64(&c, v[6]);
  for (i = 6u; i > 1u; i--) {
    Fe t = c;
    fe_from_u64(&a, v[i - 1u]);
    sc_p2(&c, p, &a, &t);
  }
  fe_from_u64(&nf, v[0]);
  sc_msg_word(out, p, 3u, &nf, &c);
}

/* OUT = K G, G = (1, 2). */
static void sc_mul_g(G1 *out, const Fe *k) {
  G1 g;
  U256 u;
  fe_from_u64(&g.x, 1u);
  fe_from_u64(&g.y, 2u);
  fe_to_u256(&u, k);
  g1_mul(out, &g, &u);
}

/* The key of SK: PK = SK G (Q-S8b2-22 (a): fxKeyN = n G). */
static void sc_key(G1 *pk, uint64_t sk) {
  Fe k;
  fe_from_u64(&k, sk);
  sc_mul_g(pk, &k);
}

/* The signature (R, S) by SK on M (Q-S8b2-22 (a)): nonce = keccak256(sk, m)
   mod r, R = nonce G, e = keccak256(R.x, R.y, P.x, P.y, m) mod r
   (Q-S8b-6 (a)), s = nonce + e sk mod r. Each word is 32 bytes, the most
   significant byte first. */
static void sc_sign(G1 *rp, Fe *s, uint64_t sk, const Fe *m) {
  unsigned char buf[160];
  unsigned char dg[32];
  G1 pk;
  Fe k;
  Fe nonce;
  Fe e;
  Fe es;
  sc_key(&pk, sk);
  fe_from_u64(&k, sk);
  fe_be(buf, &k);
  fe_be(buf + 32, m);
  keccak256(buf, 64u, dg);
  be_fe(&nonce, dg);
  fe_reduce(&nonce, &BN254_FR);
  sc_mul_g(rp, &nonce);
  fe_be(buf, &rp->x);
  fe_be(buf + 32, &rp->y);
  fe_be(buf + 64, &pk.x);
  fe_be(buf + 96, &pk.y);
  fe_be(buf + 128, m);
  keccak256(buf, 160u, dg);
  be_fe(&e, dg);
  fe_reduce(&e, &BN254_FR);
  fe_mul(&es, &e, &k, &BN254_FR);
  fe_add(s, &nonce, &es, &BN254_FR);
}

/* A R mod F, R = 2^256 (1 doubled 256 times): the Montgomery form of a Pt1
   coordinate. */
static void sc_mont(Fe *out, const Fe *a, const Modulus *f) {
  Fe r;
  size_t i;
  fe_from_u64(&r, 1u);
  for (i = 0u; i < 256u; i++) {
    Fe t = r;
    fe_add(&r, &t, &t, f);
  }
  fe_mul(out, a, &r, f);
}

/* Q as 16 Words: x, then y, each in Montgomery form. */
static void put_pt(const G1 *q) {
  Fe x;
  sc_mont(&x, &q->x, &BN254_FP);
  put_fe(&x);
  sc_mont(&x, &q->y, &BN254_FP);
  put_fe(&x);
}

static void put_nat(uint64_t n) {
  Fe a;
  fe_from_u64(&a, n);
  put_fe(&a);
}

/* The fixture def fxNAME N TAIL of Q (a Pt1 in Montgomery form). */
static void fx_pt(const char *name, unsigned n, const char *tail, const G1 *q) {
  Fe x;
  printf("def fx%s%u%s : Pt1 := pt1 (fe", name, n, tail);
  sc_mont(&x, &q->x, &BN254_FP);
  put_fe(&x);
  printf(") (fe");
  sc_mont(&x, &q->y, &BN254_FP);
  put_fe(&x);
  printf(")\n");
}

/* The fixture defs fxNAME N R (a Pt1) and fxNAME N S (a canonical Fr): the
   signature by key N on M. */
static void fx_sig(const char *name, unsigned n, const Fe *m) {
  G1 rp;
  Fe s;
  sc_sign(&rp, &s, n, m);
  fx_pt(name, n, "R", &rp);
  printf("def fx%s%uS : Fr := fe", name, n);
  put_fe(&s);
  printf("\n");
}

/* The intentA message of examples/spend.lang: nf, tin, tout, st, ws, wl, dl. */
static const uint64_t SC_INTENT[7] = {1u, 1u, 2u, 4u, 1u, 1u, 5u};

/* Only fixed public test vectors for test/demo/scenario.lang. Keep the
   domain fixture block and the existing first fill unchanged. */
static void demo_fixtures(void) {
  static PoseidonParams p;
  static const uint64_t second[7] = {2u, 1u, 2u, 4u, 1u, 1u, 2u};
  Fe m;
  unsigned key;
  poseidon_params(&p, &BN254_FR);
  sc_msg_intent(&m, &p, second);
  fx_sig("DemoOwner", 2u, &m);
  sc_msg_pair(&m, &p, 0u, 3u, 4u);
  for (key = 1u; key <= 3u; key++)
    fx_sig("DemoFill", key, &m);
}

/* `cryptotool fixtures` (Q-S8b2-4 (a)): the fixture block of
   domain/domain.lang, the two @FIX@ lines too. test/gate.sh compares the
   block with this print. The keys 1, 2, 3, 4, 7 and 9 of the examples, and
   one signature for each signed (key, message) pair of examples/params.lang
   and examples/spend.lang. */
static void fixtures(void) {
  static PoseidonParams p;
  static const unsigned KEY[6] = {1u, 2u, 3u, 4u, 7u, 9u};
  static const uint64_t WD[4][2] = {{3u, 1u}, {3u, 3u}, {3u, 4u}, {6u, 1u}};
  static const char *const WD_NAME[4] = {"WdOne", "WdThree", "WdFour", "WdSix"};
  G1 pk;
  Fe m;
  size_t i;
  poseidon_params(&p, &BN254_FR);
  puts("-- @FIX@ begin");
  puts("-- The Schnorr fixtures (S8b2, Q-S8b2-4 (a), Q-S8b2-22 (a)). Do not edit this");
  puts("-- block: `cryptotool fixtures` prints it, and test/gate.sh compares the two.");
  puts("-- fxKeyN = n G. fxMN R and fxMN S are the signature by key N on message M:");
  puts("-- Amend = msAmend 9 3, Fill = msFill 1 2, Intent = msIntent of intentA,");
  puts("-- WdOne, WdThree, WdFour, WdSix = msWithdraw fxKey1 1 of (3, 1), (3, 3),");
  puts("-- (3, 4), (6, 1). OutK = msOutput 1 2 and OutThreeK = msOutput 1 3 (S8d).");
  for (i = 0u; i < 6u; i++) {
    sc_key(&pk, KEY[i]);
    fx_pt("Key", KEY[i], "", &pk);
  }
  sc_msg_pair(&m, &p, 1u, 9u, 3u);
  fx_sig("Amend", 1u, &m);
  fx_sig("Amend", 2u, &m);
  sc_msg_pair(&m, &p, 0u, 1u, 2u);
  fx_sig("Fill", 3u, &m);
  fx_sig("Fill", 4u, &m);
  sc_msg_intent(&m, &p, SC_INTENT);
  fx_sig("Intent", 7u, &m);
  sc_key(&pk, 1u);
  for (i = 0u; i < 4u; i++) {
    sc_msg_withdraw(&m, &p, &pk, 1u, WD[i][0], WD[i][1]);
    fx_sig(WD_NAME[i], 1u, &m);
    fx_sig(WD_NAME[i], 2u, &m);
  }
  sc_msg_pair(&m, &p, 4u, 1u, 2u);
  for (i = 0u; i < 4u; i++)
    fx_sig("OutK", KEY[i], &m);
  sc_msg_pair(&m, &p, 4u, 1u, 3u);
  fx_sig("OutThreeK", 4u, &m);
  puts("-- @FIX@ end");
}

/* A schnorr.lang row: NAME, then P and R (Montgomery form), S and M. Each row
   also gives a scTwin row on the same Words (S8b2, Q-S8b2-36 (a)). */
static void sc_row(const char *name, const G1 *pk, const G1 *rp, const Fe *s, const Fe *m) {
  printf("test/crypto/schnorr %s", name);
  put_pt(pk);
  put_pt(rp);
  put_fe(s);
  put_fe(m);
  printf(" => 1\n");
  printf("test/crypto/schnorr scTwin");
  put_pt(pk);
  put_pt(rp);
  put_fe(s);
  put_fe(m);
  printf(" => 1\n");
}

/* The scTwin row for R at the point at infinity (S8b2, Q-S8b2-43 (a)): R =
   (0, 0), e = keccak256(0, 0, P.x, P.y, m) mod r (Q-S8b-6 (a)), s = e sk
   mod r, thus s G = e P. The row has no scYes line: it says only that
   schnorrCheckC and schnorrCheck give the same result on these Words. */
static void sc_inf_row(uint64_t sk, const Fe *m) {
  unsigned char buf[160];
  unsigned char dg[32];
  G1 pk;
  G1 inf;
  Fe k;
  Fe e;
  Fe s;
  sc_key(&pk, sk);
  memset(&inf, 0, sizeof inf);
  fe_from_u64(&k, sk);
  fe_be(buf, &inf.x);
  fe_be(buf + 32, &inf.y);
  fe_be(buf + 64, &pk.x);
  fe_be(buf + 96, &pk.y);
  fe_be(buf + 128, m);
  keccak256(buf, 160u, dg);
  be_fe(&e, dg);
  fe_reduce(&e, &BN254_FR);
  fe_mul(&s, &e, &k, &BN254_FR);
  printf("test/crypto/schnorr scTwin");
  put_pt(&pk);
  put_pt(&inf);
  put_fe(&s);
  put_fe(m);
  printf(" => 1\n");
}

/* The Schnorr rows (S8b2, Q-S8b2-23 (a)): scYes on the signature by key 3 on
   the Fill message (fxFill3); scNo on s + 1, m + 1, R off the curve, P off
   the curve, P at infinity and s = r; the scTwin row for R at infinity
   (Q-S8b2-43 (a)); then 4 message rows (the messages of the fixtures), each
   with the C value. */
static void sc_rows(void) {
  static PoseidonParams p;
  G1 pk;
  G1 rp;
  G1 bad;
  Fe s;
  Fe m;
  Fe t;
  Fe one;
  size_t i;
  poseidon_params(&p, &BN254_FR);
  fe_from_u64(&one, 1u);
  sc_key(&pk, 3u);
  sc_msg_pair(&m, &p, 0u, 1u, 2u);
  sc_sign(&rp, &s, 3u, &m);
  sc_row("scYes", &pk, &rp, &s, &m);
  fe_add(&t, &s, &one, &BN254_FR);
  sc_row("scNo", &pk, &rp, &t, &m);
  fe_add(&t, &m, &one, &BN254_FR);
  sc_row("scNo", &pk, &rp, &s, &t);
  bad = rp;
  fe_add(&bad.y, &rp.y, &one, &BN254_FP);
  sc_row("scNo", &pk, &bad, &s, &m);
  bad = pk;
  fe_add(&bad.y, &pk.y, &one, &BN254_FP);
  sc_row("scNo", &bad, &rp, &s, &m);
  memset(&bad, 0, sizeof bad);
  sc_row("scNo", &bad, &rp, &s, &m);
  memcpy(t.w, BN254_FR.w, sizeof t.w);
  sc_row("scNo", &pk, &rp, &t, &m);
  sc_inf_row(3u, &m);
  printf("test/crypto/schnorr scMsgFill");
  put_nat(1u);
  put_nat(2u);
  put_fe(&m);
  printf(" => 1\n");
  sc_msg_pair(&m, &p, 1u, 9u, 3u);
  printf("test/crypto/schnorr scMsgAmend");
  put_nat(9u);
  put_nat(3u);
  put_fe(&m);
  printf(" => 1\n");
  sc_key(&pk, 1u);
  sc_msg_withdraw(&m, &p, &pk, 1u, 3u, 1u);
  printf("test/crypto/schnorr scMsgWd");
  put_pt(&pk);
  put_nat(1u);
  put_nat(3u);
  put_nat(1u);
  put_fe(&m);
  printf(" => 1\n");
  sc_msg_intent(&m, &p, SC_INTENT);
  printf("test/crypto/schnorr scMsgIntent");
  for (i = 0u; i < 7u; i++)
    put_nat(SC_INTENT[i]);
  put_fe(&m);
  printf(" => 1\n");
}

/* S8c G1 (D9): the self checks of the pairing oracle of crypto/pairing.h.
   The checks print nothing. BAD counts each wrong result. The order is the
   order of the layers: the tower, G2 and the subgroup test, the pairing,
   the exponents, the bytes of EIP-197. */

/* A natural number of BIG limbs of 32 bits, the least significant limb
   first. Each operation is modulo 2^(32 BIG). p^4 has 1016 bits, thus each
   value of the checks fits. */
#define BIG 34u

typedef struct {
  uint32_t w[BIG];
} Big;

static void big_u64(Big *out, uint64_t n) {
  memset(out, 0, sizeof *out);
  out->w[0] = (uint32_t)n;
  out->w[1] = (uint32_t)(n >> 32);
}

static void big_mod(Big *out, const Modulus *f) {
  memset(out, 0, sizeof *out);
  memcpy(out->w, f->w, sizeof f->w);
}

static int big_same(const Big *a, const Big *b) {
  return memcmp(a->w, b->w, sizeof a->w) == 0;
}

/* OUT can be A or B. */
static void big_add(Big *out, const Big *a, const Big *b) {
  uint64_t c = 0u;
  size_t i;
  for (i = 0u; i < BIG; i++) {
    c += (uint64_t)a->w[i] + (uint64_t)b->w[i];
    out->w[i] = (uint32_t)c;
    c >>= 32;
  }
}

/* OUT can be A or B. */
static void big_sub(Big *out, const Big *a, const Big *b) {
  uint64_t borrow = 0u;
  size_t i;
  for (i = 0u; i < BIG; i++) {
    uint64_t d = (uint64_t)a->w[i] - (uint64_t)b->w[i] - borrow;
    out->w[i] = (uint32_t)d;
    borrow = (d >> 32) & 1u;
  }
}

/* OUT can be A or B. */
static void big_mul(Big *out, const Big *a, const Big *b) {
  Big r;
  size_t i;
  size_t j;
  memset(&r, 0, sizeof r);
  for (i = 0u; i < BIG; i++) {
    uint64_t c = 0u;
    for (j = 0u; i + j < BIG; j++) {
      c += (uint64_t)a->w[i] * (uint64_t)b->w[j] + (uint64_t)r.w[i + j];
      r.w[i + j] = (uint32_t)c;
      c >>= 32;
    }
  }
  *out = r;
}

/* OUT = C[0] + C[1] X + C[2] X^2 + C[3] X^3 + C[4] X^4. */
static void big_poly(Big *out, const Big *x, const uint64_t c[5]) {
  Big r;
  Big t;
  size_t i = 5u;
  big_u64(&r, 0u);
  while (i > 0u) {
    i--;
    big_mul(&r, &r, x);
    big_u64(&t, c[i]);
    big_add(&r, &r, &t);
  }
  *out = r;
}

/* The count of the limbs of A, less the high limbs that are 0. */
static size_t big_limbs(const Big *a) {
  size_t n = BIG;
  while (n > 0u && a->w[n - 1u] == 0u)
    n--;
  return n;
}

/* The count of the one bits of N. */
static unsigned pr_ones(uint64_t n) {
  unsigned c = 0u;
  while (n != 0u) {
    c += (unsigned)(n & 1u);
    n >>= 1;
  }
  return c;
}

/* A^E for the N limbs at E, the least significant limb first: one product
   A A for each bit and one more product for each one bit. This is the plain
   power. The checks compare it with the fast forms of pairing.c, thus it
   does not call fp12_sqr. */
static void pr_pow(Fp12 *out, const Fp12 *a, const uint32_t *e, size_t n) {
  Fp12 r;
  size_t i = 32u * n;
  fp12_one(&r);
  while (i > 0u) {
    i--;
    fp12_mul(&r, &r, &r);
    if (((e[i / 32u] >> (i % 32u)) & 1u) != 0u)
      fp12_mul(&r, &r, a);
  }
  *out = r;
}

/* The modulus F as a U256. */
static void pr_modulus(U256 *out, const Modulus *f) {
  size_t i;
  for (i = 0u; i < 4u; i++)
    out->limb[i] = (uint64_t)f->w[2u * i] | (uint64_t)f->w[2u * i + 1u] << 32;
}

/* OUT = A + p as 8 limbs, with no reduction: a value that is p or more. */
static void pr_plus_p(Fe *out, const Fe *a) {
  uint64_t c = 0u;
  size_t i;
  for (i = 0u; i < BN_LIMBS; i++) {
    c += (uint64_t)a->w[i] + (uint64_t)BN254_FP.w[i];
    out->w[i] = (uint32_t)c;
    c >>= 32;
  }
}

/* The Fp12 value with the parts 1 to 12. */
static void pr_sample(Fp12 *out) {
  Fp2 *c[6];
  size_t i;
  c[0] = &out->a.c0;
  c[1] = &out->a.c1;
  c[2] = &out->a.c2;
  c[3] = &out->b.c0;
  c[4] = &out->b.c1;
  c[5] = &out->b.c2;
  for (i = 0u; i < 6u; i++) {
    fe_from_u64(&c[i]->c0, (uint64_t)(2u * i + 1u));
    fe_from_u64(&c[i]->c1, (uint64_t)(2u * i + 2u));
  }
}

/* The constant 3 / xi of the twist, by the public Fp2 functions (pairing.c
   keeps its constant private). */
static void pr_b2(Fp2 *out) {
  Fp2 xi;
  Fe three;
  fe_from_u64(&xi.c0, 9u);
  fe_from_u64(&xi.c1, 1u);
  fe_from_u64(&three, 3u);
  fp2_inv(&xi, &xi);
  fp2_mul_fe(out, &xi, &three);
}

/* 1 when y^2 = x^3 + 3 / xi at Q. */
static int pr_on_twist(const G2 *q) {
  Fp2 b2;
  Fp2 l;
  Fp2 r;
  pr_b2(&b2);
  fp2_sqr(&l, &q->y);
  fp2_sqr(&r, &q->x);
  fp2_mul(&r, &r, &q->x);
  fp2_add(&r, &r, &b2);
  return fp2_eq(&l, &r);
}

/* 1 when R Q is the point at infinity. BAD goes up when g2_in_subgroup(Q)
   does not give the same answer (Q-S8c-6). */
static int pr_order(const G2 *q, const U256 *r, unsigned *bad) {
  G2 t;
  int in;
  g2_mul(&t, q, r);
  in = g2_is_infinity(&t) != 0;
  if ((g2_in_subgroup(q) != 0) != in)
    (*bad)++;
  return in;
}

/* The 192 bytes of the pair (P, Q) in the EIP-197 order: the u part of each
   G2 coordinate is first. */
static void pr_pair_be(unsigned char *b, const G1 *p, const G2 *q) {
  fe_be(b, &p->x);
  fe_be(b + 32, &p->y);
  fe_be(b + 64, &q->x.c1);
  fe_be(b + 96, &q->x.c0);
  fe_be(b + 128, &q->y.c1);
  fe_be(b + 160, &q->y.c0);
}

/* The tower. A is the sample value. A inv(A) = 1. The p power map 12 times
   gives A, and 6 times gives fp12_conj(A). fp12_frob(A) = A^p and
   fp12_pow_u64(A, x) = A^x by the plain power. fp12_sqr(A) = A A.
   fp12_mul_line is the product with the full form of the line value.
   fp2_mul_xi is the product with 9 + u. Then 2 properties of bn254.c that
   pairing.c uses: fe_from_u64 clears each high limb, and fe_neg of 0 is
   0. */
static void pr_tower(unsigned *bad) {
  static const uint32_t X[2] = {(uint32_t)PAIRING_X, (uint32_t)(PAIRING_X >> 32)};
  Fp12 a;
  Fp12 t;
  Fp12 u;
  Fp12 full;
  Line l;
  Fp2 xi;
  Fp2 s;
  Fp2 s2;
  Fe z;
  Fe want;
  size_t i;
  pr_sample(&a);
  fp12_inv(&t, &a);
  fp12_mul(&t, &t, &a);
  if (!fp12_is_one(&t))
    (*bad)++;
  t = a;
  for (i = 0u; i < 12u; i++) {
    fp12_frob(&t, &t);
    if (i == 5u) {
      fp12_conj(&u, &a);
      if (!fp12_eq(&t, &u))
        (*bad)++;
    }
  }
  if (!fp12_eq(&t, &a))
    (*bad)++;
  fp12_frob(&t, &a);
  pr_pow(&u, &a, BN254_FP.w, BN_LIMBS);
  if (!fp12_eq(&t, &u))
    (*bad)++;
  fp12_pow_u64(&t, &a, PAIRING_X);
  pr_pow(&u, &a, X, 2u);
  if (!fp12_eq(&t, &u))
    (*bad)++;
  fp12_sqr(&t, &a);
  fp12_mul(&u, &a, &a);
  if (!fp12_eq(&t, &u))
    (*bad)++;
  fe_from_u64(&l.c0.c0, 3u);
  fe_from_u64(&l.c0.c1, 4u);
  fe_from_u64(&l.c1.c0, 5u);
  fe_from_u64(&l.c1.c1, 6u);
  fe_from_u64(&l.c3.c0, 7u);
  fe_from_u64(&l.c3.c1, 8u);
  memset(&full, 0, sizeof full);
  full.a.c0 = l.c0;
  full.b.c0 = l.c1;
  full.b.c1 = l.c3;
  fp12_mul_line(&t, &a, &l);
  fp12_mul(&u, &a, &full);
  if (!fp12_eq(&t, &u))
    (*bad)++;
  fe_from_u64(&xi.c0, 9u);
  fe_from_u64(&xi.c1, 1u);
  fe_from_u64(&s.c0, 5u);
  fe_from_u64(&s.c1, 7u);
  fp2_mul_xi(&s2, &s);
  fp2_mul(&xi, &xi, &s);
  if (!fp2_eq(&s2, &xi))
    (*bad)++;
  memset(&z, 0xff, sizeof z);
  fe_from_u64(&z, 5u);
  memset(&want, 0, sizeof want);
  want.w[0] = 5u;
  if (!same(&z, &want))
    (*bad)++;
  want.w[0] = 0u;
  fe_neg(&z, &want, &BN254_FP);
  if (!same(&z, &want))
    (*bad)++;
}

/* G2 and the subgroup test. The generator G is on the twist, r G is the
   point at infinity, and the p power map of G is p G. The sums 5 G + 7 G,
   G + G, G + (-G) and G + infinity are correct. Then 4 points R of the
   twist with x = n + u (n = 1, 2, ...): for R, for R + 5 G, for 7 G and
   for the point at infinity, g2_in_subgroup(Q) is 1 only when r Q is the
   point at infinity. One R or more is not in the subgroup (if not, the
   check has no force). For the first R, (2 p - r) R is in the subgroup:
   the twist has r (2 p - r) points. OUTSIDE gets an R that is not in the
   subgroup. */
static void pr_group(G2 *outside, unsigned *bad) {
  G2 g;
  G2 g5;
  G2 g7;
  G2 inf;
  G2 pt;
  G2 t;
  G2 u;
  Fp2 b2;
  Fp2 rhs;
  U256 r;
  U256 p;
  U256 h;
  U256 k;
  uint64_t n;
  unsigned found = 0u;
  unsigned out_n = 0u;
  pr_modulus(&r, &BN254_FR);
  pr_modulus(&p, &BN254_FP);
  memset(&inf, 0, sizeof inf);
  *outside = inf;
  g2_generator(&g);
  if (g2_is_infinity(&g) || !pr_on_twist(&g) || !g2_on_curve(&g))
    (*bad)++;
  if (!pr_order(&g, &r, bad))
    (*bad)++;
  g2_psi(&t, &g);
  if (g2_is_infinity(&t) || !pr_on_twist(&t))
    (*bad)++;
  g2_mul(&u, &g, &p);
  if (!g2_eq(&t, &u))
    (*bad)++;
  u256_from_u64(&k, 5u);
  g2_mul(&g5, &g, &k);
  u256_from_u64(&k, 7u);
  g2_mul(&g7, &g, &k);
  u256_from_u64(&k, 12u);
  g2_mul(&u, &g, &k);
  g2_add(&t, &g5, &g7);
  if (!g2_eq(&t, &u))
    (*bad)++;
  u256_from_u64(&k, 2u);
  g2_mul(&u, &g, &k);
  g2_add(&t, &g, &g);
  if (!g2_eq(&t, &u) || !pr_on_twist(&t))
    (*bad)++;
  g2_neg(&u, &g);
  g2_add(&t, &g, &u);
  if (!g2_is_infinity(&t))
    (*bad)++;
  g2_add(&t, &g, &inf);
  g2_add(&u, &inf, &g);
  if (!g2_eq(&t, &g) || !g2_eq(&u, &g))
    (*bad)++;
  pr_b2(&b2);
  u256_add(&h, &p, &p);
  u256_sub(&h, &h, &r);
  for (n = 1u; n <= 64u && found < 4u; n++) {
    fe_from_u64(&pt.x.c0, n);
    fe_from_u64(&pt.x.c1, 1u);
    fp2_sqr(&rhs, &pt.x);
    fp2_mul(&rhs, &rhs, &pt.x);
    fp2_add(&rhs, &rhs, &b2);
    if (fp2_sqrt(&pt.y, &rhs)) {
      found++;
      if (!pr_on_twist(&pt) || !g2_on_curve(&pt))
        (*bad)++;
      if (!pr_order(&pt, &r, bad)) {
        out_n++;
        *outside = pt;
      }
      g2_add(&t, &pt, &g5);
      (void)pr_order(&t, &r, bad);
      if (found == 1u) {
        g2_mul(&t, &pt, &h);
        if (g2_is_infinity(&t) || !pr_order(&t, &r, bad))
          (*bad)++;
      }
    }
  }
  if (found != 4u || out_n == 0u)
    (*bad)++;
  if (!pr_order(&g7, &r, bad))
    (*bad)++;
  if (!pr_order(&inf, &r, bad))
    (*bad)++;
}

/* The pairing, with G1 = (1, 2) and G2 the generator of G2. The Miller
   loop value is 1 when a point is the point at infinity. E = e(G1, G2) is
   not 1, and E^r = 1 by the plain power. e(5 G1, 7 G2) = E^35.
   e(5 G1, G2) = e(G1, 5 G2) = E^5. pairing_check gives 1 for (G1, G2),
   (-G1, G2), 0 for (G1, G2) only, and 1 for no pair. */
static void pr_pairing(unsigned *bad) {
  static const uint32_t K5[1] = {5u};
  static const uint32_t K35[1] = {35u};
  G1 g1;
  G1 n1;
  G1 p5;
  G1 inf1;
  G2 g2;
  G2 q5;
  G2 q7;
  G2 inf2;
  Fp12 e;
  Fp12 t;
  Fp12 u;
  Pair pairs[2];
  U256 k;
  fe_from_u64(&g1.x, 1u);
  fe_from_u64(&g1.y, 2u);
  n1 = g1;
  fe_neg(&n1.y, &g1.y, &BN254_FP);
  memset(&inf1, 0, sizeof inf1);
  memset(&inf2, 0, sizeof inf2);
  g2_generator(&g2);
  u256_from_u64(&k, 5u);
  g1_mul(&p5, &g1, &k);
  g2_mul(&q5, &g2, &k);
  u256_from_u64(&k, 7u);
  g2_mul(&q7, &g2, &k);
  pairing_miller(&t, &inf1, &g2);
  if (!fp12_is_one(&t))
    (*bad)++;
  pairing_miller(&t, &g1, &inf2);
  if (!fp12_is_one(&t))
    (*bad)++;
  pairing(&e, &g1, &g2);
  if (fp12_is_one(&e))
    (*bad)++;
  pr_pow(&t, &e, BN254_FR.w, BN_LIMBS);
  if (!fp12_is_one(&t))
    (*bad)++;
  pairing(&t, &p5, &q7);
  pr_pow(&u, &e, K35, 1u);
  if (!fp12_eq(&t, &u))
    (*bad)++;
  pairing(&t, &p5, &g2);
  pairing(&u, &g1, &q5);
  if (!fp12_eq(&t, &u))
    (*bad)++;
  pr_pow(&u, &e, K5, 1u);
  if (!fp12_eq(&t, &u))
    (*bad)++;
  pairs[0].p = g1;
  pairs[0].q = g2;
  pairs[1].p = n1;
  pairs[1].q = g2;
  if (pairing_check(pairs, 2u) != 1)
    (*bad)++;
  if (pairing_check(pairs, 1u) != 0)
    (*bad)++;
  if (pairing_check(pairs, 0u) != 1)
    (*bad)++;
}

/* The exponents, as natural numbers. With x = PAIRING_X: p and r are the
   BN polynomials 36 x^4 + 36 x^3 + 24 x^2 + 6 x + 1 and 36 x^4 + 36 x^3 +
   18 x^2 + 6 x + 1; 6 x + 2 = 2^64 + PAIRING_LOOP_LOW, and
   PAIRING_LOOP_LOW has 36 one bits. The exponent of the hard part is
   e = p^3 + (6 x^2 + 1) p^2 + p - (12 x + 18 x^2 + 36 x^3) p - (2 + 18 x +
   30 x^2 + 36 x^3): e r = p^4 - p^2 + 1, and pairing_final_hard(M) = M^e
   by the plain power (Q-S8c-7), M = the easy part of the Miller loop value
   of (G1, G2). */
static void pr_chain(unsigned *bad) {
  static const uint64_t CP[5] = {1u, 6u, 24u, 36u, 36u};
  static const uint64_t CR[5] = {1u, 6u, 18u, 36u, 36u};
  static const uint64_t CLOOP[5] = {2u, 6u, 0u, 0u, 0u};
  static const uint64_t C2[5] = {1u, 0u, 6u, 0u, 0u};
  static const uint64_t C1[5] = {0u, 12u, 18u, 36u, 0u};
  static const uint64_t C0[5] = {2u, 18u, 30u, 36u, 0u};
  Big x;
  Big p;
  Big r;
  Big p2;
  Big p3;
  Big p4;
  Big e;
  Big t;
  Big one;
  Big lhs;
  Big rhs;
  G1 g1;
  G2 g2;
  Fp12 f;
  Fp12 m;
  Fp12 hard;
  Fp12 plain;
  big_u64(&x, PAIRING_X);
  big_mod(&p, &BN254_FP);
  big_mod(&r, &BN254_FR);
  big_poly(&t, &x, CP);
  if (!big_same(&t, &p))
    (*bad)++;
  big_poly(&t, &x, CR);
  if (!big_same(&t, &r))
    (*bad)++;
  big_poly(&t, &x, CLOOP);
  big_u64(&lhs, PAIRING_LOOP_LOW);
  lhs.w[2] = 1u;
  if (!big_same(&t, &lhs))
    (*bad)++;
  if (pr_ones(PAIRING_LOOP_LOW) != 36u)
    (*bad)++;
  big_mul(&p2, &p, &p);
  big_mul(&p3, &p2, &p);
  big_mul(&p4, &p2, &p2);
  big_poly(&t, &x, C2);
  big_mul(&t, &t, &p2);
  big_add(&e, &p3, &t);
  big_add(&e, &e, &p);
  big_poly(&t, &x, C1);
  big_mul(&t, &t, &p);
  big_sub(&e, &e, &t);
  big_poly(&t, &x, C0);
  big_sub(&e, &e, &t);
  big_mul(&lhs, &e, &r);
  big_u64(&one, 1u);
  big_sub(&rhs, &p4, &p2);
  big_add(&rhs, &rhs, &one);
  if (!big_same(&lhs, &rhs))
    (*bad)++;
  fe_from_u64(&g1.x, 1u);
  fe_from_u64(&g1.y, 2u);
  g2_generator(&g2);
  pairing_miller(&f, &g1, &g2);
  pairing_final_easy(&m, &f);
  pairing_final_hard(&hard, &m);
  pr_pow(&plain, &m, e.w, big_limbs(&e));
  if (!fp12_eq(&hard, &plain))
    (*bad)++;
}

/* The bytes of EIP-197. The 384 bytes of (G1, G2), (-G1, G2) give 1; the
   first 192 give 0; a length of 191 gives -1; a length of 0 gives 1. A
   pair with the point at infinity on one side gives 1. Each of these
   inputs gives -1: a G2 point of the twist that is not in the subgroup
   (OUTSIDE), a G1 point that is not on the curve, a G2 point that is not
   on the twist, and a G1 or G2 coordinate that is p or more. */
static void pr_bytes(const G2 *outside, unsigned *bad) {
  unsigned char in[384];
  unsigned char pair[192];
  G1 g1;
  G1 n1;
  G1 inf1;
  G1 off1;
  G2 g2;
  G2 inf2;
  G2 off2;
  Fe one;
  Fe big;
  fe_from_u64(&one, 1u);
  fe_from_u64(&g1.x, 1u);
  fe_from_u64(&g1.y, 2u);
  n1 = g1;
  fe_neg(&n1.y, &g1.y, &BN254_FP);
  memset(&inf1, 0, sizeof inf1);
  memset(&inf2, 0, sizeof inf2);
  g2_generator(&g2);
  pr_pair_be(in, &g1, &g2);
  pr_pair_be(in + 192, &n1, &g2);
  if (pairing_check_be(in, 384u) != 1)
    (*bad)++;
  if (pairing_check_be(in, 192u) != 0)
    (*bad)++;
  if (pairing_check_be(in, 191u) != -1)
    (*bad)++;
  if (pairing_check_be(in, 0u) != 1)
    (*bad)++;
  pr_pair_be(pair, &inf1, &g2);
  if (pairing_check_be(pair, 192u) != 1)
    (*bad)++;
  pr_pair_be(pair, &g1, &inf2);
  if (pairing_check_be(pair, 192u) != 1)
    (*bad)++;
  pr_pair_be(pair, &g1, outside);
  if (pairing_check_be(pair, 192u) != -1)
    (*bad)++;
  off1 = g1;
  fe_from_u64(&off1.y, 3u);
  pr_pair_be(pair, &off1, &g2);
  if (pairing_check_be(pair, 192u) != -1)
    (*bad)++;
  off2 = g2;
  fe_add(&off2.y.c0, &g2.y.c0, &one, &BN254_FP);
  pr_pair_be(pair, &g1, &off2);
  if (pairing_check_be(pair, 192u) != -1)
    (*bad)++;
  pr_pair_be(pair, &g1, &g2);
  pr_plus_p(&big, &g1.x);
  fe_be(pair, &big);
  if (pairing_check_be(pair, 192u) != -1)
    (*bad)++;
  pr_pair_be(pair, &g1, &g2);
  pr_plus_p(&big, &g2.x.c1);
  fe_be(pair + 64, &big);
  if (pairing_check_be(pair, 192u) != -1)
    (*bad)++;
}

/* The value of the hex digit C (0 to 9 or a to f). */
static unsigned hex_digit(char c) {
  return c >= 'a' ? (unsigned)(c - 'a' + 10) : (unsigned)(c - '0');
}

/* The N bytes of the 2 N hex digits at HEX. */
static void hex_bytes(unsigned char *out, const char *hex, size_t n) {
  size_t i;
  for (i = 0u; i < n; i++)
    out[i] = (unsigned char)((hex_digit(hex[2u * i]) << 4) | hex_digit(hex[2u * i + 1u]));
}

/* The EIP-197 vectors of test/eip197.h: each input through
   pairing_check_be, one bad row for each wrong result. pr_bytes makes
   its inputs with pr_pair_be, thus it does not see a change of the G2
   word order in both pr_pair_be and g2_from_be: these vectors do. A
   result of -2 is an input that is larger than the buffer. */
static void pr_vectors(unsigned *bad) {
  unsigned char in[EIP197_MAX_BYTES];
  size_t i;
  for (i = 0u; i < sizeof EIP197_VECTORS / sizeof EIP197_VECTORS[0]; i++) {
    const Eip197Vector *v = &EIP197_VECTORS[i];
    size_t n = strlen(v->hex) / 2u;
    int got = -2;
    if (n <= sizeof in) {
      hex_bytes(in, v->hex, n);
      got = pairing_check_be(in, n);
    }
    if (got != v->want) {
      fprintf(stderr, "cryptotool: EIP-197 vector %s gives %d, not %d\n", v->name, got, v->want);
      (*bad)++;
    }
  }
}

static void pr_checks(unsigned *bad) {
  G2 outside;
  pr_tower(bad);
  pr_group(&outside, bad);
  pr_pairing(bad);
  pr_chain(bad);
  pr_bytes(&outside, bad);
  pr_vectors(bad);
}

/* The pairing tower rows and fixtures (S8c). pf_states gives the 3 fixture
   states: A = 1 / s, where s is the Fp12 value with the parts 1 to 12,
   B = frob(A) s, and M = A^h, where h = x >> PF_XLO for x = PAIRING_X.
   With the low PF_XLO bits l of x, A^x = M^(2^PF_XLO) A^l: the guest power
   by x is 2 rows (one row is above the arena limit of langc). */
#define PF_XLO 32u

static void pf_states(Fp12 *a, Fp12 *b, Fp12 *m) {
  Fp12 s;
  pr_sample(&s);
  fp12_inv(a, &s);
  fp12_frob(b, a);
  fp12_mul(b, b, &s);
  fp12_pow_u64(m, a, PAIRING_X >> PF_XLO);
}

/* A as 16, 48 or 96 Words: each Fe in Montgomery form, in the order of the
   fp2, fp6 and fp12 constructors of domain/domain.lang. */
static void put_f2(const Fp2 *a) {
  Fe x;
  sc_mont(&x, &a->c0, &BN254_FP);
  put_fe(&x);
  sc_mont(&x, &a->c1, &BN254_FP);
  put_fe(&x);
}

static void put_f6(const Fp6 *a) {
  put_f2(&a->c0);
  put_f2(&a->c1);
  put_f2(&a->c2);
}

static void put_f12(const Fp12 *a) {
  put_f6(&a->a);
  put_f6(&a->b);
}

/* A as the text of a guest literal. */
static void fx_f2(const Fp2 *a) {
  Fe x;
  printf(" (fp2 (fe");
  sc_mont(&x, &a->c0, &BN254_FP);
  put_fe(&x);
  printf(") (fe");
  sc_mont(&x, &a->c1, &BN254_FP);
  put_fe(&x);
  printf("))");
}

static void fx_f6(const Fp6 *a) {
  printf(" (fp6");
  fx_f2(&a->c0);
  fx_f2(&a->c1);
  fx_f2(&a->c2);
  printf(")");
}

static void fx_f12(const char *name, const Fp12 *a) {
  printf("def %s : Fp12 := fp12", name);
  fx_f6(&a->a);
  fx_f6(&a->b);
  printf("\n");
}

static void fx_g1(const char *name, const G1 *p) {
  Fe x;
  printf("def %s : Pt1 := pt1 (fe", name);
  sc_mont(&x, &p->x, &BN254_FP);
  put_fe(&x);
  printf(") (fe");
  sc_mont(&x, &p->y, &BN254_FP);
  put_fe(&x);
  printf(")\n");
}

static void fx_g2(const char *name, const G2 *q) {
  printf("def %s : Pt2 := pt2", name);
  fx_f2(&q->x);
  fx_f2(&q->y);
  printf("\n");
}

static void fx_j2(const char *name, const G2Jac *t) {
  printf("def %s : Jac2 := jac2", name);
  fx_f2(&t->x);
  fx_f2(&t->y);
  fx_f2(&t->z);
  printf("\n");
}

/* 1 when one of the N bytes at B is not 0. */
static int pf_nonzero(const unsigned char *b, size_t n) {
  size_t i;
  int any = 0;
  for (i = 0u; i < n; i++)
    any |= b[i] != 0u;
  return any;
}

/* The point fixtures (S8c G2 u3a). P and Q: pair 1 of the first EIP-197
   vector of test/eip197.h with a pair 1 that g1_from_be and g2_from_be
   accept and that has no point at infinity. QBAD: the point of the twist
   outside the subgroup of the D9 self check (pr_group): x = n + u for
   n = 1, 2, ..., the last point of the first 4 that g2_in_subgroup
   refuses. T8: T of pairing_miller after the first 8 bits of
   PAIRING_LOOP_LOW. Returns the vector, or NULL when no vector is good. */
static const Eip197Vector *pf_points(G1 *p, G2 *q, G2 *qbad, G2Jac *t8) {
  unsigned char in[192];
  const Eip197Vector *v = NULL;
  Fp2 b2;
  Fp2 rhs;
  G2 pt;
  Line l;
  size_t i;
  unsigned n;
  unsigned k;
  unsigned found = 0u;
  for (i = 0u; i < sizeof EIP197_VECTORS / sizeof EIP197_VECTORS[0] && v == NULL; i++) {
    if (strlen(EIP197_VECTORS[i].hex) >= 2u * sizeof in) {
      hex_bytes(in, EIP197_VECTORS[i].hex, sizeof in);
      if (g1_from_be(p, in) && g2_from_be(q, in + 64) && pf_nonzero(in, 64u) && !g2_is_infinity(q))
        v = &EIP197_VECTORS[i];
    }
  }
  fp2_zero(&qbad->x);
  fp2_zero(&qbad->y);
  pr_b2(&b2);
  for (n = 1u; n <= 64u && found < 4u; n++) {
    fe_from_u64(&pt.x.c0, n);
    fe_from_u64(&pt.x.c1, 1u);
    fp2_sqr(&rhs, &pt.x);
    fp2_mul(&rhs, &rhs, &pt.x);
    fp2_add(&rhs, &rhs, &b2);
    if (fp2_sqrt(&pt.y, &rhs)) {
      found++;
      if (!g2_in_subgroup(&pt))
        *qbad = pt;
    }
  }
  g2_to_jac(t8, q);
  for (k = 64u; k > 56u; k--) {
    pairing_line_double(&l, t8, p);
    if ((PAIRING_LOOP_LOW >> (k - 1u)) & 1u)
      pairing_line_add(&l, t8, q, p);
  }
  return v;
}

/* The Miller states (S8c G2 u3b): the loop of pairing_miller on P and Q,
   with the same steps. F8 = F after the first 8 bits of millerBits (T is
   then pfT8). FE and TE = F and T after all 64 bits, before the tail. */
static void pf_mstates(Fp12 *f8, Fp12 *fe, G2Jac *te, const G1 *p, const G2 *q) {
  Line l;
  unsigned k;
  fp12_one(fe);
  *f8 = *fe;
  g2_to_jac(te, q);
  for (k = 64u; k > 0u; k--) {
    fp12_sqr(fe, fe);
    pairing_line_double(&l, te, p);
    fp12_mul_line(fe, fe, &l);
    if ((PAIRING_LOOP_LOW >> (k - 1u)) & 1u) {
      pairing_line_add(&l, te, q, p);
      fp12_mul_line(fe, fe, &l);
    }
    if (k == 57u)
      *f8 = *fe;
  }
}

/* The final exponent states (S8c G2 u3c): E = pairing_final_easy(MIL),
   X1 = E^x, X2 = X1^x and X3 = X2^x, where x is PAIRING_X. */
static void pf_fstates(Fp12 *e, Fp12 *x1, Fp12 *x2, Fp12 *x3, const Fp12 *mil) {
  pairing_final_easy(e, mil);
  fp12_pow_u64(x1, e, PAIRING_X);
  fp12_pow_u64(x2, x1, PAIRING_X);
  fp12_pow_u64(x3, x2, PAIRING_X);
}

/* The [x] points (S8c G2 u3d): XQ = [x] Q and XQBAD = [x] QBAD (g2_mul
   with k = x, as in g2_in_subgroup), where x is PAIRING_X. */
static void pf_xpoints(G2 *xq, G2 *xqbad, const G2 *q, const G2 *qbad) {
  U256 x;
  u256_from_u64(&x, PAIRING_X);
  g2_mul(xq, q, &x);
  g2_mul(xqbad, qbad, &x);
}

/* `cryptotool pairing-fixtures` (S8c): the fixture block of
   test/crypto/pairing.lang, the two @PFIX@ lines too. test/gate.sh compares
   the block with this print. */
static void pf_fixtures(void) {
  Fp12 a;
  Fp12 b;
  Fp12 m;
  G1 p;
  G2 q;
  G2 qbad;
  G2Jac t8;
  Fp12 f8;
  Fp12 fe;
  G2Jac te;
  Fp12 mil;
  Fp12 e;
  Fp12 x1;
  Fp12 x2;
  Fp12 x3;
  G2 xq;
  G2 xqbad;
  const Eip197Vector *v = pf_points(&p, &q, &qbad, &t8);
  pf_states(&a, &b, &m);
  pf_mstates(&f8, &fe, &te, &p, &q);
  pairing_miller(&mil, &p, &q);
  pf_fstates(&e, &x1, &x2, &x3, &mil);
  pf_xpoints(&xq, &xqbad, &q, &qbad);
  puts("-- @PFIX@ begin");
  puts("-- The pairing fixtures (S8c). Do not edit this block: `cryptotool");
  puts("-- pairing-fixtures` prints it, and test/gate.sh compares the two.");
  puts("-- pfA = 1 / s, where s is the Fp12 value with the parts 1 to 12.");
  puts("-- pfB = frob(pfA) s.");
  printf("-- pfM = pfA^h, where h = x >> %u and x is bnXBits.\n", PF_XLO);
  fx_f12("pfA", &a);
  fx_f12("pfB", &b);
  fx_f12("pfM", &m);
  printf("-- pfP and pfQ = pair 1 of the EIP-197 vector %s.\n", v != NULL ? v->name : "(none)");
  puts("-- pfQBad = a point of the twist outside the subgroup (the D9 self check");
  puts("-- point: x = n + u, the last of the first 4 points of that form).");
  puts("-- pfT8 = T of the Miller loop after the first 8 bits of millerBits.");
  fx_g1("pfP", &p);
  fx_g2("pfQ", &q);
  fx_g2("pfQBad", &qbad);
  fx_j2("pfT8", &t8);
  puts("-- pfF8 = F of the Miller loop after the first 8 bits (T is pfT8).");
  puts("-- pfFE and pfTE = F and T of the Miller loop after the 64 bits of");
  puts("-- millerBits (before the tail). pfMil = the Miller value of pfP and pfQ.");
  fx_f12("pfF8", &f8);
  fx_f12("pfFE", &fe);
  fx_j2("pfTE", &te);
  fx_f12("pfMil", &mil);
  puts("-- pfE = the easy part of the final exponent on pfMil (pairing_final_easy).");
  puts("-- pfX1 = pfE^x, pfX2 = pfX1^x and pfX3 = pfX2^x, where x is bnXBits.");
  fx_f12("pfE", &e);
  fx_f12("pfX1", &x1);
  fx_f12("pfX2", &x2);
  fx_f12("pfX3", &x3);
  puts("-- pfXQ = [x] pfQ and pfXQBad = [x] pfQBad (g2_mul with k = x, as in");
  puts("-- g2_in_subgroup), where x is bnXBits.");
  fx_g2("pfXQ", &xq);
  fx_g2("pfXQBad", &xqbad);
  puts("-- @PFIX@ end");
}

static void pf_row2(const char *name, const Fp2 *v) {
  printf("test/crypto/pairing %s", name);
  put_f2(v);
  printf(" => 1\n");
}

static void pf_row6(const char *name, const Fp6 *v) {
  printf("test/crypto/pairing %s", name);
  put_f6(v);
  printf(" => 1\n");
}

static void pf_row12(const char *name, const Fp12 *v) {
  printf("test/crypto/pairing %s", name);
  put_f12(v);
  printf(" => 1\n");
}

/* A test row: one Word (the load gate), and the result 1 when YES. */
static void pf_rowb(const char *name, int yes) {
  printf("test/crypto/pairing %s", name);
  put_word(0u);
  printf(" => %d\n", yes != 0);
}

static void pf_rowq(const char *name, const G2 *v) {
  printf("test/crypto/pairing %s", name);
  put_f2(&v->x);
  put_f2(&v->y);
  printf(" => 1\n");
}

static void pf_rowt(const char *name, const G2Jac *v) {
  printf("test/crypto/pairing %s", name);
  put_f2(&v->x);
  put_f2(&v->y);
  put_f2(&v->z);
  printf(" => 1\n");
}

/* The line value L as the Fp12 value of fp12_mul_line:
   fp12 (fp6 c0 0 0) (fp6 c1 c3 0). */
static void pf_rowl(const char *name, const Line *l) {
  Fp12 t;
  fp6_zero(&t.a);
  fp6_zero(&t.b);
  t.a.c0 = l->c0;
  t.b.c0 = l->c1;
  t.b.c1 = l->c3;
  pf_row12(name, &t);
}

/* A Miller state row: F, then T. */
static void pf_rowm(const char *name, const Fp12 *f, const G2Jac *t) {
  printf("test/crypto/pairing %s", name);
  put_f12(f);
  put_f2(&t->x);
  put_f2(&t->y);
  put_f2(&t->z);
  printf(" => 1\n");
}

/* The point and line rows (S8c G2 u3a): each def on pfP, pfQ, pfQBad and
   pfT8, with the value of pairing.c. A test row gives 1 when the test of
   pairing.c is true. INF is the point at infinity, JI is g2_to_jac of INF
   (the value (1, 1, 0)), JQ is g2_to_jac of Q. A C row and a G row have
   the same Words. The P row: Q with x.c0 = p, through g2_from_be. */
static void pf_point_rows(void) {
  unsigned char be[128];
  G1 p;
  G2 q;
  G2 qbad;
  G2 qn;
  G2 inf;
  G2 r;
  G2Jac t8;
  G2Jac ji;
  G2Jac jq;
  G2Jac j;
  Fp2 one;
  Line l;
  const Eip197Vector *v = pf_points(&p, &q, &qbad, &t8);
  fp2_zero(&inf.x);
  fp2_zero(&inf.y);
  fp2_one(&one);
  pf_rowb("prP2OnQ", v != NULL && g2_on_curve(&q));
  qn = q;
  fp2_add(&qn.y, &qn.y, &one);
  pf_rowb("prP2OnNo", g2_on_curve(&qn));
  pf_rowb("prP2OnInf", g2_on_curve(&inf));
  memset(be, 0, sizeof be);
  if (v != NULL)
    hex_bytes(be, v->hex + 128, sizeof be);
  /* p = FP_LESS_ONE + 1: the last byte of p - 1 is 0x46, thus no carry. */
  hex_bytes(be + 32, FP_LESS_ONE, 32u);
  be[63]++;
  pf_rowb("prP2OnP", g2_from_be(&r, be));
  g2_neg(&r, &q);
  pf_rowq("prP2Neg", &r);
  g2_psi(&r, &q);
  pf_rowq("prP2Psi", &r);
  g2_to_jac(&jq, &q);
  pf_rowt("prP2ToJac", &jq);
  g2_to_jac(&ji, &inf);
  pf_rowt("prP2ToJacInf", &ji);
  g2_jac_double(&j, &t8);
  pf_rowt("prJ2DblC", &j);
  pf_rowt("prJ2DblG", &j);
  g2_jac_double(&j, &ji);
  pf_rowt("prJ2DblInf", &j);
  g2_jac_add_affine(&j, &t8, &q);
  pf_rowt("prJ2AddGen", &j);
  g2_jac_add_affine(&j, &t8, &inf);
  pf_rowt("prJ2AddQInf", &j);
  g2_jac_add_affine(&j, &ji, &q);
  pf_rowt("prJ2AddTInf", &j);
  g2_jac_add_affine(&j, &jq, &q);
  pf_rowt("prJ2AddSame", &j);
  g2_neg(&qn, &q);
  g2_jac_add_affine(&j, &jq, &qn);
  pf_rowt("prJ2AddOpp", &j);
  g2_jac_affine(&r, &t8);
  pf_rowq("prJ2ToAff", &r);
  g2_add(&r, &q, &qbad);
  pf_rowq("prP2Add", &r);
  j = t8;
  pairing_line_double(&l, &j, &p);
  pf_rowl("prLineDblC", &l);
  pf_rowl("prLineDblG", &l);
  j = t8;
  pairing_line_add(&l, &j, &q, &p);
  pf_rowl("prLineAdd", &l);
}

/* The Miller rows (S8c G2 u3b): milDbl and milAdd on (pfF8, pfT8), milBits
   on the first 8 bits from (1, JQ) to (pfF8, pfT8), milTail on (pfFE, pfTE)
   to pfMil (the value of pairing_miller), and miller with P or Q at
   infinity (the value 1). */
static void pf_miller_rows(void) {
  G1 p;
  G1 pinf;
  G2 q;
  G2 qbad;
  G2 qinf;
  G2Jac t8;
  G2Jac te;
  G2Jac t;
  Fp12 f8;
  Fp12 fe;
  Fp12 f;
  Line l;
  (void)pf_points(&p, &q, &qbad, &t8);
  pf_mstates(&f8, &fe, &te, &p, &q);
  f = f8;
  t = t8;
  fp12_sqr(&f, &f);
  pairing_line_double(&l, &t, &p);
  fp12_mul_line(&f, &f, &l);
  pf_rowm("prMilDbl", &f, &t);
  f = f8;
  t = t8;
  pairing_line_add(&l, &t, &q, &p);
  fp12_mul_line(&f, &f, &l);
  pf_rowm("prMilAdd", &f, &t);
  pf_rowm("prMilBits", &f8, &t8);
  pairing_miller(&f, &p, &q);
  pf_row12("prMilTail", &f);
  fe_from_u64(&pinf.x, 0u);
  fe_from_u64(&pinf.y, 0u);
  fp2_zero(&qinf.x);
  fp2_zero(&qinf.y);
  pairing_miller(&f, &pinf, &q);
  pf_row12("prMillerPInf", &f);
  pairing_miller(&f, &p, &qinf);
  pf_row12("prMillerQInf", &f);
}

/* The final exponent rows (S8c G2 u3c): finEasy on pfMil to pfE (the value
   of pairing_final_easy), and finHardBy on (pfE, pfX1, pfX2, pfX3) to the
   value of pairing_final_hard on pfE. */
static void pf_final_rows(void) {
  G1 p;
  G2 q;
  G2 qbad;
  G2Jac t8;
  Fp12 mil;
  Fp12 e;
  Fp12 x1;
  Fp12 x2;
  Fp12 x3;
  Fp12 f;
  (void)pf_points(&p, &q, &qbad, &t8);
  pairing_miller(&mil, &p, &q);
  pf_fstates(&e, &x1, &x2, &x3, &mil);
  pf_row12("prFinEasy", &e);
  pairing_final_hard(&f, &e);
  pf_row12("prFinHardBy", &f);
}

/* The input check rows (S8c G2 u3d): p2MulX on Q to XQ, the subgroup test
   on (Q, XQ) and on (QBAD, XQBAD), g2_in_subgroup on Q, the input check (P
   on the curve, Q in the subgroup) on an empty list, on POFF and on QBAD,
   the Miller product on an empty list and on 2 pairs at infinity, and
   pairing_check after the input check on POFF and on QBAD. POFF is the
   point (1, 1), which is not on the curve. A test row gives 1 when the
   test of pairing.c is true. */
static void pf_check_rows(void) {
  G1 p;
  G1 poff;
  G1 pinf;
  G2 q;
  G2 qbad;
  G2 qinf;
  G2 xq;
  G2 xqbad;
  G2Jac t8;
  Fp12 f;
  Fp12 m;
  Pair pr;
  (void)pf_points(&p, &q, &qbad, &t8);
  pf_xpoints(&xq, &xqbad, &q, &qbad);
  fe_from_u64(&poff.x, 1u);
  fe_from_u64(&poff.y, 1u);
  fe_from_u64(&pinf.x, 0u);
  fe_from_u64(&pinf.y, 0u);
  fp2_zero(&qinf.x);
  fp2_zero(&qinf.y);
  pf_rowq("prP2MulX", &xq);
  pf_rowb("prP2InSubByYes", g2_in_subgroup(&q));
  pf_rowb("prP2InSubByNo", g2_in_subgroup(&qbad));
  pf_rowb("prP2InSub", g2_in_subgroup(&q));
  pf_rowb("prPairOkEnd", 1);
  pf_rowb("prPairOkPOff", g1_on_curve(&poff) && g2_in_subgroup(&q));
  pf_rowb("prPairOkQBad", g1_on_curve(&p) && g2_in_subgroup(&qbad));
  fp12_one(&f);
  pf_row12("prMilProdEnd", &f);
  pairing_miller(&m, &pinf, &q);
  fp12_mul(&f, &f, &m);
  pairing_miller(&m, &p, &qinf);
  fp12_mul(&f, &f, &m);
  pf_row12("prMilProdInf", &f);
  pr.p = poff;
  pr.q = q;
  pf_rowb("prPairChkPOff", g1_on_curve(&poff) && g2_in_subgroup(&q) && pairing_check(&pr, 1u) == 1);
  pr.p = p;
  pr.q = qbad;
  pf_rowb("prPairChkQBad", g1_on_curve(&p) && g2_in_subgroup(&qbad) && pairing_check(&pr, 1u) == 1);
}

/* The EIP-197 rows of pairing.lang: prPccN on N pairs. Each pair is P x
   and y, then Q x and y (put_pt and put_f2, Montgomery form). A row with no
   pair has 1 Word (the load gate). The result is 1 when YES. */
static void pc_row(const G1 *p, const G2 *q, unsigned n, int yes) {
  unsigned i;
  printf("test/crypto/pairing prPcc%u", n);
  if (n == 0u)
    put_word(0u);
  for (i = 0u; i < n; i++) {
    put_pt(&p[i]);
    put_f2(&q[i].x);
    put_f2(&q[i].y);
  }
  printf(" => %d\n", yes != 0);
}

/* The check of pairing_check_be on N points (2 at most): each P on the
   curve, each Q in the subgroup, and the product of the pairings is 1. */
static int pc_check(const G1 *p, const G2 *q, unsigned n) {
  Pair pr[2];
  unsigned i;
  int ok = n <= 2u;
  for (i = 0u; i < n && ok; i++) {
    ok = g1_on_curve(&p[i]) && g2_in_subgroup(&q[i]);
    pr[i].p = p[i];
    pr[i].q = q[i];
  }
  return ok && pairing_check(pr, n) == 1;
}

/* The row of LEN bytes IN in the EIP-197 encoding. When the decode refuses
   a pair, the row is prPcc0 with the result 0: a mismatch in the gate. */
static void pc_row_be(const unsigned char *in, size_t len) {
  G1 p[10];
  G2 q[10];
  unsigned n = (unsigned)(len / 192u);
  unsigned i;
  int ok = len % 192u == 0u && n <= 10u;
  for (i = 0u; i < n && ok; i++)
    ok = g1_from_be(&p[i], in + 192u * i) && g2_from_be(&q[i], in + 192u * i + 64u);
  pc_row(p, q, ok ? n : 0u, ok && pairing_check_be(in, len) == 1);
}

/* The field element of the 32 bytes BE (the decode of g2_from_be). 0 when
   the value is p or more. */
static int pc_fe_be(Fe *out, const unsigned char *be) {
  U256 w;
  u256_from_be(&w, be);
  return fe_from_u256(out, &w, &BN254_FP);
}

/* P and Q of the 192 bytes IN in the EIP-197 order, with no check of Q:
   g2_from_be refuses a Q off the twist, this decode keeps it. 0 when a
   coordinate is p or more, or P is not on the curve. */
static int pc_raw_be(G1 *p, G2 *q, const unsigned char *in) {
  return g1_from_be(p, in) && pc_fe_be(&q->x.c1, in + 64u) && pc_fe_be(&q->x.c0, in + 96u) &&
         pc_fe_be(&q->y.c1, in + 128u) && pc_fe_be(&q->y.c0, in + 160u);
}

/* The prPcc rows: each vector of test/eip197.h; 3 bad inputs (pfP with
   pfQBad, P = (1, 1) off the curve with pfQ, and jeff1 pair 1 with the last
   byte of Q y changed, thus Q off the twist: pc_raw_be keeps that Q, thus
   the guest gets it and must give 0); bilinearity: (5G, 7H) with (-35G, H)
   gives 1, (5G, 7H) with (-34G, H) gives 0. */
static void pc_rows(void) {
  unsigned char in[EIP197_MAX_BYTES];
  const Eip197Vector *v;
  G1 p[2];
  G2 q[2];
  G1 g1;
  G1 a;
  G2 g2;
  G2 qbad;
  G1 pt;
  G2 qt;
  G2Jac t8;
  U256 k;
  size_t len;
  size_t i;
  int ok;
  for (i = 0u; i < sizeof EIP197_VECTORS / sizeof EIP197_VECTORS[0]; i++) {
    len = strlen(EIP197_VECTORS[i].hex) / 2u;
    len = len <= sizeof in ? len : 1u;
    hex_bytes(in, EIP197_VECTORS[i].hex, len);
    pc_row_be(in, len);
  }
  v = pf_points(&p[0], &q[0], &qbad, &t8);
  pc_row(p, &qbad, 1u, pc_check(p, &qbad, 1u));
  fe_from_u64(&a.x, 1u);
  fe_from_u64(&a.y, 1u);
  pc_row(&a, q, 1u, pc_check(&a, q, 1u));
  len = v == NULL ? 1u : 192u;
  hex_bytes(in, v == NULL ? "00" : v->hex, len);
  in[191] ^= 1u;
  ok = len == 192u && pc_raw_be(&pt, &qt, in);
  pc_row(&pt, &qt, ok ? 1u : 0u, ok && pairing_check_be(in, len) == 1);
  fe_from_u64(&g1.x, 1u);
  fe_from_u64(&g1.y, 2u);
  g2_generator(&g2);
  u256_from_u64(&k, 5u);
  g1_mul(&p[0], &g1, &k);
  u256_from_u64(&k, 7u);
  g2_mul(&q[0], &g2, &k);
  q[1] = g2;
  u256_from_u64(&k, 35u);
  g1_mul(&a, &g1, &k);
  p[1] = a;
  fe_neg(&p[1].y, &a.y, &BN254_FP);
  pc_row(p, q, 2u, pc_check(p, q, 2u));
  u256_from_u64(&k, 34u);
  g1_mul(&a, &g1, &k);
  p[1] = a;
  fe_neg(&p[1].y, &a.y, &BN254_FP);
  pc_row(p, q, 2u, pc_check(p, q, 2u));
}

/* The pairing.lang rows: each def of the tower on the fixture states, with
   the value of pairing.c. The Fp2 states are part c0 of A.a and part c1 of
   B.a. The Fp6 states are A.a and B.b. A C row and a G row have the same
   Words: the def uses the native product or the guest product. A Ne row has
   a value that is different from the first state in one part only. */
static void pf_rows(void) {
  Fp12 a;
  Fp12 b;
  Fp12 t;
  Fp12 m;
  Fp6 t6;
  Fp2 t2;
  const Fp2 *a2;
  const Fp2 *b2;
  const Fp6 *a6;
  const Fp6 *b6;
  pf_states(&a, &b, &m);
  a2 = &a.a.c0;
  b2 = &b.a.c1;
  a6 = &a.a;
  b6 = &b.b;
  fp2_add(&t2, a2, b2);
  pf_row2("prF2Add", &t2);
  fp2_sub(&t2, a2, b2);
  pf_row2("prF2Sub", &t2);
  fp2_neg(&t2, a2);
  pf_row2("prF2Neg", &t2);
  fp2_conj(&t2, a2);
  pf_row2("prF2Conj", &t2);
  pf_row2("prF2Ne", &t2);
  fp2_neg(&t2, &t2);
  pf_row2("prF2Ne", &t2);
  fp2_mul(&t2, a2, b2);
  pf_row2("prF2MulC", &t2);
  pf_row2("prF2MulG", &t2);
  fp2_sqr(&t2, a2);
  pf_row2("prF2Sqr", &t2);
  fp2_mul_xi(&t2, a2);
  pf_row2("prF2MulXi", &t2);
  fp2_inv(&t2, a2);
  pf_row2("prF2InvC", &t2);
  pf_row2("prF2InvG", &t2);
  fp6_add(&t6, a6, b6);
  pf_row6("prF6Add", &t6);
  fp6_sub(&t6, a6, b6);
  pf_row6("prF6Sub", &t6);
  fp6_neg(&t6, a6);
  pf_row6("prF6Neg", &t6);
  fp6_mul(&t6, a6, b6);
  pf_row6("prF6MulC", &t6);
  pf_row6("prF6MulG", &t6);
  fp6_mul_v(&t6, a6);
  pf_row6("prF6MulV", &t6);
  fp6_inv(&t6, a6);
  pf_row6("prF6InvC", &t6);
  pf_row6("prF6InvG", &t6);
  t6 = *a6;
  fp2_neg(&t6.c0, &a6->c0);
  pf_row6("prF6Ne", &t6);
  t6 = *a6;
  fp2_neg(&t6.c1, &a6->c1);
  pf_row6("prF6Ne", &t6);
  t6 = *a6;
  fp2_neg(&t6.c2, &a6->c2);
  pf_row6("prF6Ne", &t6);
  fp12_mul(&t, &a, &b);
  pf_row12("prF12MulC", &t);
  pf_row12("prF12MulG", &t);
  fp12_sqr(&t, &a);
  pf_row12("prF12Sqr", &t);
  fp12_conj(&t, &a);
  pf_row12("prF12Conj", &t);
  pf_row12("prF12Ne", &t);
  t = a;
  fp6_neg(&t.a, &a.a);
  pf_row12("prF12Ne", &t);
  fp12_inv(&t, &a);
  pf_row12("prF12InvC", &t);
  pf_row12("prF12InvG", &t);
  fp12_frob(&t, &a);
  pf_row12("prF12Frob", &t);
  fp12_pow_u64(&t, &a, 181u);
  pf_row12("prF12PowS", &t);
  /* The power by x in 2 rows (see pf_states): prF12PowXa = A^h = M, and
     prF12PowXb = A^x from M and the low bits. */
  pf_row12("prF12PowXa", &m);
  fp12_pow_u64(&t, &a, PAIRING_X);
  pf_row12("prF12PowXb", &t);
  pf_point_rows();
  pf_miller_rows();
  pf_final_rows();
  pf_check_rows();
  pc_rows();
}

/* The honk codec rows (S8c2): the lists of the FA proof and of the FA key
   in test/crypto/honk.lang, then values at the limits of each kind. A value
   is 8 Words, the most significant Word first. HK_R and HK_Q are the 7 high
   Words of r and of q. */
#define HK_Z3 " 0x00000000w 0x00000000w 0x00000000w"
#define HK_Z4 HK_Z3 " 0x00000000w"
#define HK_Z7 HK_Z4 HK_Z3
#define HK_F3 " 0xffffffffw 0xffffffffw 0xffffffffw"
#define HK_HI " 0x30644e72w 0xe131a029w 0xb85045b6w 0x8181585dw"
#define HK_R HK_HI " 0x2833e848w 0x79b97091w 0x43e1f593w"
#define HK_Q HK_HI " 0x97816a91w 0x6871ca8dw 0x3c208c16w"
#define HK_ONE HK_Z7 " 0x00000001w"
#define HK_TWO HK_Z7 " 0x00000002w"

static void hk_row(const char *row) {
  printf("test/crypto/honk %s\n", row);
}

static void hk_rows(void) {
  hk_row("hkFaDec 0x0000000bw => 1");
  hk_row("hkFaDec 0x0000000aw => 0");
  hk_row("hkFaDec 0x0000000cw => 0");
  hk_row("hkFaVkDec => 1");
  hk_row("hkFaVkBad => 0");
  /* One scalar: r - 1, r, then a layout of 2 scalars and of 0 scalars. */
  hk_row("hkFr1 0x00000001w" HK_R " 0xf0000000w => 1");
  hk_row("hkFr1 0x00000001w" HK_R " 0xf0000001w => 0");
  hk_row("hkFr1 0x00000002w" HK_ONE " => 0");
  hk_row("hkFr1 0x00000000w" HK_ONE " => 0");
  hk_row("hkShort7 => 0");
  /* Two limbs: 2^136 - 1 and 2^120 - 1, then 2^136, then 2^120. */
  hk_row("hkLimb2" HK_Z3 " 0x000000ffw 0xffffffffw" HK_F3 HK_Z4 " 0x00ffffffw" HK_F3 " => 1");
  hk_row("hkLimb2" HK_Z3 " 0x00000100w" HK_Z4 HK_Z7 " 0x00000000w => 0");
  hk_row("hkLimb2" HK_Z7 " 0x00000000w" HK_Z4 " 0x01000000w" HK_Z3 " => 0");
  /* One point: (1, 2), (1, q - 2), (0, 0), (1, 3), (1, q + 2), (q + 1, 2). */
  hk_row("hkPt1" HK_ONE HK_TWO " => 1");
  hk_row("hkPt1" HK_ONE HK_Q " 0xd87cfd45w => 1");
  hk_row("hkPt1" HK_Z7 " 0x00000000w" HK_Z7 " 0x00000000w => 1");
  hk_row("hkPt1" HK_ONE HK_Z7 " 0x00000003w => 0");
  hk_row("hkPt1" HK_ONE HK_Q " 0xd87cfd49w => 0");
  hk_row("hkPt1" HK_Q " 0xd87cfd48w" HK_TWO " => 0");
  /* The hash of the key: the value is the vk_hash file of bb 6.0.0 for the
     FA circuit. It is the keccak256 of the 1888 bytes of the key, mod r.
     Then the same value with a different last Word. */
  hk_row("hkVkHash 0x17d61a58w 0xb25b5335w 0x8014b71bw 0x5e27b686w"
         " 0x78534f08w 0x5c866981w 0x8fc004d5w 0xccba720aw => 1");
  hk_row("hkVkHash 0x17d61a58w 0xb25b5335w 0x8014b71bw 0x5e27b686w"
         " 0x78534f08w 0x5c866981w 0x8fc004d5w 0xccba720bw => 0");
  /* The transcript: the first 7 challenges of the FA proof. The values come
     from a run of the transcript code of the verifier contract of bb 6.0.0
     on the same proof. Each value, then the same value with a different
     last Word. */
  hk_row("hkFaEta 0x2dff0bd7w 0x5755dbb7w 0x97443bd8w 0xa19bb288w"
         " 0x93a2b03dw 0x5407fe59w 0x84134471w 0xb7ec48f7w => 1");
  hk_row("hkFaEta 0x2dff0bd7w 0x5755dbb7w 0x97443bd8w 0xa19bb288w"
         " 0x93a2b03dw 0x5407fe59w 0x84134471w 0xb7ec48f8w => 0");
  hk_row("hkFaLogupGamma 0x1e4f7e56w 0x19bb7954w 0x2f77b502w 0xbc8ee631w"
         " 0xc34cd5a8w 0xa954ab8dw 0x2c9bf23bw 0x00c0a279w => 1");
  hk_row("hkFaLogupGamma 0x1e4f7e56w 0x19bb7954w 0x2f77b502w 0xbc8ee631w"
         " 0xc34cd5a8w 0xa954ab8dw 0x2c9bf23bw 0x00c0a27aw => 0");
  hk_row("hkFaBeta 0x0324cd66w 0x573bf0a7w 0xb34915c4w 0x5b93a154w"
         " 0x8dc0bf00w 0x3cc2f3ecw 0x03ad78a4w 0x6c8229e4w => 1");
  hk_row("hkFaBeta 0x0324cd66w 0x573bf0a7w 0xb34915c4w 0x5b93a154w"
         " 0x8dc0bf00w 0x3cc2f3ecw 0x03ad78a4w 0x6c8229e5w => 0");
  hk_row("hkFaGamma 0x2dd62497w 0x2b35283ew 0xeee537a9w 0x19dacf12w"
         " 0x808b966dw 0xa0dddcf1w 0xd3ad8386w 0x6a0d3858w => 1");
  hk_row("hkFaGamma 0x2dd62497w 0x2b35283ew 0xeee537a9w 0x19dacf12w"
         " 0x808b966dw 0xa0dddcf1w 0xd3ad8386w 0x6a0d3859w => 0");
  hk_row("hkFaAlpha 0x237becdcw 0x8e33d4faw 0xdd4a5727w 0x90897a93w"
         " 0x6717a5cbw 0xf3429e1bw 0x642cc09dw 0xbc571bcbw => 1");
  hk_row("hkFaAlpha 0x237becdcw 0x8e33d4faw 0xdd4a5727w 0x90897a93w"
         " 0x6717a5cbw 0xf3429e1bw 0x642cc09dw 0xbc571bccw => 0");
  hk_row("hkFaGate0 0x15f989c1w 0x9b5a5af6w 0x228f0c76w 0x084ab7f8w"
         " 0x03f48daaw 0x4566f7baw 0xaf269df9w 0xcfacb1bfw => 1");
  hk_row("hkFaGate0 0x15f989c1w 0x9b5a5af6w 0x228f0c76w 0x084ab7f8w"
         " 0x03f48daaw 0x4566f7baw 0xaf269df9w 0xcfacb1c0w => 0");
  hk_row("hkFaLibra 0x12720f32w 0x067f562cw 0x0310aaf4w 0x66de942aw"
         " 0x2e8e769bw 0xfec6671ew 0xfae72862w 0x03eafea7w => 1");
  hk_row("hkFaLibra 0x12720f32w 0x067f562cw 0x0310aaf4w 0x66de942aw"
         " 0x2e8e769bw 0xfec6671ew 0xfae72862w 0x03eafea8w => 0");
  hk_row("hkFaU 0w 0x2ffbbd4cw 0x57d38c85w 0x7ef76ddaw 0xb003f391w"
         " 0x1a894b07w 0xc6428255w 0x8e06f1eaw 0xf574791aw => 1");
  hk_row("hkFaU 0w 0x2ffbbd4cw 0x57d38c85w 0x7ef76ddaw 0xb003f391w"
         " 0x1a894b07w 0xc6428255w 0x8e06f1eaw 0xf574791bw => 0");
  hk_row("hkFaU 1w 0x26ccce39w 0x415f9a27w 0xeee75df7w 0x30bacafcw"
         " 0x782c4bfaw 0x24685b3dw 0xffbcb714w 0xe02d8ca1w => 1");
  hk_row("hkFaU 1w 0x26ccce39w 0x415f9a27w 0xeee75df7w 0x30bacafcw"
         " 0x782c4bfaw 0x24685b3dw 0xffbcb714w 0xe02d8ca2w => 0");
  hk_row("hkFaU 2w 0x2ed11479w 0x91bed74dw 0x5d87cb43w 0xb74825a1w"
         " 0xec8bfc80w 0x0c9cb03fw 0x4e42b1e8w 0xd8b2d155w => 1");
  hk_row("hkFaU 2w 0x2ed11479w 0x91bed74dw 0x5d87cb43w 0xb74825a1w"
         " 0xec8bfc80w 0x0c9cb03fw 0x4e42b1e8w 0xd8b2d156w => 0");
  hk_row("hkFaU 3w 0x26140b8cw 0xcc896c8dw 0x803d687fw 0x15272cd4w"
         " 0x57a5c4a3w 0x469ec57bw 0xb06abdd5w 0xb06adeecw => 1");
  hk_row("hkFaU 3w 0x26140b8cw 0xcc896c8dw 0x803d687fw 0x15272cd4w"
         " 0x57a5c4a3w 0x469ec57bw 0xb06abdd5w 0xb06adeedw => 0");
  hk_row("hkFaU 4w 0x1d4a0964w 0xc6c3a863w 0xd41111d0w 0xaf04a192w"
         " 0xaf349ce1w 0x5d5c66e7w 0xf4c07f6cw 0x12346498w => 1");
  hk_row("hkFaU 4w 0x1d4a0964w 0xc6c3a863w 0xd41111d0w 0xaf04a192w"
         " 0xaf349ce1w 0x5d5c66e7w 0xf4c07f6cw 0x12346499w => 0");
  hk_row("hkFaU 5w 0x0254440ew 0x76310900w 0x02bac253w 0xc2c59c8fw"
         " 0x522e6192w 0xd49935bew 0xcb6456faw 0xf2d44fccw => 1");
  hk_row("hkFaU 5w 0x0254440ew 0x76310900w 0x02bac253w 0xc2c59c8fw"
         " 0x522e6192w 0xd49935bew 0xcb6456faw 0xf2d44fcdw => 0");
  hk_row("hkFaU 6w 0x1474b05aw 0xcfb4e610w 0xbd23f7c4w 0x32d1fa7ew"
         " 0xb6a9d841w 0xd2324b0dw 0xfb9526d6w 0x284ffc5aw => 1");
  hk_row("hkFaU 6w 0x1474b05aw 0xcfb4e610w 0xbd23f7c4w 0x32d1fa7ew"
         " 0xb6a9d841w 0xd2324b0dw 0xfb9526d6w 0x284ffc5bw => 0");
  hk_row("hkFaU 7w 0x2bbb178bw 0xf96235acw 0xf944c5bcw 0xc21a91c3w"
         " 0x6d582b76w 0x9ef7c490w 0x3eb76b16w 0x24721746w => 1");
  hk_row("hkFaU 7w 0x2bbb178bw 0xf96235acw 0xf944c5bcw 0xc21a91c3w"
         " 0x6d582b76w 0x9ef7c490w 0x3eb76b16w 0x24721747w => 0");
  hk_row("hkFaU 8w 0x10e07ff5w 0xc7640a8aw 0x49c233cdw 0x6ddd7393w"
         " 0x061be512w 0x20e7f93cw 0x90e09df5w 0xb3c4f42fw => 1");
  hk_row("hkFaU 8w 0x10e07ff5w 0xc7640a8aw 0x49c233cdw 0x6ddd7393w"
         " 0x061be512w 0x20e7f93cw 0x90e09df5w 0xb3c4f430w => 0");
  hk_row("hkFaU 9w 0x263f83ccw 0x148eb12bw 0x96ffeaa6w 0xde79cf8fw"
         " 0x9f3c6131w 0x3b7177e2w 0xd1abbd6bw 0x8b2eea37w => 1");
  hk_row("hkFaU 9w 0x263f83ccw 0x148eb12bw 0x96ffeaa6w 0xde79cf8fw"
         " 0x9f3c6131w 0x3b7177e2w 0xd1abbd6bw 0x8b2eea38w => 0");
  hk_row("hkFaU 10w 0x0085a6c8w 0x81c7a7ecw 0x05a83320w 0x378e6730w"
         " 0x924a0ecfw 0xb8354136w 0x47fd3f15w 0x919dbc8fw => 1");
  hk_row("hkFaU 10w 0x0085a6c8w 0x81c7a7ecw 0x05a83320w 0x378e6730w"
         " 0x924a0ecfw 0xb8354136w 0x47fd3f15w 0x919dbc90w => 0");
  hk_row("hkFaU 11w 0x0085a6c8w 0x81c7a7ecw 0x05a83320w 0x378e6730w"
         " 0x924a0ecfw 0xb8354136w 0x47fd3f15w 0x919dbc8fw => 0");
  hk_row("hkFaRho 0x16ffa9a6w 0x73534eedw 0x1ce96292w 0xc2357b72w"
         " 0x40d742bbw 0x3e7fb73ew 0x26220201w 0x049b8495w => 1");
  hk_row("hkFaRho 0x16ffa9a6w 0x73534eedw 0x1ce96292w 0xc2357b72w"
         " 0x40d742bbw 0x3e7fb73ew 0x26220201w 0x049b8496w => 0");
  hk_row("hkFaGeminiR 0x2f22fb64w 0xe90845c2w 0xa8da12d1w 0x39de77f6w"
         " 0xf877c1afw 0x994a039fw 0x32dbeac5w 0x36a56c59w => 1");
  hk_row("hkFaGeminiR 0x2f22fb64w 0xe90845c2w 0xa8da12d1w 0x39de77f6w"
         " 0xf877c1afw 0x994a039fw 0x32dbeac5w 0x36a56c5aw => 0");
  hk_row("hkFaShplonkNu 0x2b5e8971w 0x0a42126cw 0x1918cd82w 0xf0389464w"
         " 0x06618b24w 0xcf59d793w 0xfee19386w 0x8570ae72w => 1");
  hk_row("hkFaShplonkNu 0x2b5e8971w 0x0a42126cw 0x1918cd82w 0xf0389464w"
         " 0x06618b24w 0xcf59d793w 0xfee19386w 0x8570ae73w => 0");
  hk_row("hkFaShplonkZ 0x0ea8ea17w 0x924505acw 0xda358fe6w 0xce119282w"
         " 0x43b1bd4fw 0x83e3182cw 0x795633edw 0xba9c7ccbw => 1");
  hk_row("hkFaShplonkZ 0x0ea8ea17w 0x924505acw 0xda358fe6w 0xce119282w"
         " 0x43b1bd4fw 0x83e3182cw 0x795633edw 0xba9c7cccw => 0");
  hk_row("hkFaTrF 0w 0x2dff0bd7w 0x5755dbb7w 0x97443bd8w 0xa19bb288w"
         " 0x93a2b03dw 0x5407fe59w 0x84134471w 0xb7ec48f7w => 1");
  hk_row("hkFaTrF 0w 0x2dff0bd7w 0x5755dbb7w 0x97443bd8w 0xa19bb288w"
         " 0x93a2b03dw 0x5407fe59w 0x84134471w 0xb7ec48f8w => 0");
  hk_row("hkFaTrF 1w 0x1e4f7e56w 0x19bb7954w 0x2f77b502w 0xbc8ee631w"
         " 0xc34cd5a8w 0xa954ab8dw 0x2c9bf23bw 0x00c0a279w => 1");
  hk_row("hkFaTrF 1w 0x1e4f7e56w 0x19bb7954w 0x2f77b502w 0xbc8ee631w"
         " 0xc34cd5a8w 0xa954ab8dw 0x2c9bf23bw 0x00c0a27aw => 0");
  hk_row("hkFaTrF 2w 0x0324cd66w 0x573bf0a7w 0xb34915c4w 0x5b93a154w"
         " 0x8dc0bf00w 0x3cc2f3ecw 0x03ad78a4w 0x6c8229e4w => 1");
  hk_row("hkFaTrF 2w 0x0324cd66w 0x573bf0a7w 0xb34915c4w 0x5b93a154w"
         " 0x8dc0bf00w 0x3cc2f3ecw 0x03ad78a4w 0x6c8229e5w => 0");
  hk_row("hkFaTrF 3w 0x2dd62497w 0x2b35283ew 0xeee537a9w 0x19dacf12w"
         " 0x808b966dw 0xa0dddcf1w 0xd3ad8386w 0x6a0d3858w => 1");
  hk_row("hkFaTrF 3w 0x2dd62497w 0x2b35283ew 0xeee537a9w 0x19dacf12w"
         " 0x808b966dw 0xa0dddcf1w 0xd3ad8386w 0x6a0d3859w => 0");
  hk_row("hkFaTrF 4w 0x237becdcw 0x8e33d4faw 0xdd4a5727w 0x90897a93w"
         " 0x6717a5cbw 0xf3429e1bw 0x642cc09dw 0xbc571bcbw => 1");
  hk_row("hkFaTrF 4w 0x237becdcw 0x8e33d4faw 0xdd4a5727w 0x90897a93w"
         " 0x6717a5cbw 0xf3429e1bw 0x642cc09dw 0xbc571bccw => 0");
  hk_row("hkFaTrF 5w 0x15f989c1w 0x9b5a5af6w 0x228f0c76w 0x084ab7f8w"
         " 0x03f48daaw 0x4566f7baw 0xaf269df9w 0xcfacb1bfw => 1");
  hk_row("hkFaTrF 5w 0x15f989c1w 0x9b5a5af6w 0x228f0c76w 0x084ab7f8w"
         " 0x03f48daaw 0x4566f7baw 0xaf269df9w 0xcfacb1c0w => 0");
  hk_row("hkFaTrF 6w 0x12720f32w 0x067f562cw 0x0310aaf4w 0x66de942aw"
         " 0x2e8e769bw 0xfec6671ew 0xfae72862w 0x03eafea7w => 1");
  hk_row("hkFaTrF 6w 0x12720f32w 0x067f562cw 0x0310aaf4w 0x66de942aw"
         " 0x2e8e769bw 0xfec6671ew 0xfae72862w 0x03eafea8w => 0");
  hk_row("hkFaTrF 7w 0x16ffa9a6w 0x73534eedw 0x1ce96292w 0xc2357b72w"
         " 0x40d742bbw 0x3e7fb73ew 0x26220201w 0x049b8495w => 1");
  hk_row("hkFaTrF 7w 0x16ffa9a6w 0x73534eedw 0x1ce96292w 0xc2357b72w"
         " 0x40d742bbw 0x3e7fb73ew 0x26220201w 0x049b8496w => 0");
  hk_row("hkFaTrF 8w 0x2f22fb64w 0xe90845c2w 0xa8da12d1w 0x39de77f6w"
         " 0xf877c1afw 0x994a039fw 0x32dbeac5w 0x36a56c59w => 1");
  hk_row("hkFaTrF 8w 0x2f22fb64w 0xe90845c2w 0xa8da12d1w 0x39de77f6w"
         " 0xf877c1afw 0x994a039fw 0x32dbeac5w 0x36a56c5aw => 0");
  hk_row("hkFaTrF 9w 0x2b5e8971w 0x0a42126cw 0x1918cd82w 0xf0389464w"
         " 0x06618b24w 0xcf59d793w 0xfee19386w 0x8570ae72w => 1");
  hk_row("hkFaTrF 9w 0x2b5e8971w 0x0a42126cw 0x1918cd82w 0xf0389464w"
         " 0x06618b24w 0xcf59d793w 0xfee19386w 0x8570ae73w => 0");
  hk_row("hkFaTrF 10w 0x0ea8ea17w 0x924505acw 0xda358fe6w 0xce119282w"
         " 0x43b1bd4fw 0x83e3182cw 0x795633edw 0xba9c7ccbw => 1");
  hk_row("hkFaTrF 10w 0x0ea8ea17w 0x924505acw 0xda358fe6w 0xce119282w"
         " 0x43b1bd4fw 0x83e3182cw 0x795633edw 0xba9c7cccw => 0");
  hk_row("hkFaTrF 11w 0x0ea8ea17w 0x924505acw 0xda358fe6w 0xce119282w"
         " 0x43b1bd4fw 0x83e3182cw 0x795633edw 0xba9c7ccbw => 0");
  hk_row("hkFaTrU 0w 0x2ffbbd4cw 0x57d38c85w 0x7ef76ddaw 0xb003f391w"
         " 0x1a894b07w 0xc6428255w 0x8e06f1eaw 0xf574791aw => 1");
  hk_row("hkFaTrU 0w 0x2ffbbd4cw 0x57d38c85w 0x7ef76ddaw 0xb003f391w"
         " 0x1a894b07w 0xc6428255w 0x8e06f1eaw 0xf574791bw => 0");
  hk_row("hkFaTrU 10w 0x0085a6c8w 0x81c7a7ecw 0x05a83320w 0x378e6730w"
         " 0x924a0ecfw 0xb8354136w 0x47fd3f15w 0x919dbc8fw => 1");
  hk_row("hkFaTrU 10w 0x0085a6c8w 0x81c7a7ecw 0x05a83320w 0x378e6730w"
         " 0x924a0ecfw 0xb8354136w 0x47fd3f15w 0x919dbc90w => 0");
  hk_row("hkFaTrU 11w 0x0085a6c8w 0x81c7a7ecw 0x05a83320w 0x378e6730w"
         " 0x924a0ecfw 0xb8354136w 0x47fd3f15w 0x919dbc8fw => 0");
  hk_row("hkFaRej 214w 11w => 0");
  hk_row("hkFaRej 213w 11w => 1");
  hk_row("hkFaRej 100w 11w => 1");
  hk_row("hkFaRej 214w 0w => 1");
  hk_row("hkFaRej 214w 10w => 1");
  hk_row("hkFaRej 214w 12w => 1");
  hk_row("hkFaRejMore 11w => 1");
  hk_row("hkFaAlphas 29w 0x0ddd1f8fw 0x80d3145bw 0xd3ffd088w 0xb7283e9dw"
         " 0xc91af9c7w 0xc60254dfw 0x93d94367w 0x00d9eacdw => 1");
  hk_row("hkFaAlphas 29w 0x0ddd1f8fw 0x80d3145bw 0xd3ffd088w 0xb7283e9dw"
         " 0xc91af9c7w 0xc60254dfw 0x93d94367w 0x00d9eacew => 0");
  hk_row("hkFaGates 10w 0x1f249243w 0x75492de0w 0x405347b3w 0xc125b1d3w"
         " 0x7e458ee6w 0x0cc7904aw 0x407b6cd6w 0x5d3bed07w => 1");
  hk_row("hkFaGates 10w 0x1f249243w 0x75492de0w 0x405347b3w 0xc125b1d3w"
         " 0x7e458ee6w 0x0cc7904aw 0x407b6cd6w 0x5d3bed08w => 0");
  hk_row("hkFaAlphas 30w 0x0ddd1f8fw 0x80d3145bw 0xd3ffd088w 0xb7283e9dw"
         " 0xc91af9c7w 0xc60254dfw 0x93d94367w 0x00d9eacdw => 0");
  hk_row("hkFaGates 11w 0x1f249243w 0x75492de0w 0x405347b3w 0xc125b1d3w"
         " 0x7e458ee6w 0x0cc7904aw 0x407b6cd6w 0x5d3bed07w => 0");
  hk_row("hkFaAlphasN 30w => 1");
  hk_row("hkFaAlphasN 31w => 0");
  hk_row("hkFaGatesN 11w => 1");
  hk_row("hkFaGatesN 12w => 0");
  hk_row("hkNtOne 9w => 1");
  hk_row("hkNtOne 0x12345678w => 1");
  hk_row("hkNtOne 0w => 0");
  hk_row("hkNtOne 8w => 0");
  hk_row("hkFaSrOk => 1");
  hk_row("hkFaSrBump 0w => 0");
  hk_row("hkFaSrBump 1w => 0");
  hk_row("hkFaSrBump 3w => 0");
  hk_row("hkFaSrBump 92w => 0");
  hk_row("hkFaSrBump 93w => 1");
  hk_row("hkFaSrBump 100w => 1");
  hk_row("hkEn41 => 0");
  hk_row("hkEn42 => 1");
  hk_row("hkC1Zero => 1");
  hk_row("hkC1Two 0w 0w 16w 0w => 1");
  hk_row("hkC1Two 0w 0w 17w 0w => 0");
  hk_row("hkC1Ar 6w 0w 0w => 1");
  hk_row("hkC1Ar 6w 1w 0w => 1");
  hk_row("hkC1Ar 5w 0w 7w => 1");
  hk_row("hkC1Ar 5w 0w 0w => 0");
  hk_row("hkC1Rg 9w 2w 0w => 1");
  hk_row("hkC1Rg 9w 3w 0w => 1");
  hk_row("hkC1Rg 9w 4w 0w => 1");
  hk_row("hkC1Rg 9w 5w 0w => 1");
  hk_row("hkC1Rg 10w 4w 0w => 1");
  hk_row("hkC1Rg 10w 5w 168w => 1");
  hk_row("hkC1Two 24w 30w 6w 7w => 1");
  hk_row("hkC1Two 24w 30w 7w 0w => 1");
  hk_row("hkC1Two 27w 29w 9w 35w => 1");
  hk_row("hkC1Two 27w 29w 10w 28w => 1");
  hk_row("hkC1Two 27w 29w 11w 7w => 1");
  hk_row("hkC1Two 27w 29w 12w 7w => 1");
  hk_row("hkC1Two 27w 32w 9w 21w => 1");
  hk_row("hkC1Two 27w 32w 10w 7w => 1");
  hk_row("hkC1Two 27w 32w 11w 49w => 1");
  hk_row("hkC1Two 27w 32w 12w 42w => 1");
  hk_row("hkC1Two 28w 30w 13w 7w => 1");
  hk_row("hkC1Two 28w 30w 15w 7w => 1");
  hk_row("hkC1Two 28w 30w 16w 7w => 1");
  hk_row("hkC2Zero => 1");
  hk_row("hkC2Cnt 30w => 1");
  hk_row("hkC2Cnt 31w => 0");
  hk_row("hkC2R 0w 0w 9w 1w 33w 1w 0w 204974w 0w => 1");
  hk_row("hkC2R 0w 0w 9w 1w 33w 1w 0w 204975w 0w => 0");
  hk_row("hkC2R 0w 0w 9w 1w 33w 1w 1w 0w 0w => 1");
  hk_row("hkC2R 0w 0w 9w 1w 33w 1w 2w 7w 0w => 1");
  hk_row("hkC2R 0w 0w 10w 1w 41w 1w 0w 0w 1434818w => 1");
  hk_row("hkC2R 0w 0w 10w 1w 41w 1w 1w 7w 0w => 1");
  hk_row("hkC2R 0w 0w 7w 3w 33w 1w 0w 242242w 0w => 1");
  hk_row("hkC2R 33w 41w 29w 1w 5w 1w 0w 46585w 0w => 1");
  hk_row("hkC2R 33w 41w 30w 1w 6w 1w 0w 46585w 0w => 1");
  hk_row("hkC2R 33w 41w 31w 1w 7w 1w 0w 46585w 0w => 1");
  hk_row("hkC2R 33w 41w 32w 1w 8w 1w 0w 46585w 0w => 1");
  hk_row("hkC2R 33w 41w 29w 1w 1w 1w 0w 0w 46585w => 1");
  hk_row("hkC2R 33w 41w 30w 1w 2w 1w 0w 0w 46585w => 1");
  hk_row("hkC2R 33w 41w 31w 1w 3w 1w 0w 0w 46585w => 1");
  hk_row("hkC2R 33w 41w 32w 1w 4w 1w 0w 0w 46585w => 1");
  hk_row("hkC2R 0w 0w 36w 1w 11w 1w 3w 0w 7w => 1");
  hk_row("hkC2R 0w 0w 36w 2w 11w 3w 3w 7w 0w => 1");
  hk_row("hkC2R 0w 0w 36w 2w 0w 0w 5w 14w 0w => 1");
  hk_row("hkC2R 34w 0w 11w 1w 0w 0w 3w 840w 0w => 1");
  hk_row("hkC2R 34w 11w 12w 1w 0w 0w 4w 12w 0w => 1");
  hk_row("hkC2R 34w 35w 29w 1w 0w 0w 4w 0w 12w => 1");
  hk_row("hkC2R 34w 0w 12w 1w 0w 0w 3w 924w 0w => 1");
  hk_row("hkC2R 34w 0w 13w 1w 0w 0w 3w 1232w 0w => 1");
  hk_row("hkC2R 34w 0w 14w 1w 0w 0w 3w 2772w 0w => 1");
  hk_row("hkC2R 34w 0w 15w 1w 0w 0w 3w 10472w 0w => 1");
  hk_row("hkC2R 34w 0w 29w 1w 0w 0w 3w 924w 0w => 1");
  hk_row("hkC2R 34w 0w 30w 1w 0w 0w 3w 1232w 0w => 1");
  hk_row("hkC2R 34w 0w 31w 1w 0w 0w 3w 2772w 0w => 1");
  hk_row("hkC2R 34w 0w 18w 1w 0w 0w 3w 10472w 0w => 1");
  hk_row("hkC2R 34w 0w 17w 1w 37w 1w 3w 924w 0w => 1");
  hk_row("hkC2R 34w 0w 16w 1w 38w 1w 3w 1232w 0w => 1");
  hk_row("hkC2R 34w 0w 19w 1w 39w 1w 3w 2772w 0w => 1");
  hk_row("hkC2R 25w 18w 32w 2w 0w 0w 14w 14w 0w => 1");
  hk_row("hkC2R 25w 18w 40w 2w 0w 0w 19w 14w 0w => 1");
  hk_row("hkC2R 25w 18w 37w 3w 0w 0w 18w 42w 0w => 1");
  hk_row("hkC2R 25w 18w 37w 3w 0w 0w 19w 294w 0w => 1");
  hk_row("hkC2R 25w 18w 39w 1w 0w 0w 17w 63w 0w => 1");
  hk_row("hkC2R 25w 18w 39w 1w 0w 0w 19w 504w 0w => 1");
  hk_row("hkC2R 25w 18w 38w 1w 0w 0w 19w 140w 0w => 1");
  hk_row("hkC2R 25w 18w 39w 1w 37w 3w 17w 0w 210w => 1");
  hk_row("hkC2R 25w 20w 17w 1w 40w 1w 15w 7w 0w => 1");
  hk_row("hkC2R 25w 20w 17w 1w 37w 3w 16w 42w 0w => 1");
  hk_row("hkC2R 25w 20w 17w 1w 31w 1w 14w 56w 0w => 1");
  hk_row("hkC2R 25w 20w 17w 1w 30w 1w 14w 28w 0w => 1");
  hk_row("hkC2R 25w 20w 17w 1w 19w 1w 14w 7w 0w => 1");
  hk_row("hkC2R 25w 20w 17w 1w 29w 1w 14w 14w 0w => 1");
  hk_row("hkC2R 25w 20w 17w 1w 32w 1w 14w 0w 7w => 1");
  hk_row("hkC2R 25w 20w 17w 1w 32w 1w 15w 0w 7w => 1");
  hk_row("hkC2R 25w 20w 21w 1w 38w 1w 14w 7w 0w => 1");
  hk_row("hkC2R 25w 20w 21w 1w 31w 1w 14w 0w 7w => 1");
  hk_row("hkC2R 25w 20w 16w 1w 19w 1w 14w 7w 0w => 1");
  hk_row("hkC2R 25w 32w 17w 1w 0w 0w 20w 14w 0w => 1");
  hk_row("hkC2R 25w 32w 21w 1w 0w 0w 20w 14w 0w => 1");
  hk_row("hkC2R 25w 32w 21w 1w 0w 0w 21w 1w 0w => 1");
  hk_row("hkC2R 25w 32w 17w 1w 31w 1w 21w 0w 1w => 1");
  hk_row("hkC2R 25w 32w 17w 1w 30w 1w 20w 28w 0w => 1");
  hk_row("hkC2R 25w 32w 17w 1w 19w 1w 20w 42w 0w => 1");
  hk_row("hkC2R 25w 32w 17w 1w 29w 1w 20w 21w 0w => 1");
  hk_row("hkC2R 25w 32w 17w 1w 20w 3w 20w 0w 28w => 1");
  hk_row("hkC2R 25w 32w 21w 1w 20w 3w 21w 0w 2w => 1");
  hk_row("hkBat 1w 2w 3w 5w 7w 32w => 1");
  hk_row("hkBat 1w 2w 3w 5w 7w 33w => 0");
  hk_row("hkBatShort => 1");
  hk_row("hkBatNil => 1");
  hk_row("hkFaRel 0w => 1");
  hk_row("hkC2R 18w 0w 32w 2w 0w 0w 14w 0w 0w => 1");
  hk_row("hkC2R 32w 17w 0w 0w 0w 0w 20w 0w 0w => 1");
  hk_row("hkC2R 32w 21w 0w 0w 0w 0w 21w 0w 0w => 1");
  hk_row("hkC2R 25w 17w 32w 2w 0w 0w 20w 35w 0w => 1");
  hk_row("hkC2R 25w 21w 32w 2w 0w 0w 21w 2w 0w => 1");
  hk_row("hkC2R 25w 20w 21w 1w 30w 1w 14w 0w 7w => 1");
  hk_row("hkFaEnP 0w => 1");
  hk_row("hkFaRelLP 0w => 0");
  hk_row("hkFaRel1 0w => 1");
  hk_row("hkFaDlOk 0w => 1");
  hk_row("hkFaRelD 0w => 1");
  hk_row("hkDlR 1w 0w 0w 0w 0x10000005w 0x10000006w 42w 0w => 1");
  hk_row("hkDlR 0w 3w 2w 5w 5w 8w 40w 0w => 1");
  hk_row("hkDlR 1w 10w 1w 2w 0x10000010w 0x10000012w 25w 0w => 1");
  hk_row("hkDlR 1w 0w 0w 1w 0x10000005w 0x10000007w 36w 0w => 1");
  hk_row("hkDlR 1w 0w 1w 0w 0x10000006w 0x10000006w 35w 0w => 1");
  hk_row("hkDlR 1w 0w 0w 8w 0x10000005w 0x1000000ew 0w 6w => 1");
  hk_row("hkDlR 2w 1w 0w 0w 0x2000000bw 0x2000000dw 143w 0w => 1");
  hk_row("hkDlR 1w 0w 0w 0w 0x10000005w 0x10000006w 43w 0w => 0");
  hk_row("hkDlR 1w 0w 0w 1w 0x10000006w 0x10000006w 35w 0w => 0");
  hk_row("hkDlZ 1w 6w 0w 0w => 1");
  hk_row("hkDlZ 1w 0w 0w 7w => 1");
  hk_row("hkDlZ 1w 0w 0w 0w => 0");
  hk_row("hkDlNil 0w => 1");
  hk_row("hkDlOf 1w 0w 0w 1w 0x10000005w 0x10000007w 36w 0w => 1");
  hk_row("hkDlOf 1w 0w 1w 0w 0x10000006w 0x10000006w 35w 0w => 1");
  hk_row("hkDlOf 1w 10w 1w 2w 0x10000010w 0x10000012w 25w 0w => 1");
  hk_row("hkFaSubs 0w => 1");
  hk_row("hkFaSubs 1w => 0");
  hk_row("hkFaEnd 0w => 1");
  hk_row("hkFaEnd 1w => 0");
  hk_row("hkFaLastOk => 1");
  hk_row("hkFaLast 100w => 1");
  hk_row("hkFaLast 101w => 0");
  hk_row("hkFaLast 122w => 0");
  hk_row("hkFaLast 141w => 0");
  hk_row("hkFaLast 142w => 0");
  hk_row("hkFaDlV 0x0fba6588w 0x72e0320cw 0x212b950aw 0x23c84a74w"
         " 0x372f845ew 0xf8b2a311w 0xced40a4dw 0x8ed56fb2w => 1");
  hk_row("hkFaDlV 0x0fba6588w 0x72e0320cw 0x212b950aw 0x23c84a74w"
         " 0x372f845ew 0xf8b2a311w 0xced40a4dw 0x8ed56fb3w => 0");
  hk_row("hkFaRsV 0x04fa46f7w 0x8d87fa35w 0x9a0503caw 0xca019ae6w"
         " 0x8346924cw 0x3cc09965w 0x0fafe84fw 0x246d2081w => 1");
  hk_row("hkFaRsV 0x04fa46f7w 0x8d87fa35w 0x9a0503caw 0xca019ae6w"
         " 0x8346924cw 0x3cc09965w 0x0fafe84fw 0x246d2082w => 0");
  hk_row("hkFaLtV 0x1d2b5f43w 0xcf3c905cw 0x29e71896w 0xbe0f6f8bw"
         " 0xd54f430dw 0x3a260c1bw 0xa55077e8w 0x7f9e2248w => 1");
  hk_row("hkFaLtV 0x1d2b5f43w 0xcf3c905cw 0x29e71896w 0xbe0f6f8bw"
         " 0xd54f430dw 0x3a260c1bw 0xa55077e8w 0x7f9e2249w => 0");
  hk_row("hkFaRdV 0x27854c7ew 0x2be9dc1bw 0xb1d16daaw 0x58940b52w"
         " 0x75961d4dw 0x70fabd3aw 0xf355714fw 0x5708ee26w => 1");
  hk_row("hkFaRdV 0x27854c7ew 0x2be9dc1bw 0xb1d16daaw 0x58940b52w"
         " 0x75961d4dw 0x70fabd3aw 0xf355714fw 0x5708ee27w => 0");
  hk_row("hkFaLeV 0x0e79b774w 0x4243f9a3w 0x841857d2w 0xd874a455w"
         " 0xd93452eaw 0xa18bda81w 0xb042b629w 0x39178e7aw => 1");
  hk_row("hkFaLeV 0x0e79b774w 0x4243f9a3w 0x841857d2w 0xd874a455w"
         " 0xd93452eaw 0xa18bda81w 0xb042b629w 0x39178e7bw => 0");
  hk_row("hkFaEndV 0x1d2b5f43w 0xcf3c905cw 0x29e71896w 0xbe0f6f8bw"
         " 0xd54f430dw 0x3a260c1bw 0xa55077e8w 0x7f9e2248w => 1");
  hk_row("hkFaEndV 0x1d2b5f43w 0xcf3c905cw 0x29e71896w 0xbe0f6f8bw"
         " 0xd54f430dw 0x3a260c1bw 0xa55077e8w 0x7f9e2249w => 0");
  hk_row("hkShGg => 1");
  hk_row("hkShDenN 292w => 1");
  hk_row("hkShDenN 291w => 0");
  hk_row("hkShDenL => 1");
  hk_row("hkShDenKN 292w => 1");
  hk_row("hkShDenKN 291w => 0");
  hk_row("hkShDenKL => 1");
  hk_row("hkBInvOk => 1");
  hk_row("hkBInvOkM => 0");
  hk_row("hkBInvZ 0w => 1");
  hk_row("hkBInvZ 145w => 1");
  hk_row("hkBInvZ 291w => 1");
  hk_row("hkBInvZ 292w => 0");
  hk_row("hkShVanV 0x08521fbew 0x67e2cb5dw 0x7f2d0b98w 0x679f09few"
         " 0x96e82960w 0x44f91b75w 0x5491fa5bw 0x628cb7a4w => 1");
  hk_row("hkShVanV 0x08521fbew 0x67e2cb5dw 0x7f2d0b98w 0x679f09few"
         " 0x96e82960w 0x44f91b75w 0x5491fa5bw 0x628cb7a5w => 0");
  hk_row("hkShBEvV 0x262d1166w 0x191751f7w 0xfc23b426w 0x006e49a2w"
         " 0x86a5848ew 0xa7585bb6w 0xe3835f23w 0x104b8170w => 1");
  hk_row("hkShBEvV 0x262d1166w 0x191751f7w 0xfc23b426w 0x006e49a2w"
         " 0x86a5848ew 0xa7585bb6w 0xe3835f23w 0x104b8171w => 0");
  hk_row("hkShBEvM 0x262d1166w 0x191751f7w 0xfc23b426w 0x006e49a2w"
         " 0x86a5848ew 0xa7585bb6w 0xe3835f23w 0x104b8170w => 0");
  hk_row("hkShIzrV 0x2f1361ecw 0x6ea547ffw 0x6d9e0dccw 0xe6d4eb69w"
         " 0x04bbd014w 0xd1a97c2ew 0xc4aa4da9w 0x728b006dw => 1");
  hk_row("hkShIzrV 0x2f1361ecw 0x6ea547ffw 0x6d9e0dccw 0xe6d4eb69w"
         " 0x04bbd014w 0xd1a97c2ew 0xc4aa4da9w 0x728b006ew => 0");
  hk_row("hkShFoldV 0x19adcba3w 0x972d9d2cw 0xe6d9f081w 0x2b4f0037w"
         " 0x5561d72aw 0xdc5081e0w 0xf3569630w 0xa5d595acw => 1");
  hk_row("hkShFoldV 0x19adcba3w 0x972d9d2cw 0xe6d9f081w 0x2b4f0037w"
         " 0x5561d72aw 0xdc5081e0w 0xf3569630w 0xa5d595adw => 0");
  hk_row("hkShCtaV 0x3030fcb8w 0x8e826940w 0x96227139w 0x88dbbfcdw"
         " 0x7af06175w 0x5d762501w 0x43e61de0w 0x4baa20a4w => 1");
  hk_row("hkShCtaV 0x3030fcb8w 0x8e826940w 0x96227139w 0x88dbbfcdw"
         " 0x7af06175w 0x5d762501w 0x43e61de0w 0x4baa20a5w => 0");
  hk_row("hkShCtaM 0x3030fcb8w 0x8e826940w 0x96227139w 0x88dbbfcdw"
         " 0x7af06175w 0x5d762501w 0x43e61de0w 0x4baa20a4w => 0");
  hk_row("hkShScV 1w 0x0892aa04w 0xb92525bfw 0x6d737bd7w 0xc6072b2cw"
         " 0x5a02f98dw 0x0e3118a9w 0xa6ed5090w 0xdec1d11aw => 1");
  hk_row("hkShScV 1w 0x0892aa04w 0xb92525bfw 0x6d737bd7w 0xc6072b2cw"
         " 0x5a02f98dw 0x0e3118a9w 0xa6ed5090w 0xdec1d11bw => 0");
  hk_row("hkShScV 30w 0x2549764cw 0x6e1808d0w 0x231ef739w 0x2783cf28w"
         " 0x9878d931w 0xcd3b0cebw 0x88136824w 0x6cd594fdw => 1");
  hk_row("hkShScV 30w 0x2549764cw 0x6e1808d0w 0x231ef739w 0x2783cf28w"
         " 0x9878d931w 0xcd3b0cebw 0x88136824w 0x6cd594few => 0");
  hk_row("hkShScV 38w 0x130839c9w 0x65c4175fw 0x1af4bdb8w 0xa4b1b46dw"
         " 0x981e36ebw 0xf692896dw 0x7a20f8c6w 0x7e75f692w => 1");
  hk_row("hkShScV 38w 0x130839c9w 0x65c4175fw 0x1af4bdb8w 0xa4b1b46dw"
         " 0x981e36ebw 0xf692896dw 0x7a20f8c6w 0x7e75f693w => 0");
  hk_row("hkShScV 48w 0x0f538fd2w 0xbc281998w 0x3ea4e604w 0xfa4423a1w"
         " 0xd74bf7ccw 0x813708c0w 0x38177beew 0x236913fcw => 1");
  hk_row("hkShScV 48w 0x0f538fd2w 0xbc281998w 0x3ea4e604w 0xfa4423a1w"
         " 0xd74bf7ccw 0x813708c0w 0x38177beew 0x236913fdw => 0");
  hk_row("hkShScV 49w 0x2437b2d2w 0x86f4cc52w 0xcce4c08bw 0x032ec2c0w"
         " 0x1d9f8547w 0xfb09078aw 0x43bcfc15w 0x5e03e7ecw => 1");
  hk_row("hkShScV 49w 0x2437b2d2w 0x86f4cc52w 0xcce4c08bw 0x032ec2c0w"
         " 0x1d9f8547w 0xfb09078aw 0x43bcfc15w 0x5e03e7edw => 0");
  hk_row("hkShScV 50w 0x1f56147cw 0x25440176w 0xabda2687w 0xc05f20aaw"
         " 0x62b9c4c4w 0xb17401f4w 0x2cfb03fcw 0x39ac3b83w => 1");
  hk_row("hkShScV 50w 0x1f56147cw 0x25440176w 0xabda2687w 0xc05f20aaw"
         " 0x62b9c4c4w 0xb17401f4w 0x2cfb03fcw 0x39ac3b84w => 0");
  hk_row("hkShCpeV 0w 0x222f7524w 0x418d865cw 0x5c854d76w 0xa604baaaw"
         " 0x371a1f02w 0x0cc7e85ew 0x3068ad8dw 0x7b15cb3bw => 1");
  hk_row("hkShCpeV 0w 0x222f7524w 0x418d865cw 0x5c854d76w 0xa604baaaw"
         " 0x371a1f02w 0x0cc7e85ew 0x3068ad8dw 0x7b15cb3cw => 0");
  hk_row("hkShConsV 0w 0x00000000w 0x00000000w 0x00000000w 0x00000000w"
         " 0x00000000w 0x00000000w 0x00000000w 0x00000000w => 1");
  hk_row("hkShConsV 0w 0x00000000w 0x00000000w 0x00000000w 0x00000000w"
         " 0x00000000w 0x00000000w 0x00000000w 0x00000001w => 0");
  hk_row("hkShConsM 142w 0w 0x00000000w 0x00000000w 0x00000000w 0x00000000w"
         " 0x00000000w 0x00000000w 0x00000000w 0x00000000w => 0");
  hk_row("hkShConsM 154w 0w 0x00000000w 0x00000000w 0x00000000w 0x00000000w"
         " 0x00000000w 0x00000000w 0x00000000w 0x00000000w => 0");
  hk_row("hkShConsM 155w 0w 0x00000000w 0x00000000w 0x00000000w 0x00000000w"
         " 0x00000000w 0x00000000w 0x00000000w 0x00000000w => 0");
  hk_row("hkShConsM 156w 0w 0x00000000w 0x00000000w 0x00000000w 0x00000000w"
         " 0x00000000w 0x00000000w 0x00000000w 0x00000000w => 0");
  hk_row("hkShConsM 157w 0w 0x00000000w 0x00000000w 0x00000000w 0x00000000w"
         " 0x00000000w 0x00000000w 0x00000000w 0x00000000w => 0");
  hk_row("hkG2FixV 0w 0w"
         " => 1");
  hk_row("hkG2FixV 1w 0w"
         " => 0");
  hk_row("hkG2VkV 0w 0w"
         " => 1");
  hk_row("hkG2VkV 1w 0w"
         " => 0");
  hk_row("hkLimbZV 0w"
         " => 1");
  hk_row("hkLimbZB 0w 0w"
         " => 0");
  hk_row("hkLimbZB 7w 0w"
         " => 0");
  hk_row("hkLimbZB 8w 0w"
         " => 1");
  hk_row("hkP0XV 0w 0x15a763d0w 0xbb7df5b1w 0x71bfe955w 0x67e61da7w"
         " 0xa8bb48d2w 0x72b5091bw 0xf1dab591w 0x8a50db92w => 1");
  hk_row("hkP0XV 0w 0x15a763d0w 0xbb7df5b1w 0x71bfe955w 0x67e61da7w"
         " 0xa8bb48d2w 0x72b5091bw 0xf1dab591w 0x8a50db93w => 0");
  hk_row("hkP0YV 0w 0x0aa92c67w 0x2b1b6941w 0x9c09e390w 0x6ea195bew"
         " 0x18920a1bw 0x6ca49432w 0x560fb2b2w 0xaca88482w => 1");
  hk_row("hkP0YV 0w 0x0aa92c67w 0x2b1b6941w 0x9c09e390w 0x6ea195bew"
         " 0x18920a1bw 0x6ca49432w 0x560fb2b2w 0xaca88483w => 0");
  hk_row("hkP0XM 143w 0w 0x15a763d0w 0xbb7df5b1w 0x71bfe955w 0x67e61da7w"
         " 0xa8bb48d2w 0x72b5091bw 0xf1dab591w 0x8a50db92w => 0");
  hk_row("hkPairV 0w"
         " => 1");
  hk_row("hkPairM 143w 0w"
         " => 0");
  hk_row("zkKV 0w"
         " => 1");
  hk_row("zkScV 0w"
         " => 1");
  hk_row("zkHdrV 0w"
         " => 1");
  hk_row("zkFaV 0w"
         " => 1");
  hk_row("zkFaM 195w 0w"
         " => 0");
  hk_row("zkFaP 0w 0w"
         " => 0");
  hk_row("zkFbV 0w"
         " => 1");
  hk_row("zkShareRow"
         " => reject Fe badShare");
  hk_row("zkShareFaOneRow"
         " => reject Fe badShare");
  hk_row("zkCheckOkRow"
         " => accept Fe (fe 0xb5f30fd4w 0x935555e8w 0x044942ebw 0xadd5bb93w"
         " 0x34e1bc8cw 0x6df53924w 0x58ac92f7w 0x12b3a398w)");
  hk_row("zkCheckRow"
         " => reject Fe badProof");
  hk_row("zkCheckBadRow"
         " => reject Fe badProof");
  printf("test/crypto/share zkShareOkRow"
         " => accept Fe (fe 0x6549064aw 0xc2fda5e0w 0x0080af10w 0xe95a9b1ew"
         " 0x42ef1a59w 0xe69da907w 0x9627c7bcw 0x2c628e16w)\n");
  printf("test/crypto/share zkShareBadItRow => reject Fe badShare\n");
  printf("test/crypto/share zkShareOnePubRow => reject Fe badShare\n");
  printf("test/crypto/share zkShareThreePubRow => reject Fe badShare\n");
  printf("test/crypto/share zkCheckShareTwoRow => reject Fe badProof\n");
}

/* The ChaCha20 rows (S8d, RFC 8439). This section is written from the RFC
   text: cc_qr is the quarter round of section 2.1, cc_block is the block
   function of section 2.3 and cc_xor is the cipher of section 2.4. A state
   is 16 words: the 4 constants, the 8 key words, the block counter and the
   3 nonce words. The known answers are the test vectors of sections 2.1.1
   and 2.3.2 and the two blocks and the cipher text of section 2.4.2. The
   rows are in test/crypto/chacha.lang: ccQA to ccQD give the 4 words of one
   quarter round; ccB0, ccB15 and ccBX give word 0, word 15 and the xor of
   the 16 words of one block (the key, the counter, the nonce); sdX gives the
   xor of the 16 words of sdExpand (the seed, the stream tag, the block
   index: the counter is the index and the nonce is (tag, 0, 0)). */
static const char CC_PLAIN[] =
    "Ladies and Gentlemen of the class of '99: If I could offer you o"
    "nly one tip for the future, sunscreen would be it.";
static const char CC_CIPHER[] =
    "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
    "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
    "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
    "5af90bbf74a35be6b40b8eedf2785e42874d";

static uint32_t cc_rotl(uint32_t x, unsigned n) {
  return (x << n) | (x >> (32u - n));
}

/* The quarter round on the words A, B, C and D of the state S. */
static void cc_qr(uint32_t *s, size_t a, size_t b, size_t c, size_t d) {
  s[a] += s[b];
  s[d] = cc_rotl(s[d] ^ s[a], 16u);
  s[c] += s[d];
  s[b] = cc_rotl(s[b] ^ s[c], 12u);
  s[a] += s[b];
  s[d] = cc_rotl(s[d] ^ s[a], 8u);
  s[c] += s[d];
  s[b] = cc_rotl(s[b] ^ s[c], 7u);
}

/* The block of the key KEY (8 words), the counter CT and the nonce NONCE (3
   words): 10 times the 4 column rounds and the 4 diagonal rounds, then the
   add of the input state. */
static void cc_block(const uint32_t *key, uint32_t ct, const uint32_t *nonce, uint32_t *out) {
  static const uint32_t SIGMA[4] = {0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u};
  uint32_t in[16];
  size_t i;
  memcpy(in, SIGMA, sizeof SIGMA);
  memcpy(in + 4, key, 8u * sizeof in[0]);
  in[12] = ct;
  memcpy(in + 13, nonce, 3u * sizeof in[0]);
  memcpy(out, in, sizeof in);
  for (i = 0u; i < 10u; i++) {
    cc_qr(out, 0u, 4u, 8u, 12u);
    cc_qr(out, 1u, 5u, 9u, 13u);
    cc_qr(out, 2u, 6u, 10u, 14u);
    cc_qr(out, 3u, 7u, 11u, 15u);
    cc_qr(out, 0u, 5u, 10u, 15u);
    cc_qr(out, 1u, 6u, 11u, 12u);
    cc_qr(out, 2u, 7u, 8u, 13u);
    cc_qr(out, 3u, 4u, 9u, 14u);
  }
  for (i = 0u; i < 16u; i++)
    out[i] += in[i];
}

/* The cipher of section 2.4 on the N bytes of IN: the byte I is in the block
   of the counter CT + I / 64, and each word of a block gives 4 bytes, the
   least significant first. */
static void cc_xor(const uint32_t *key, uint32_t ct, const uint32_t *nonce, const unsigned char *in, size_t n,
                   unsigned char *out) {
  uint32_t blk[16];
  size_t i;
  memset(blk, 0, sizeof blk);
  for (i = 0u; i < n; i++) {
    if (i % 64u == 0u)
      cc_block(key, ct + (uint32_t)(i / 64u), nonce, blk);
    out[i] = (unsigned char)(in[i] ^ (blk[(i % 64u) / 4u] >> (8u * (i % 4u))));
  }
}

/* The 4 rows of the quarter round of IN. WANT is the known answer, or NULL. */
static void cc_qr_rows(const uint32_t *in, const uint32_t *want, unsigned *bad) {
  uint32_t s[4];
  size_t i;
  size_t j;
  memcpy(s, in, sizeof s);
  cc_qr(s, 0u, 1u, 2u, 3u);
  if (want != NULL && memcmp(s, want, sizeof s) != 0)
    (*bad)++;
  for (i = 0u; i < 4u; i++) {
    printf("test/crypto/chacha ccQ%c", "ABCD"[i]);
    for (j = 0u; j < 4u; j++)
      put_word(in[j]);
    printf(" =>");
    put_word(s[i]);
    printf("\n");
  }
}

/* Print the row NAME: the 8 words of KEY, the N words of REST, the result R. */
static void cc_put_row(const char *name, const uint32_t *key, const uint32_t *rest, size_t n, uint32_t r) {
  size_t i;
  printf("test/crypto/chacha %s", name);
  for (i = 0u; i < 8u; i++)
    put_word(key[i]);
  for (i = 0u; i < n; i++)
    put_word(rest[i]);
  printf(" =>");
  put_word(r);
  printf("\n");
}

static uint32_t cc_xor_all(const uint32_t *s) {
  uint32_t x = 0u;
  size_t i;
  for (i = 0u; i < 16u; i++)
    x ^= s[i];
  return x;
}

/* The 3 rows of one block. WANT is the known block, or NULL. */
static void cc_blk_rows(const uint32_t *key, uint32_t ct, const uint32_t *nonce, const uint32_t *want, unsigned *bad) {
  uint32_t rest[4];
  uint32_t out[16];
  rest[0] = ct;
  memcpy(rest + 1, nonce, 3u * sizeof rest[0]);
  cc_block(key, ct, nonce, out);
  if (want != NULL && memcmp(out, want, sizeof out) != 0)
    (*bad)++;
  cc_put_row("ccB0", key, rest, 4u, out[0]);
  cc_put_row("ccB15", key, rest, 4u, out[15]);
  cc_put_row("ccBX", key, rest, 4u, cc_xor_all(out));
}

/* The row of sdExpand: the block IX of the stream TAG of SEED. */
static void sd_row(const uint32_t *seed, uint32_t tag, uint32_t ix) {
  uint32_t rest[2];
  uint32_t nonce[3] = {0u, 0u, 0u};
  uint32_t out[16];
  rest[0] = tag;
  rest[1] = ix;
  nonce[0] = tag;
  cc_block(seed, ix, nonce, out);
  cc_put_row("sdX", seed, rest, 2u, cc_xor_all(out));
}

/* The known answers of the RFC, one edge row of the quarter round, then the
   rows from the generator. The first key from the generator gets the first
   word 0: ccGate compares the first seed word with 0. The cipher text of
   section 2.4.2 is a check of the C code only. */
static void chacha_rows(Rng *rng, unsigned *bad) {
  static const uint32_t QR_IN[4] = {0x11111111u, 0x01020304u, 0x9b8d6f43u, 0x01234567u};
  static const uint32_t QR_OUT[4] = {0xea2a92f4u, 0xcb1cf8ceu, 0x4581472eu, 0x5881c4bbu};
  static const uint32_t ONES[4] = {0xffffffffu, 0xffffffffu, 0xffffffffu, 0xffffffffu};
  static const uint32_t KEY[8] = {
      0x03020100u, 0x07060504u, 0x0b0a0908u, 0x0f0e0d0cu,
      0x13121110u, 0x17161514u, 0x1b1a1918u, 0x1f1e1d1cu,
  };
  static const uint32_t NONCE_232[3] = {0x09000000u, 0x4a000000u, 0x00000000u};
  static const uint32_t NONCE_242[3] = {0x00000000u, 0x4a000000u, 0x00000000u};
  static const uint32_t BLOCK_232[16] = {
      0xe4e7f110u, 0x15593bd1u, 0x1fdd0f50u, 0xc47120a3u,
      0xc7f4d1c7u, 0x0368c033u, 0x9aaa2204u, 0x4e6cd4c3u,
      0x466482d2u, 0x09aa9f07u, 0x05d7c214u, 0xa2028bd9u,
      0xd19c12b5u, 0xb94e16deu, 0xe883d0cbu, 0x4e3c50a2u,
  };
  static const uint32_t BLOCK_242A[16] = {
      0xf3514f22u, 0xe1d91b40u, 0x6f27de2fu, 0xed1d63b8u,
      0x821f138cu, 0xe2062c3du, 0xecca4f7eu, 0x78cff39eu,
      0xa30a3b8au, 0x920a6072u, 0xcd7479b5u, 0x34932bedu,
      0x40ba4c79u, 0xcd343ec6u, 0x4c2c21eau, 0xb7417df0u,
  };
  static const uint32_t BLOCK_242B[16] = {
      0x9f74a669u, 0x410f633fu, 0x28feca22u, 0x7ec44decu,
      0x6d34d426u, 0x738cb970u, 0x3ac5e9f3u, 0x45590cc4u,
      0xda6e8b39u, 0x892c831au, 0xcdea67c1u, 0x2b7e1d90u,
      0x037463f3u, 0xa11a2073u, 0xe8bcfb88u, 0xedc49139u,
  };
  unsigned char ct[sizeof CC_PLAIN - 1u];
  char hex[2u * sizeof ct + 1u];
  uint32_t q[4];
  uint32_t k[8];
  uint32_t n[3];
  size_t i;
  size_t j;
  cc_qr_rows(QR_IN, QR_OUT, bad);
  cc_qr_rows(ONES, NULL, bad);
  for (j = 0u; j < 2u; j++) {
    for (i = 0u; i < 4u; i++)
      q[i] = next32(rng);
    cc_qr_rows(q, NULL, bad);
  }
  cc_blk_rows(KEY, 1u, NONCE_232, BLOCK_232, bad);
  cc_blk_rows(KEY, 1u, NONCE_242, BLOCK_242A, bad);
  cc_blk_rows(KEY, 2u, NONCE_242, BLOCK_242B, bad);
  cc_xor(KEY, 1u, NONCE_242, (const unsigned char *)CC_PLAIN, sizeof ct, ct);
  for (i = 0u; i < sizeof ct; i++)
    snprintf(hex + 2u * i, 3u, "%02x", (unsigned)ct[i]);
  if (strcmp(hex, CC_CIPHER) != 0)
    (*bad)++;
  for (j = 0u; j < 2u; j++) {
    for (i = 0u; i < 8u; i++)
      k[i] = next32(rng);
    for (i = 0u; i < 3u; i++)
      n[i] = next32(rng);
    if (j == 0u)
      k[0] = 0u;
    cc_blk_rows(k, next32(rng), n, NULL, bad);
    sd_row(k, n[0], n[1]);
  }
  sd_row(KEY, 7u, 3u);
}

/* The MPC output check rows (S8d, Q-S8d-2 (a), Q-S8d-u1-4 (a)): the n-of-n
   check mpcAtt, the rows of test/crypto/att.lang. The members are the keys 1
   to 4 and the run id is 1. An entry (K, D) is the signature by key K on
   msOutput 1 D (sc_sign: the fxOutK and fxOutThreeK fixtures). A row asks
   for the digest ASK. The signature by key K on msOutput 1 D passes the
   Schnorr check on msOutput 1 ASK only when D = ASK, thus a row gives 1 when
   each member has an entry with D = ASK. A member with two entries counts
   one time. The ck rows give 1: each fixture signature on msOutput 1 2
   passes the guest schnorrCheck. */
typedef struct {
  const char *name;
  uint64_t ask;
  unsigned count;
  unsigned key[4];
  uint64_t dig[4];
  unsigned want;
} AttRow;

static void att_rows(unsigned *bad) {
  static const AttRow ROWS[] = {
      {"attGood", 2u, 4u, {1u, 2u, 3u, 4u}, {2u, 2u, 2u, 2u}, 1u},
      {"attMissing", 2u, 3u, {1u, 2u, 3u, 0u}, {2u, 2u, 2u, 0u}, 0u},
      {"attTwice", 2u, 4u, {1u, 2u, 4u, 4u}, {2u, 2u, 2u, 2u}, 0u},
      {"attBadSig", 2u, 4u, {1u, 2u, 3u, 4u}, {2u, 2u, 2u, 3u}, 0u},
      {"attDigest", 3u, 4u, {1u, 2u, 3u, 4u}, {2u, 2u, 2u, 2u}, 0u},
  };
  static PoseidonParams p;
  Fe m2;
  Fe m3;
  size_t i;
  unsigned j;
  unsigned k;
  unsigned seen;
  unsigned got;
  poseidon_params(&p, &BN254_FR);
  sc_msg_pair(&m2, &p, 4u, 1u, 2u);
  sc_msg_pair(&m3, &p, 4u, 1u, 3u);
  if (memcmp(&m2, &m3, sizeof m2) == 0) {
    fputs("cryptotool: msOutput 1 2 and msOutput 1 3 are the same\n", stderr);
    (*bad)++;
  }
  for (k = 1u; k <= 4u; k++)
    printf("test/crypto/att ckOutK%u => 1\n", k);
  for (i = 0u; i < sizeof ROWS / sizeof ROWS[0]; i++) {
    seen = 0u;
    for (j = 0u; j < ROWS[i].count; j++) {
      k = ROWS[i].key[j];
      if (k >= 1u && k <= 4u && ROWS[i].dig[j] == ROWS[i].ask)
        seen |= 1u << (k - 1u);
    }
    got = seen == 0xfu ? 1u : 0u;
    if (got != ROWS[i].want) {
      fputs("cryptotool: an MPC output check row is not as expected\n", stderr);
      (*bad)++;
    }
    printf("test/crypto/att %s => %u\n", ROWS[i].name, got);
  }
}

/* Print A as 0x plus 64 lowercase big-endian hex digits to F. */
static int fe_put_hex(FILE *f, const Fe *a) {
  char s[67];
  size_t i;
  s[0] = '0';
  s[1] = 'x';
  for (i = 0u; i < BN_LIMBS; i++)
    snprintf(s + 2u + 8u * i, 9u, "%08x", (unsigned)a->w[BN_LIMBS - 1u - i]);
  return fputs(s, f) != EOF;
}

/* Noir known-answer test data writer (Prover.toml and src/kat.nr for
   intent, cross, elig and share) and guest parity printer from the C
   Poseidon and BN254 oracle. */
static const char NK_HEAD_TOML[] =
    "# `cryptotool noirkat DIR` writes this text. Do not edit it: the gate compares it byte for byte.\n";
static const char NK_HEAD_NR[] =
    "// `cryptotool noirkat DIR` writes this text. Do not edit it: the gate compares it byte for byte.\n";

enum {
  NK_TAG_STMT = 5,
  NK_TAG_CROSS = 6,
  NK_TAG_ELIG = 7,
  NK_TAG_SECRET = 8,
  NK_TAG_LEAF = 9,
  NK_TAG_NODE = 10,
  NK_TAG_HANDLE = 11,
  NK_TAG_SHARE = 12,
  NK_TAG_KEY = 13,
  NK_TAG_CT = 14
};

/* Shared intent inputs for intent, cross, elig, share and noirguest. */
#define NK_NF 5ULL
#define NK_TIN 1ULL
#define NK_TOUT 2ULL
#define NK_SO 12ULL
#define NK_WS 3u
#define NK_WLP 4u
#define NK_DL 20u
#define NK_A 9ULL
#define NK_RHO_A 1001ULL
#define NK_M 7ULL
#define NK_RHO_M 1002ULL
#define NK_RHO_O 1003ULL

typedef struct {
  const char *name;
  uint64_t o;
  uint32_t h;
} NkCrossCase;

static const NkCrossCase NK_CROSS[6] = {
    {"START", 12ULL, 3u},
    {"END", 8ULL, 8u},
    {"TIE", 10ULL, 5u},
    {"NO", 7ULL, 7u},
    {"BEFORE", 12ULL, 2u},
    {"AFTER", 6ULL, 11u},
};

static FILE *nk_open(const char *dir, const char *rel) {
  char path[1024];
  int n = snprintf(path, sizeof path, "%s/%s", dir, rel);
  FILE *f;
  if (n < 0 || (size_t)n >= sizeof path) {
    fprintf(stderr, "cryptotool: noirkat path too long: %s/%s\n", dir, rel);
    return NULL;
  }
  f = fopen(path, "wb");
  if (f == NULL)
    fprintf(stderr, "cryptotool: cannot write %s\n", path);
  return f;
}

static int nk_close(FILE *f, int ok, const char *rel) {
  int err = ferror(f);
  int closed = fclose(f) == 0;
  if (!ok || err || !closed) {
    fprintf(stderr, "cryptotool: write error on %s\n", rel);
    return 0;
  }
  return 1;
}

static int nk_field_nr(FILE *f, const char *name, const Fe *v) {
  return fprintf(f, "pub global %s: Field = ", name) >= 0 &&
         fe_put_hex(f, v) && fputs(";\n", f) != EOF;
}

static int nk_u64_nr(FILE *f, const char *name, uint64_t v) {
  return fprintf(f, "pub global %s: u64 = %llu;\n", name, (unsigned long long)v) >= 0;
}

static int nk_u32_nr(FILE *f, const char *name, uint32_t v) {
  return fprintf(f, "pub global %s: u32 = %u;\n", name, (unsigned)v) >= 0;
}

static int nk_field_arr_nr(FILE *f, const char *name, const Fe *xs, size_t n) {
  size_t i;
  int ok = fprintf(f, "pub global %s: [Field; %u] = [", name, (unsigned)n) >= 0;
  for (i = 0u; ok && i < n; i++) {
    if (i > 0u)
      ok = fputs(", ", f) != EOF;
    ok = ok && fe_put_hex(f, &xs[i]);
  }
  return ok && fputs("];\n", f) != EOF;
}

static int nk_u64_arr_nr(FILE *f, const char *name, const uint64_t *xs, size_t n) {
  size_t i;
  int ok = fprintf(f, "pub global %s: [u64; %u] = [", name, (unsigned)n) >= 0;
  for (i = 0u; ok && i < n; i++) {
    if (i > 0u)
      ok = fputs(", ", f) != EOF;
    ok = ok && fprintf(f, "%llu", (unsigned long long)xs[i]) >= 0;
  }
  return ok && fputs("];\n", f) != EOF;
}

static int nk_field_toml(FILE *f, const char *name, const Fe *v) {
  return fprintf(f, "%s = \"", name) >= 0 && fe_put_hex(f, v) && fputs("\"\n", f) != EOF;
}

static int nk_u64_toml(FILE *f, const char *name, uint64_t v) {
  return fprintf(f, "%s = %llu\n", name, (unsigned long long)v) >= 0;
}

static int nk_u32_toml(FILE *f, const char *name, uint32_t v) {
  return fprintf(f, "%s = %u\n", name, (unsigned)v) >= 0;
}

static int nk_field_arr_toml(FILE *f, const char *name, const Fe *xs, size_t n) {
  size_t i;
  int ok = fprintf(f, "%s = [", name) >= 0;
  for (i = 0u; ok && i < n; i++) {
    if (i > 0u)
      ok = fputs(", ", f) != EOF;
    ok = ok && fputs("\"", f) != EOF && fe_put_hex(f, &xs[i]) && fputs("\"", f) != EOF;
  }
  return ok && fputs("]\n", f) != EOF;
}

static void nk_intent_msg(Fe *out, const PoseidonParams *p) {
  uint64_t v[7] = {NK_NF, NK_TIN, NK_TOUT, NK_SO, (uint64_t)NK_WS, (uint64_t)NK_WLP, (uint64_t)NK_DL};
  sc_msg_intent(out, p, v);
}

static void nk_cm(Fe *out, const PoseidonParams *p, uint64_t v, const Fe *rho) {
  Fe fv;
  fe_from_u64(&fv, v);
  sc_p2(out, p, &fv, rho);
}

static void nk_stmt(Fe *out, const PoseidonParams *p, const Fe *msg, const Fe *cm_a, const Fe *cm_m) {
  Fe cms;
  sc_p2(&cms, p, cm_a, cm_m);
  sc_msg_word(out, p, NK_TAG_STMT, msg, &cms);
}

static void nk_mul_add(U256 *acc, uint64_t a, uint64_t b) {
  U256 ua;
  U256 ub;
  U256 prod;
  u256_from_u64(&ua, a);
  u256_from_u64(&ub, b);
  u256_mul(&prod, &ua, &ub);
  u256_add(acc, acc, &prod);
}

/* Mirror of r_cross decay test: 1 when lhs <= rhs at the clamped height. */
static uint64_t nk_decay_test(uint32_t ws, uint32_t wlp, uint64_t so, uint64_t m, uint64_t o,
                              uint32_t h) {
  uint64_t wl = (uint64_t)wlp + 1ULL;
  uint64_t s = (uint64_t)ws;
  uint64_t hh = (uint64_t)h;
  uint64_t hc = hh < s ? s : (hh > s + wl ? s + wl : hh);
  U256 lhs;
  U256 rhs;
  u256_from_u64(&lhs, 0u);
  nk_mul_add(&lhs, wl, so);
  nk_mul_add(&lhs, hc, m);
  nk_mul_add(&lhs, s, so);
  u256_from_u64(&rhs, 0u);
  nk_mul_add(&rhs, wl, o);
  nk_mul_add(&rhs, hc, so);
  nk_mul_add(&rhs, s, m);
  return u256_cmp(&lhs, &rhs) <= 0 ? 1u : 0u;
}

static void nk_cross_d(Fe *out, const PoseidonParams *p, const Fe *st, uint64_t o, const Fe *rho_o,
                       uint32_t h, const Fe *bit) {
  Fe cm_o;
  Fe fh;
  Fe hb;
  Fe right;
  nk_cm(&cm_o, p, o, rho_o);
  fe_from_u64(&fh, (uint64_t)h);
  sc_msg_word(&hb, p, NK_TAG_CROSS, &fh, bit);
  sc_msg_word(&right, p, NK_TAG_CROSS, &cm_o, &hb);
  sc_msg_word(out, p, NK_TAG_CROSS, st, &right);
}

static int nk_write_intent(const PoseidonParams *p, const char *dir, Fe *in_d_out, Fe *cm_a_out) {
  Fe nf;
  Fe tin;
  Fe tout;
  Fe rho_a;
  Fe rho_m;
  Fe msg;
  Fe cm_a;
  Fe cm_m;
  Fe cm_m_eq;
  Fe cm_a0;
  Fe cm_m_hi;
  Fe in_d;
  Fe in_d_eq;
  Fe in_d_a0;
  Fe in_d_mhi;
  FILE *f;
  int ok;
  fe_from_u64(&nf, NK_NF);
  fe_from_u64(&tin, NK_TIN);
  fe_from_u64(&tout, NK_TOUT);
  fe_from_u64(&rho_a, NK_RHO_A);
  fe_from_u64(&rho_m, NK_RHO_M);
  nk_intent_msg(&msg, p);
  nk_cm(&cm_a, p, NK_A, &rho_a);
  nk_cm(&cm_m, p, NK_M, &rho_m);
  nk_stmt(&in_d, p, &msg, &cm_a, &cm_m);
  nk_cm(&cm_m_eq, p, NK_SO, &rho_m);
  nk_stmt(&in_d_eq, p, &msg, &cm_a, &cm_m_eq);
  nk_cm(&cm_a0, p, 0u, &rho_a);
  nk_stmt(&in_d_a0, p, &msg, &cm_a0, &cm_m);
  nk_cm(&cm_m_hi, p, NK_SO + 1ULL, &rho_m);
  nk_stmt(&in_d_mhi, p, &msg, &cm_a, &cm_m_hi);
  *in_d_out = in_d;
  *cm_a_out = cm_a;

  f = nk_open(dir, "intent/Prover.toml");
  if (f == NULL)
    return 0;
  ok = fputs(NK_HEAD_TOML, f) != EOF &&
       nk_field_toml(f, "d", &in_d) &&
       nk_field_toml(f, "nf", &nf) &&
       nk_field_toml(f, "tin", &tin) &&
       nk_field_toml(f, "tout", &tout) &&
       nk_u64_toml(f, "so", NK_SO) &&
       nk_u32_toml(f, "ws", NK_WS) &&
       nk_u32_toml(f, "wlp", NK_WLP) &&
       nk_u32_toml(f, "dl", NK_DL) &&
       nk_u64_toml(f, "a", NK_A) &&
       nk_field_toml(f, "rho_a", &rho_a) &&
       nk_u64_toml(f, "m", NK_M) &&
       nk_field_toml(f, "rho_m", &rho_m);
  if (!nk_close(f, ok, "intent/Prover.toml"))
    return 0;

  f = nk_open(dir, "intent/src/kat.nr");
  if (f == NULL)
    return 0;
  ok = fputs(NK_HEAD_NR, f) != EOF &&
       nk_field_nr(f, "IN_D", &in_d) &&
       nk_field_nr(f, "IN_NF", &nf) &&
       nk_field_nr(f, "IN_TIN", &tin) &&
       nk_field_nr(f, "IN_TOUT", &tout) &&
       nk_u64_nr(f, "IN_SO", NK_SO) &&
       nk_u32_nr(f, "IN_WS", NK_WS) &&
       nk_u32_nr(f, "IN_WLP", NK_WLP) &&
       nk_u32_nr(f, "IN_DL", NK_DL) &&
       nk_u64_nr(f, "IN_A", NK_A) &&
       nk_field_nr(f, "IN_RHO_A", &rho_a) &&
       nk_u64_nr(f, "IN_M", NK_M) &&
       nk_field_nr(f, "IN_RHO_M", &rho_m) &&
       nk_field_nr(f, "IN_D_EQ", &in_d_eq) &&
       nk_field_nr(f, "IN_D_A0", &in_d_a0) &&
       nk_field_nr(f, "IN_D_MHI", &in_d_mhi);
  return nk_close(f, ok, "intent/src/kat.nr");
}

static int nk_write_cross(const PoseidonParams *p, const char *dir, const Fe *in_d,
                          const Fe *cm_a) {
  Fe nf;
  Fe tin;
  Fe tout;
  Fe rho_m;
  Fe rho_o;
  Fe bits[6];
  Fe ds[6];
  Fe zero;
  Fe two;
  Fe d_flip;
  Fe d_bit2;
  char cname[32];
  size_t i;
  FILE *f;
  int ok;
  fe_from_u64(&nf, NK_NF);
  fe_from_u64(&tin, NK_TIN);
  fe_from_u64(&tout, NK_TOUT);
  fe_from_u64(&rho_m, NK_RHO_M);
  fe_from_u64(&rho_o, NK_RHO_O);
  for (i = 0u; i < 6u; i++) {
    uint64_t b = nk_decay_test(NK_WS, NK_WLP, NK_SO, NK_M, NK_CROSS[i].o, NK_CROSS[i].h);
    fe_from_u64(&bits[i], b);
    nk_cross_d(&ds[i], p, in_d, NK_CROSS[i].o, &rho_o, NK_CROSS[i].h, &bits[i]);
  }
  fe_from_u64(&zero, 0u);
  nk_cross_d(&d_flip, p, in_d, NK_CROSS[2].o, &rho_o, NK_CROSS[2].h, &zero);
  fe_from_u64(&two, 2u);
  nk_cross_d(&d_bit2, p, in_d, NK_CROSS[3].o, &rho_o, NK_CROSS[3].h, &two);

  /* Prover.toml holds the TIE case (index 2). */
  f = nk_open(dir, "cross/Prover.toml");
  if (f == NULL)
    return 0;
  ok = fputs(NK_HEAD_TOML, f) != EOF &&
       nk_field_toml(f, "d", &ds[2]) &&
       nk_field_toml(f, "nf", &nf) &&
       nk_field_toml(f, "tin", &tin) &&
       nk_field_toml(f, "tout", &tout) &&
       nk_u64_toml(f, "so", NK_SO) &&
       nk_u32_toml(f, "ws", NK_WS) &&
       nk_u32_toml(f, "wlp", NK_WLP) &&
       nk_u32_toml(f, "dl", NK_DL) &&
       nk_field_toml(f, "cm_a", cm_a) &&
       nk_u64_toml(f, "m", NK_M) &&
       nk_field_toml(f, "rho_m", &rho_m) &&
       nk_u64_toml(f, "o", NK_CROSS[2].o) &&
       nk_field_toml(f, "rho_o", &rho_o) &&
       nk_u32_toml(f, "h", NK_CROSS[2].h) &&
       nk_field_toml(f, "bit", &bits[2]);
  if (!nk_close(f, ok, "cross/Prover.toml"))
    return 0;

  f = nk_open(dir, "cross/src/kat.nr");
  if (f == NULL)
    return 0;
  ok = fputs(NK_HEAD_NR, f) != EOF &&
       nk_field_nr(f, "CR_NF", &nf) &&
       nk_field_nr(f, "CR_TIN", &tin) &&
       nk_field_nr(f, "CR_TOUT", &tout) &&
       nk_u64_nr(f, "CR_SO", NK_SO) &&
       nk_u32_nr(f, "CR_WS", NK_WS) &&
       nk_u32_nr(f, "CR_WLP", NK_WLP) &&
       nk_u32_nr(f, "CR_DL", NK_DL) &&
       nk_field_nr(f, "CR_CM_A", cm_a) &&
       nk_u64_nr(f, "CR_M", NK_M) &&
       nk_field_nr(f, "CR_RHO_M", &rho_m) &&
       nk_field_nr(f, "CR_RHO_O", &rho_o);
  for (i = 0u; ok && i < 6u; i++) {
    snprintf(cname, sizeof cname, "CR_%s_O", NK_CROSS[i].name);
    ok = ok && nk_u64_nr(f, cname, NK_CROSS[i].o);
    snprintf(cname, sizeof cname, "CR_%s_H", NK_CROSS[i].name);
    ok = ok && nk_u32_nr(f, cname, NK_CROSS[i].h);
    snprintf(cname, sizeof cname, "CR_%s_BIT", NK_CROSS[i].name);
    ok = ok && nk_field_nr(f, cname, &bits[i]);
    snprintf(cname, sizeof cname, "CR_%s_D", NK_CROSS[i].name);
    ok = ok && nk_field_nr(f, cname, &ds[i]);
  }
  ok = ok &&
       nk_field_nr(f, "CR_D_FLIP", &d_flip) &&
       nk_field_nr(f, "CR_D_BIT2", &d_bit2);
  return nk_close(f, ok, "cross/src/kat.nr");
}

/* Merkle root with the exact Noir algebra: left = cur + b*(sib - cur),
   right = sib + b*(cur - sib), so non-boolean b (such as b = 2) matches. */
static void nk_merkle(Fe *out, const PoseidonParams *p, const Fe *leaf, const Fe path[8],
                      const Fe bits[8]) {
  Fe cur = *leaf;
  Fe diff;
  Fe prod;
  Fe left;
  Fe right;
  size_t i;
  for (i = 0u; i < 8u; i++) {
    fe_sub(&diff, &path[i], &cur, &BN254_FR);
    fe_mul(&prod, &bits[i], &diff, &BN254_FR);
    fe_add(&left, &cur, &prod, &BN254_FR);
    fe_sub(&diff, &cur, &path[i], &BN254_FR);
    fe_mul(&prod, &bits[i], &diff, &BN254_FR);
    fe_add(&right, &path[i], &prod, &BN254_FR);
    sc_msg_word(&cur, p, NK_TAG_NODE, &left, &right);
  }
  *out = cur;
}

static void nk_elig_d(Fe *out, const PoseidonParams *p, const Fe *root, const Fe *hu,
                      const Fe *sm) {
  Fe right;
  sc_msg_word(&right, p, NK_TAG_ELIG, hu, sm);
  sc_msg_word(out, p, NK_TAG_ELIG, root, &right);
}

static int nk_write_elig(const PoseidonParams *p, const char *dir, const Fe *sm) {
  static const uint64_t BITS1[8] = {0u, 1u, 1u, 0u, 1u, 0u, 0u, 1u};
  static const uint64_t BITS2[8] = {1u, 0u, 0u, 1u, 0u, 1u, 1u, 0u};
  Fe rho;
  Fe zero;
  Fe one;
  Fe two;
  Fe hs_kat;
  Fe key_id;
  Fe c_u;
  Fe leaf;
  Fe path[8];
  Fe bits[8];
  Fe bits2[8];
  Fe bits_b2[8];
  Fe root;
  Fe root2;
  Fe root_b2;
  Fe hu;
  Fe d;
  Fe d2;
  Fe root_p1;
  Fe hu_p1;
  Fe d_rootbad;
  Fe d_hubad;
  Fe d_b2;
  size_t i;
  FILE *f;
  int ok;
  fe_from_u64(&rho, 2001u);
  fe_from_u64(&zero, 0u);
  fe_from_u64(&one, 1u);
  fe_from_u64(&two, 2u);
  /* msKey of the G1 generator (1, 2) is hash2(1, 2). */
  sc_p2(&hs_kat, p, &one, &two);
  key_id = hs_kat;
  sc_msg_word(&c_u, p, NK_TAG_SECRET, &rho, &zero);
  sc_msg_word(&leaf, p, NK_TAG_LEAF, &key_id, &c_u);
  for (i = 0u; i < 8u; i++) {
    fe_from_u64(&path[i], 3001u + (uint64_t)i);
    fe_from_u64(&bits[i], BITS1[i]);
    fe_from_u64(&bits2[i], BITS2[i]);
    bits_b2[i] = bits[i];
  }
  bits_b2[0] = two;
  nk_merkle(&root, p, &leaf, path, bits);
  nk_merkle(&root2, p, &leaf, path, bits2);
  nk_merkle(&root_b2, p, &leaf, path, bits_b2);
  sc_msg_word(&hu, p, NK_TAG_HANDLE, &rho, sm);
  nk_elig_d(&d, p, &root, &hu, sm);
  nk_elig_d(&d2, p, &root2, &hu, sm);
  fe_add(&root_p1, &root, &one, &BN254_FR);
  nk_elig_d(&d_rootbad, p, &root_p1, &hu, sm);
  fe_add(&hu_p1, &hu, &one, &BN254_FR);
  nk_elig_d(&d_hubad, p, &root, &hu_p1, sm);
  nk_elig_d(&d_b2, p, &root_b2, &hu, sm);

  f = nk_open(dir, "elig/Prover.toml");
  if (f == NULL)
    return 0;
  ok = fputs(NK_HEAD_TOML, f) != EOF &&
       nk_field_toml(f, "d", &d) &&
       nk_field_toml(f, "root", &root) &&
       nk_field_toml(f, "hu", &hu) &&
       nk_field_toml(f, "sm", sm) &&
       nk_field_toml(f, "rho", &rho) &&
       nk_field_toml(f, "key_id", &key_id) &&
       nk_field_arr_toml(f, "path", path, 8u) &&
       nk_field_arr_toml(f, "bits", bits, 8u);
  if (!nk_close(f, ok, "elig/Prover.toml"))
    return 0;

  f = nk_open(dir, "elig/src/kat.nr");
  if (f == NULL)
    return 0;
  ok = fputs(NK_HEAD_NR, f) != EOF &&
       nk_field_nr(f, "EL_D", &d) &&
       nk_field_nr(f, "EL_ROOT", &root) &&
       nk_field_nr(f, "EL_HU", &hu) &&
       nk_field_nr(f, "EL_SM", sm) &&
       nk_field_nr(f, "EL_RHO", &rho) &&
       nk_field_nr(f, "EL_KEY_ID", &key_id) &&
       nk_field_arr_nr(f, "EL_PATH", path, 8u) &&
       nk_field_arr_nr(f, "EL_BITS", bits, 8u) &&
       nk_field_arr_nr(f, "EL_BITS2", bits2, 8u) &&
       nk_field_nr(f, "EL_ROOT2", &root2) &&
       nk_field_nr(f, "EL_D2", &d2) &&
       nk_field_nr(f, "EL_D_ROOTBAD", &d_rootbad) &&
       nk_field_nr(f, "EL_D_HUBAD", &d_hubad) &&
       nk_field_arr_nr(f, "EL_BITS_B2", bits_b2, 8u) &&
       nk_field_nr(f, "EL_ROOT_B2", &root_b2) &&
       nk_field_nr(f, "EL_D_B2", &d_b2) &&
       nk_field_nr(f, "EL_HS_KAT", &hs_kat);
  return nk_close(f, ok, "elig/src/kat.nr");
}

/* Mirror of chain1: h0 = hash2(tag, n). Each group of 3 words (zero tail) is
   one value w0 + w1 * 2^64 + w2 * 2^128 (below 2^192, so below Fr) and one
   hash2 step. */
static void nk_chain(Fe *out, const PoseidonParams *p, uint64_t tag, const uint64_t *xs,
                     size_t n) {
  Fe h;
  Fe x;
  Fe t;
  U256 w;
  size_t g;
  size_t j;
  fe_from_u64(&h, tag);
  fe_from_u64(&x, (uint64_t)n);
  sc_p2(&t, p, &h, &x);
  h = t;
  for (g = 0u; g < n; g += 3u) {
    for (j = 0u; j < 4u; j++)
      w.limb[j] = (j < 3u && g + j < n) ? xs[g + j] : 0u;
    (void)fe_from_u256(&x, &w, &BN254_FR);
    sc_p2(&t, p, &h, &x);
    h = t;
  }
  *out = h;
}

static void nk_share_d(Fe *out, const PoseidonParams *p, const Fe *it, const Fe *idx,
                       const uint64_t *a, uint64_t b, const uint64_t *s, uint64_t dsh,
                       size_t n) {
  Fe key_cm;
  Fe a_cm;
  Fe fb;
  Fe ct_cm;
  Fe left;
  Fe fdsh;
  Fe r1;
  Fe right;
  nk_chain(&key_cm, p, NK_TAG_KEY, s, n);
  nk_chain(&a_cm, p, NK_TAG_CT, a, n);
  fe_from_u64(&fb, b);
  sc_msg_word(&ct_cm, p, NK_TAG_CT, &a_cm, &fb);
  sc_msg_word(&left, p, NK_TAG_SHARE, it, idx);
  fe_from_u64(&fdsh, dsh);
  sc_msg_word(&r1, p, NK_TAG_SHARE, &ct_cm, &fdsh);
  sc_msg_word(&right, p, NK_TAG_SHARE, &key_cm, &r1);
  sc_msg_word(out, p, NK_TAG_SHARE, &left, &right);
}

/* splitmix64: the fixed word generator of the share/Prover.toml witness. */
static uint64_t nk_mix(uint64_t *st) {
  uint64_t z = (*st += 0x9e3779b97f4a7c15ULL);
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
  return z ^ (z >> 31);
}

static int nk_u64s_toml(FILE *f, const char *name, uint64_t v) {
  return fprintf(f, "%s = \"%llu\"\n", name, (unsigned long long)v) >= 0;
}

static int nk_u64s_arr_toml(FILE *f, const char *name, const uint64_t *xs, size_t n) {
  size_t i;
  int ok = fprintf(f, "%s = [", name) >= 0;
  for (i = 0u; ok && i < n; i++) {
    if (i > 0u)
      ok = fputs(", ", f) != EOF;
    ok = ok && fprintf(f, "\"%llu\"", (unsigned long long)xs[i]) >= 0;
  }
  return ok && fputs("]\n", f) != EOF;
}

enum { NK_LWE_N = 918 };

/* share/Prover.toml: one honest witness at the fixed OI-14 profile (N = 918,
   q = 2^64, bnd = 2^46). The words are quoted: they can be above the TOML
   integer range. it is the intentA message of examples/spend.lang (stmtA),
   so the public inputs of the prove of record are [stmtA, d]. With
   <a, s> + e + q = dsh + k q and q = 2^64, dsh is the low word of the sum
   and k is the rest. The sum is a U256 (no 128-bit C type). */
static int nk_write_share_prover(const PoseidonParams *p, const char *dir) {
  static uint64_t a[NK_LWE_N];
  static uint64_t s[NK_LWE_N];
  uint64_t st = 0x6261727465723133ULL;
  uint64_t b;
  uint64_t e_u;
  uint64_t dsh;
  U256 acc;
  U256 t;
  U256 ku;
  Fe it;
  Fe idx;
  Fe e;
  Fe k;
  Fe d;
  size_t j;
  FILE *f;
  int ok;
  u256_from_u64(&acc, 0u);
  for (j = 0u; j < (size_t)NK_LWE_N; j++) {
    a[j] = nk_mix(&st);
    s[j] = nk_mix(&st);
    nk_mul_add(&acc, a[j], s[j]);
  }
  b = nk_mix(&st);
  e_u = nk_mix(&st) >> 19; /* 0 <= e < 2^45, inside bnd = 2^46 */
  u256_from_u64(&t, e_u);
  u256_add(&acc, &acc, &t);
  u256_from_u64(&t, 0u);
  t.limb[1] = 1u; /* q = 2^64 */
  u256_add(&acc, &acc, &t);
  dsh = acc.limb[0];
  ku.limb[0] = acc.limb[1];
  ku.limb[1] = acc.limb[2];
  ku.limb[2] = acc.limb[3];
  ku.limb[3] = 0u;
  (void)fe_from_u256(&k, &ku, &BN254_FR);
  fe_from_u64(&e, e_u);
  fe_from_u64(&idx, 2u);
  sc_msg_intent(&it, p, SC_INTENT);
  nk_share_d(&d, p, &it, &idx, a, b, s, dsh, (size_t)NK_LWE_N);
  f = nk_open(dir, "share/Prover.toml");
  if (f == NULL)
    return 0;
  ok = fputs(NK_HEAD_TOML, f) != EOF &&
       nk_field_toml(f, "it", &it) &&
       nk_field_toml(f, "d", &d) &&
       nk_field_toml(f, "idx", &idx) &&
       nk_u64s_arr_toml(f, "a", a, (size_t)NK_LWE_N) &&
       nk_u64s_toml(f, "b", b) &&
       nk_u64s_arr_toml(f, "s", s, (size_t)NK_LWE_N) &&
       nk_field_toml(f, "e", &e) &&
       nk_field_toml(f, "k", &k) &&
       nk_u64s_toml(f, "dsh", dsh);
  return nk_close(f, ok, "share/Prover.toml");
}

/* Port of the gavel-lang share KAT rows with barter-lang tags and names. The
   rows are at the test profile (N = 8, q = 2^32, bnd = 2^10). */
static int nk_write_share(const PoseidonParams *p, const char *dir, const Fe *it) {
  static const uint64_t LWE_Q = 4294967296ULL;
  static const uint64_t LWE_B = 1024ULL;
  static const uint64_t A_POS[8] = {100001u, 200003u, 300007u, 400009u,
                                    500011u, 600013u, 700019u, 800021u};
  static const uint64_t S_POS[8] = {70001u, 60007u, 50009u, 40009u,
                                    30011u, 20011u, 10007u, 5003u};
  static const uint64_t B_POS = 123456789ULL;
  static const uint64_t A_NEG[8] = {1u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
  static const uint64_t S_NEG[8] = {5u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
  static const uint64_t B_NEG = 42ULL;
  static const uint64_t ZERO8[8] = {0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
  uint64_t a_bad[8];
  uint64_t s_bad[8];
  uint64_t acc = 0u;
  uint64_t tot;
  uint64_t dsh_pos;
  uint64_t k_pos_u;
  uint64_t dsh_neg;
  uint64_t dsh_em;
  uint64_t k_em_u;
  uint64_t dsh_ep;
  uint64_t k_ep_u;
  uint64_t dsh_nn;
  uint64_t k_nn_u;
  uint64_t dsh_np;
  uint64_t k_np_u;
  uint64_t dsh_nh;
  Fe idx;
  Fe fq;
  Fe qinv;
  Fe tmp;
  Fe e_pos;
  Fe k_pos;
  Fe d_pos;
  Fe e_neg;
  Fe k_neg;
  Fe d_neg;
  Fe e_em;
  Fe k_em;
  Fe d_em;
  Fe e_ep;
  Fe k_ep;
  Fe d_ep;
  Fe d_zero;
  Fe k_ar;
  Fe d_ar;
  Fe k_sr;
  Fe d_sr;
  Fe d_br;
  Fe k_dr;
  Fe d_dr;
  Fe e_nn;
  Fe k_nn;
  Fe d_nn;
  Fe e_np;
  Fe k_np;
  Fe d_np;
  Fe two64;
  Fe two96;
  Fe two128;
  Fe e_nh;
  Fe d_nh;
  Fe d_dp1;
  Fe num;
  Fe k_wrap;
  size_t i;
  FILE *f;
  int ok;
  for (i = 0u; i < 8u; i++) {
    acc += A_POS[i] * S_POS[i];
    a_bad[i] = A_POS[i];
    s_bad[i] = S_POS[i];
  }
  a_bad[0] += LWE_Q;
  s_bad[0] += LWE_Q;
  fe_from_u64(&idx, 2u);
  fe_from_u64(&fq, LWE_Q);
  fe_inv(&qinv, &fq, &BN254_FR);

  /* Honest positive noise e = 17. */
  tot = acc + LWE_Q + 17ULL;
  k_pos_u = tot / LWE_Q;
  dsh_pos = tot % LWE_Q;
  fe_from_u64(&e_pos, 17u);
  fe_from_u64(&k_pos, k_pos_u);
  nk_share_d(&d_pos, p, it, &idx, A_POS, B_POS, S_POS, dsh_pos, 8u);

  /* Honest negative noise e = -20 with <a, s> = 5 < 20 (k = 0 wrap path). */
  dsh_neg = LWE_Q - 15ULL;
  fe_from_u64(&tmp, 20u);
  fe_neg(&e_neg, &tmp, &BN254_FR);
  fe_from_u64(&k_neg, 0u);
  nk_share_d(&d_neg, p, it, &idx, A_NEG, B_NEG, S_NEG, dsh_neg, 8u);

  /* Honest noise edges: e = -bnd and e = +bnd. */
  tot = acc + LWE_Q - LWE_B;
  k_em_u = tot / LWE_Q;
  dsh_em = tot % LWE_Q;
  fe_from_u64(&tmp, LWE_B);
  fe_neg(&e_em, &tmp, &BN254_FR);
  fe_from_u64(&k_em, k_em_u);
  nk_share_d(&d_em, p, it, &idx, A_POS, B_POS, S_POS, dsh_em, 8u);

  tot = acc + LWE_Q + LWE_B;
  k_ep_u = tot / LWE_Q;
  dsh_ep = tot % LWE_Q;
  fe_from_u64(&e_ep, LWE_B);
  fe_from_u64(&k_ep, k_ep_u);
  nk_share_d(&d_ep, p, it, &idx, A_POS, B_POS, S_POS, dsh_ep, 8u);

  /* Zero vector for q_1, q_big and bnd_q. */
  nk_share_d(&d_zero, p, it, &idx, ZERO8, 0u, ZERO8, 0u, 8u);

  /* Range bad rows: a_range, s_range, b_range and d_range. */
  fe_from_u64(&k_ar, k_pos_u + S_POS[0]);
  nk_share_d(&d_ar, p, it, &idx, a_bad, B_POS, S_POS, dsh_pos, 8u);
  fe_from_u64(&k_sr, k_pos_u + A_POS[0]);
  nk_share_d(&d_sr, p, it, &idx, A_POS, B_POS, s_bad, dsh_pos, 8u);
  nk_share_d(&d_br, p, it, &idx, A_POS, B_POS + LWE_Q, S_POS, dsh_pos, 8u);
  fe_from_u64(&k_dr, k_pos_u - 1ULL);
  nk_share_d(&d_dr, p, it, &idx, A_POS, B_POS, S_POS, dsh_pos + LWE_Q, 8u);

  /* Noise bad rows: e = -bnd - 1, e = bnd + 1 and e = 2^128 - bnd. */
  tot = acc + LWE_Q - (LWE_B + 1ULL);
  k_nn_u = tot / LWE_Q;
  dsh_nn = tot % LWE_Q;
  fe_from_u64(&tmp, LWE_B + 1ULL);
  fe_neg(&e_nn, &tmp, &BN254_FR);
  fe_from_u64(&k_nn, k_nn_u);
  nk_share_d(&d_nn, p, it, &idx, A_POS, B_POS, S_POS, dsh_nn, 8u);

  tot = acc + LWE_Q + (LWE_B + 1ULL);
  k_np_u = tot / LWE_Q;
  dsh_np = tot % LWE_Q;
  fe_from_u64(&e_np, LWE_B + 1ULL);
  fe_from_u64(&k_np, k_np_u);
  nk_share_d(&d_np, p, it, &idx, A_POS, B_POS, S_POS, dsh_np, 8u);

  fe_mul(&two64, &fq, &fq, &BN254_FR);
  fe_mul(&two96, &two64, &fq, &BN254_FR);
  fe_mul(&two128, &two64, &two64, &BN254_FR);
  fe_from_u64(&tmp, LWE_B);
  fe_sub(&e_nh, &two128, &tmp, &BN254_FR);
  dsh_nh = LWE_Q - LWE_B;
  nk_share_d(&d_nh, p, it, &idx, ZERO8, 0u, ZERO8, dsh_nh, 8u);

  /* k_wrap and eq_bad: dsh' = dsh_pos + 1, k_wrap = (acc + e + q - dsh') / q. */
  nk_share_d(&d_dp1, p, it, &idx, A_POS, B_POS, S_POS, dsh_pos + 1ULL, 8u);
  fe_from_u64(&num, acc + LWE_Q + 17ULL - (dsh_pos + 1ULL));
  fe_mul(&k_wrap, &num, &qinv, &BN254_FR);

  if (!nk_write_share_prover(p, dir))
    return 0;

  f = nk_open(dir, "share/src/kat.nr");
  if (f == NULL)
    return 0;
  ok = fputs(NK_HEAD_NR, f) != EOF &&
       nk_field_nr(f, "SH_IT", it) &&
       nk_field_nr(f, "SH_IDX", &idx) &&
       nk_u64_arr_nr(f, "SH_A_POS", A_POS, 8u) &&
       nk_u64_arr_nr(f, "SH_S_POS", S_POS, 8u) &&
       nk_u64_nr(f, "SH_B_POS", B_POS) &&
       nk_field_nr(f, "SH_E_POS", &e_pos) &&
       nk_field_nr(f, "SH_K_POS", &k_pos) &&
       nk_u64_nr(f, "SH_DSH_POS", dsh_pos) &&
       nk_field_nr(f, "SH_D_POS", &d_pos) &&
       nk_u64_arr_nr(f, "SH_A_NEG", A_NEG, 8u) &&
       nk_u64_arr_nr(f, "SH_S_NEG", S_NEG, 8u) &&
       nk_u64_nr(f, "SH_B_NEG", B_NEG) &&
       nk_field_nr(f, "SH_E_NEG", &e_neg) &&
       nk_field_nr(f, "SH_K_NEG", &k_neg) &&
       nk_u64_nr(f, "SH_DSH_NEG", dsh_neg) &&
       nk_field_nr(f, "SH_D_NEG", &d_neg) &&
       nk_field_nr(f, "SH_E_EM", &e_em) &&
       nk_field_nr(f, "SH_K_EM", &k_em) &&
       nk_u64_nr(f, "SH_DSH_EM", dsh_em) &&
       nk_field_nr(f, "SH_D_EM", &d_em) &&
       nk_field_nr(f, "SH_E_EP", &e_ep) &&
       nk_field_nr(f, "SH_K_EP", &k_ep) &&
       nk_u64_nr(f, "SH_DSH_EP", dsh_ep) &&
       nk_field_nr(f, "SH_D_EP", &d_ep) &&
       nk_field_nr(f, "SH_D_ZERO", &d_zero) &&
       nk_u64_arr_nr(f, "SH_A_BAD", a_bad, 8u) &&
       nk_field_nr(f, "SH_K_AR", &k_ar) &&
       nk_field_nr(f, "SH_D_AR", &d_ar) &&
       nk_u64_arr_nr(f, "SH_S_BAD", s_bad, 8u) &&
       nk_field_nr(f, "SH_K_SR", &k_sr) &&
       nk_field_nr(f, "SH_D_SR", &d_sr) &&
       nk_u64_nr(f, "SH_B_BAD", B_POS + LWE_Q) &&
       nk_field_nr(f, "SH_D_BR", &d_br) &&
       nk_u64_nr(f, "SH_DSH_BAD", dsh_pos + LWE_Q) &&
       nk_field_nr(f, "SH_K_DR", &k_dr) &&
       nk_field_nr(f, "SH_D_DR", &d_dr) &&
       nk_field_nr(f, "SH_E_NN", &e_nn) &&
       nk_field_nr(f, "SH_K_NN", &k_nn) &&
       nk_u64_nr(f, "SH_DSH_NN", dsh_nn) &&
       nk_field_nr(f, "SH_D_NN", &d_nn) &&
       nk_field_nr(f, "SH_E_NP", &e_np) &&
       nk_field_nr(f, "SH_K_NP", &k_np) &&
       nk_u64_nr(f, "SH_DSH_NP", dsh_np) &&
       nk_field_nr(f, "SH_D_NP", &d_np) &&
       nk_field_nr(f, "SH_E_NH", &e_nh) &&
       nk_field_nr(f, "SH_K_NH", &two96) &&
       nk_u64_nr(f, "SH_DSH_NH", dsh_nh) &&
       nk_field_nr(f, "SH_D_NH", &d_nh) &&
       nk_u64_nr(f, "SH_DSH_DP1", dsh_pos + 1ULL) &&
       nk_field_nr(f, "SH_D_DP1", &d_dp1) &&
       nk_field_nr(f, "SH_K_WRAP", &k_wrap);
  return nk_close(f, ok, "share/src/kat.nr");
}

static int noirkat_data(const char *dir) {
  static PoseidonParams p;
  Fe in_d;
  Fe cm_a;
  if (dir == NULL || dir[0] == '\0' || strlen(dir) > 512u) {
    fputs("cryptotool: noirkat DIR: empty or too long directory path\n", stderr);
    return 2;
  }
  poseidon_params(&p, &BN254_FR);
  if (!nk_write_intent(&p, dir, &in_d, &cm_a) ||
      !nk_write_cross(&p, dir, &in_d, &cm_a) ||
      !nk_write_elig(&p, dir, &in_d) ||
      !nk_write_share(&p, dir, &in_d))
    return 1;
  return 0;
}

/* Print the 4 guest parity values (katMsg, katCrossYes, katCrossNo,
   katShareIt) in the exact eval print form of langc. katShareIt is the it
   word of noir/share/Prover.toml. */
static int noirguest_data(void) {
  static PoseidonParams p;
  Fe msg;
  Fe sit;
  uint64_t b_yes;
  uint64_t b_no;
  poseidon_params(&p, &BN254_FR);
  nk_intent_msg(&msg, &p);
  b_yes = nk_decay_test(NK_WS, NK_WLP, NK_SO, NK_M, NK_CROSS[1].o, NK_CROSS[1].h);
  b_no = nk_decay_test(NK_WS, NK_WLP, NK_SO, NK_M, NK_CROSS[3].o, NK_CROSS[3].h);
  fputs("fe", stdout);
  put_fe(&msg);
  putchar('\n');
  puts(b_yes ? "inr unit" : "inl unit");
  puts(b_no ? "inr unit" : "inl unit");
  sc_msg_intent(&sit, &p, SC_INTENT);
  fputs("fe", stdout);
  put_fe(&sit);
  putchar('\n');
  return ferror(stdout) ? 1 : 0;
}

/* The WRK base rows (S14b1 U4, Q-S14b-3 (a)): the rows of
   test/crypto/wrk.lang. This section does not use the method of the guest
   code. The transpose is the loop on each entry: the entry (r, c) is the bit
   c of the word r. The product in GF(2^128) is the shift and xor loop on the
   128 bits with the constant 0x87 (X^128 = X^7 + X^2 + X + 1; the bit i of a
   block is the coefficient of X^i, the low bit first). The ChaCha20 block is
   cc_block, which has the known answers of the RFC. A digest is the fold of
   wk_fn from 0x811c9dc5. */
static uint32_t wk_fn(uint32_t d, uint32_t w) { return (d ^ w) * 0x01000193u; }

static uint32_t wk_dig(const uint32_t *w, size_t n) {
  uint32_t d = 0x811c9dc5u;
  size_t i;
  for (i = 0u; i < n; i++)
    d = wk_fn(d, w[i]);
  return d;
}

/* Print the row NAME: the N words of ARGS, the result R. */
static void wk_put_row(const char *name, const uint32_t *args, size_t n, uint32_t r) {
  size_t i;
  printf("test/crypto/wrk %s", name);
  for (i = 0u; i < n; i++)
    put_word(args[i]);
  printf(" =>");
  put_word(r);
  putchar('\n');
}

/* wkHash: ARGS is the 4 words of k1, the 4 words of k2, then g and j. The
   key is (k1, k2), the counter is g, the nonce is (j, 0, 0); OUT is the
   words 0 to 3 of the block. */
static void wk_hash(const uint32_t *args, uint32_t *out) {
  uint32_t nonce[3] = {0u, 0u, 0u};
  uint32_t blk[16];
  nonce[0] = args[9];
  cc_block(args, args[8], nonce, blk);
  memcpy(out, blk, 4u * sizeof blk[0]);
}

static void wk_hash_rows(const uint32_t *args) {
  uint32_t h[4];
  wk_hash(args, h);
  wk_put_row("wkHd", args, 10u, wk_dig(h, 4u));
  wk_put_row("wkH0", args, 10u, h[0]);
  wk_put_row("wkH3", args, 10u, h[3]);
}

/* The rows of wkHash on ARGS, which must not give the block H. */
static void wk_hash_differs(const uint32_t *args, const uint32_t *h, unsigned *bad) {
  uint32_t g[4];
  wk_hash(args, g);
  if (memcmp(g, h, sizeof g) == 0)
    (*bad)++;
  wk_hash_rows(args);
}

/* sdStream and sdBlk0 to sdBlk3: ARGS is the 8 seed words, the tag, then
   the first block index. The stream has 3 blocks. */
static void wk_stream_rows(const uint32_t *args) {
  uint32_t nonce[3] = {0u, 0u, 0u};
  uint32_t s[48];
  uint32_t d = 0x811c9dc5u;
  size_t i;
  nonce[0] = args[8];
  for (i = 0u; i < 3u; i++)
    cc_block(args, args[9] + (uint32_t)i, nonce, s + 16u * i);
  for (i = 48u; i > 0u; i--)
    d = wk_fn(d, s[i - 1u]);
  wk_put_row("sdSd", args, 10u, d);
  wk_put_row("sdSn", args, 10u, 48u);
  d = wk_dig(s, 4u);
  for (i = 1u; i < 4u; i++)
    d = wk_fn(d, wk_dig(s + 4u * i, 4u));
  wk_put_row("sdBd", args, 10u, d);
}

static void wk_transpose(const uint32_t *in, uint32_t *out) {
  unsigned r;
  unsigned c;
  for (r = 0u; r < 32u; r++) {
    out[r] = 0u;
    for (c = 0u; c < 32u; c++)
      out[r] |= ((in[c] >> r) & 1u) << c;
  }
}

static void wk_tr_rows(const uint32_t *m) {
  uint32_t t[32];
  wk_transpose(m, t);
  wk_put_row("wkTd", m, 32u, wk_dig(t, 32u));
  wk_put_row("wkT31", m, 32u, t[31]);
  wk_put_row("wkTi", m, 32u, wk_dig(m, 32u));
}

/* R = A * B in GF(2^128). R is not A and not B. */
static void wk_gf_mul(const uint32_t *a, const uint32_t *b, uint32_t *r) {
  uint32_t v[4];
  uint32_t carry;
  unsigned i;
  unsigned k;
  memcpy(v, a, sizeof v);
  memset(r, 0, 4u * sizeof r[0]);
  for (i = 0u; i < 128u; i++) {
    if (((b[i / 32u] >> (i % 32u)) & 1u) != 0u)
      for (k = 0u; k < 4u; k++)
        r[k] ^= v[k];
    carry = v[3] >> 31;
    for (k = 3u; k > 0u; k--)
      v[k] = (v[k] << 1) | (v[k - 1u] >> 31);
    v[0] = (v[0] << 1) ^ (carry != 0u ? 0x87u : 0u);
  }
}

/* The rows of A * B. WANT is the known product, or a null pointer. The
   result of wkGc is the digest of A * B xor B * A. */
static void wk_gf_rows(const uint32_t *a, const uint32_t *b, const uint32_t *want, unsigned *bad) {
  uint32_t ab[8];
  uint32_t r[4];
  uint32_t z[4];
  size_t i;
  memcpy(ab, a, 4u * sizeof ab[0]);
  memcpy(ab + 4, b, 4u * sizeof ab[0]);
  wk_gf_mul(a, b, r);
  wk_gf_mul(b, a, z);
  for (i = 0u; i < 4u; i++)
    z[i] ^= r[i];
  if ((z[0] | z[1] | z[2] | z[3]) != 0u || (want != NULL && memcmp(r, want, sizeof r) != 0))
    (*bad)++;
  wk_put_row("wkGd", ab, 8u, wk_dig(r, 4u));
  wk_put_row("wkG0", ab, 8u, r[0]);
  wk_put_row("wkGc", ab, 8u, wk_dig(z, 4u));
}

/* The law rows of the blocks a, b and c of ABC: wkGs is the digest of
   a * (b + c) + a * b + a * c, wkGa is the digest of (a * b) * c + a * (b * c). */
static void wk_gf3_rows(const uint32_t *abc, unsigned *bad) {
  const uint32_t *a = abc;
  const uint32_t *b = abc + 4;
  const uint32_t *c = abc + 8;
  uint32_t s[4];
  uint32_t x[4];
  uint32_t y[4];
  uint32_t z[4];
  size_t i;
  for (i = 0u; i < 4u; i++)
    s[i] = b[i] ^ c[i];
  wk_gf_mul(a, s, z);
  wk_gf_mul(a, b, x);
  wk_gf_mul(a, c, y);
  for (i = 0u; i < 4u; i++)
    z[i] ^= x[i] ^ y[i];
  if ((z[0] | z[1] | z[2] | z[3]) != 0u)
    (*bad)++;
  wk_put_row("wkGs", abc, 12u, wk_dig(z, 4u));
  wk_gf_mul(x, c, z);
  wk_gf_mul(b, c, s);
  wk_gf_mul(a, s, y);
  for (i = 0u; i < 4u; i++)
    z[i] ^= y[i];
  if ((z[0] | z[1] | z[2] | z[3]) != 0u)
    (*bad)++;
  wk_put_row("wkGa", abc, 12u, wk_dig(z, 4u));
}

/* The rows of test/crypto/wrk.lang: the known answers, the edge rows, then
   the rows from the generator. */
static void wrk_rows(Rng *rng, unsigned *bad) {
  static const uint32_t HK[10] = {
      0x03020100u, 0x07060504u, 0x0b0a0908u, 0x0f0e0d0cu, 0x13121110u,
      0x17161514u, 0x1b1a1918u, 0x1f1e1d1cu, 0x00000007u, 0x00000002u,
  };
  static const unsigned CORNER[4][2] = {{0u, 0u}, {0u, 31u}, {31u, 0u}, {31u, 31u}};
  static const uint32_t GF_ZERO[4] = {0u, 0u, 0u, 0u};
  static const uint32_t GF_ONE[4] = {1u, 0u, 0u, 0u};
  static const uint32_t GF_X[4] = {2u, 0u, 0u, 0u};
  static const uint32_t GF_X127[4] = {0u, 0u, 0u, 0x80000000u};
  static const uint32_t GF_X128[4] = {0x87u, 0u, 0u, 0u};
  static const uint32_t GF_ONES[4] = {0xffffffffu, 0xffffffffu, 0xffffffffu, 0xffffffffu};
  uint32_t a[32];
  uint32_t t[32];
  uint32_t h[4];
  size_t i;
  size_t n;
  /* wkHash: the key 0, one key, g + 1, j + 1, g and j exchanged, k1 and k2
     exchanged, then 4 from the generator. */
  memset(a, 0, sizeof a);
  wk_hash_rows(a);
  memcpy(a, HK, sizeof HK);
  wk_hash(a, h);
  wk_hash_rows(a);
  a[8] ^= 1u;
  wk_hash_differs(a, h, bad);
  a[8] ^= 1u;
  a[9] ^= 1u;
  wk_hash_differs(a, h, bad);
  a[8] = HK[9];
  a[9] = HK[8];
  wk_hash_differs(a, h, bad);
  memcpy(a, HK + 4, 4u * sizeof a[0]);
  memcpy(a + 4, HK, 4u * sizeof a[0]);
  a[8] = HK[8];
  a[9] = HK[9];
  wk_hash_differs(a, h, bad);
  for (n = 0u; n < 4u; n++) {
    for (i = 0u; i < 10u; i++)
      a[i] = next32(rng);
    wk_hash_rows(a);
  }
  /* The stream: the seed 0, one seed, the block index that wraps, then 2
     from the generator. */
  memset(a, 0, sizeof a);
  wk_stream_rows(a);
  memcpy(a, HK, sizeof HK);
  wk_stream_rows(a);
  a[9] = 0xffffffffu;
  wk_stream_rows(a);
  for (n = 0u; n < 2u; n++) {
    for (i = 0u; i < 10u; i++)
      a[i] = next32(rng);
    wk_stream_rows(a);
  }
  /* The transpose: the two diagonals (each one is its own transpose), the
     4 corners, the row 0 of ones, then 3 from the generator. */
  for (i = 0u; i < 32u; i++)
    a[i] = (uint32_t)1u << i;
  wk_transpose(a, t);
  if (memcmp(a, t, sizeof a) != 0)
    (*bad)++;
  wk_tr_rows(a);
  for (i = 0u; i < 32u; i++)
    a[i] = (uint32_t)1u << (31u - i);
  wk_transpose(a, t);
  if (memcmp(a, t, sizeof a) != 0)
    (*bad)++;
  wk_tr_rows(a);
  for (n = 0u; n < 4u; n++) {
    memset(a, 0, sizeof a);
    a[CORNER[n][0]] = (uint32_t)1u << CORNER[n][1];
    wk_transpose(a, t);
    if (t[CORNER[n][1]] != (uint32_t)1u << CORNER[n][0])
      (*bad)++;
    wk_tr_rows(a);
  }
  memset(a, 0, sizeof a);
  a[0] = 0xffffffffu;
  wk_tr_rows(a);
  for (n = 0u; n < 3u; n++) {
    for (i = 0u; i < 32u; i++)
      a[i] = next32(rng);
    wk_tr_rows(a);
  }
  /* The product: 0 * a, 1 * a, X * X^127 = X^7 + X^2 + X + 1, the block of
     ones two times, X^127 two times, 5 pairs and 3 law rows from the
     generator. */
  for (i = 0u; i < 12u; i++)
    a[i] = next32(rng);
  wk_gf_rows(GF_ZERO, a, GF_ZERO, bad);
  wk_gf_rows(GF_ONE, a, a, bad);
  wk_gf_rows(GF_X, GF_X127, GF_X128, bad);
  wk_gf_rows(GF_ONES, GF_ONES, NULL, bad);
  wk_gf_rows(GF_X127, GF_X127, NULL, bad);
  for (n = 0u; n < 5u; n++) {
    for (i = 0u; i < 8u; i++)
      a[i] = next32(rng);
    wk_gf_rows(a, a + 4, NULL, bad);
  }
  for (n = 0u; n < 3u; n++) {
    for (i = 0u; i < 12u; i++)
      a[i] = next32(rng);
    wk_gf3_rows(a, bad);
  }
}

/* S14b2 U2 (Q-S14b2-10 (a)): independent C99 SHA3/SHAKE (FIPS 202) and
   ML-KEM-768 (FIPS 203) reference oracle. Uses plain integer % 3329 and
   bit-by-bit ByteEncode/ByteDecode so it stays completely independent from
   the guest Barrett/Shoup and word-packed definitions in domain/domain.lang. */
#define MK_Q 3329u
#define MK_K 3u
#define MK_REJECT_TAG 0xdeadbeefu

static const uint64_t MK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

static const unsigned MK_ROTC[24] = {
    1u,  3u,  6u,  10u, 15u, 21u, 28u, 36u, 45u, 55u, 2u,  14u,
    27u, 41u, 56u, 8u,  25u, 43u, 62u, 18u, 39u, 61u, 20u, 44u,
};

static const unsigned MK_PILN[24] = {
    10u, 7u,  11u, 17u, 18u, 3u,  5u,  16u, 8u,  21u, 24u, 4u,
    15u, 23u, 19u, 13u, 12u, 2u,  20u, 14u, 22u, 9u,  6u,  1u,
};

static uint64_t mk_rotl64(uint64_t x, unsigned n) {
  return (x << n) | (x >> (64u - n));
}

static void mk_keccakf(uint64_t st[25]) {
  unsigned r;
  unsigned i;
  unsigned j;
  uint64_t t;
  uint64_t bc[5];
  for (r = 0u; r < 24u; r++) {
    for (i = 0u; i < 5u; i++)
      bc[i] = st[i] ^ st[i + 5u] ^ st[i + 10u] ^ st[i + 15u] ^ st[i + 20u];
    for (i = 0u; i < 5u; i++) {
      t = bc[(i + 4u) % 5u] ^ mk_rotl64(bc[(i + 1u) % 5u], 1u);
      for (j = 0u; j < 25u; j += 5u)
        st[j + i] ^= t;
    }
    t = st[1];
    for (i = 0u; i < 24u; i++) {
      j = MK_PILN[i];
      bc[0] = st[j];
      st[j] = mk_rotl64(t, MK_ROTC[i]);
      t = bc[0];
    }
    for (j = 0u; j < 25u; j += 5u) {
      for (i = 0u; i < 5u; i++)
        bc[i] = st[j + i];
      for (i = 0u; i < 5u; i++)
        st[j + i] ^= (~bc[(i + 1u) % 5u]) & bc[(i + 2u) % 5u];
    }
    st[0] ^= MK_RC[r];
  }
}

static void mk_sponge(size_t rate, uint8_t dom, const uint8_t *in, size_t inlen,
                      uint8_t *out, size_t outlen) {
  uint64_t st[25];
  uint8_t blk[168];
  size_t i;
  size_t take;
  memset(st, 0, sizeof st);
  while (inlen >= rate) {
    for (i = 0u; i < rate; i++)
      st[i / 8u] ^= (uint64_t)in[i] << (8u * (i % 8u));
    mk_keccakf(st);
    in += rate;
    inlen -= rate;
  }
  memset(blk, 0, sizeof blk);
  if (inlen > 0u)
    memcpy(blk, in, inlen);
  blk[inlen] ^= dom;
  blk[rate - 1u] ^= 0x80u;
  for (i = 0u; i < rate; i++)
    st[i / 8u] ^= (uint64_t)blk[i] << (8u * (i % 8u));
  mk_keccakf(st);
  while (outlen > 0u) {
    take = outlen < rate ? outlen : rate;
    for (i = 0u; i < take; i++)
      out[i] = (uint8_t)(st[i / 8u] >> (8u * (i % 8u)));
    out += take;
    outlen -= take;
    if (outlen > 0u)
      mk_keccakf(st);
  }
}

static void mk_sha3_256(const uint8_t *in, size_t n, uint8_t out[32]) {
  mk_sponge(136u, 0x06u, in, n, out, 32u);
}

static void mk_sha3_512(const uint8_t *in, size_t n, uint8_t out[64]) {
  mk_sponge(72u, 0x06u, in, n, out, 64u);
}

static void mk_shake128(const uint8_t *in, size_t n, uint8_t *out, size_t outlen) {
  mk_sponge(168u, 0x1fu, in, n, out, outlen);
}

static void mk_shake256(const uint8_t *in, size_t n, uint8_t *out, size_t outlen) {
  mk_sponge(136u, 0x1fu, in, n, out, outlen);
}

static uint32_t mk_load_le32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

static void mk_store_le32(uint8_t *p, uint32_t w) {
  p[0] = (uint8_t)(w & 0xffu);
  p[1] = (uint8_t)((w >> 8) & 0xffu);
  p[2] = (uint8_t)((w >> 16) & 0xffu);
  p[3] = (uint8_t)((w >> 24) & 0xffu);
}

static uint32_t mk_bytes_dig_l(const uint8_t *b, size_t nbytes) {
  uint32_t d = 0x811c9dc5u;
  size_t i;
  for (i = 0u; i < nbytes; i += 4u)
    d = wk_fn(d, mk_load_le32(b + i));
  return d;
}

static uint32_t mk_bytes_dig_r(const uint8_t *b, size_t nbytes) {
  uint32_t d = 0x811c9dc5u;
  size_t i;
  for (i = nbytes; i >= 4u; i -= 4u)
    d = wk_fn(d, mk_load_le32(b + i - 4u));
  return d;
}

static uint32_t mk_poly_dig(const uint16_t f[256]) {
  uint32_t d = 0x811c9dc5u;
  size_t i;
  for (i = 0u; i < 256u; i++)
    d = wk_fn(d, (uint32_t)f[i]);
  return d;
}

static uint32_t mk_vec_dig(const uint16_t v[MK_K][256]) {
  return wk_fn(wk_fn(mk_poly_dig(v[0]), mk_poly_dig(v[1])), mk_poly_dig(v[2]));
}

static void mk_put_row(const char *name, const uint32_t *args, size_t n, uint32_t r) {
  size_t i;
  printf("test/crypto/mlkem %s", name);
  for (i = 0u; i < n; i++)
    put_word(args[i]);
  printf(" =>");
  put_word(r);
  putchar('\n');
}

static unsigned mk_br7(unsigned x) {
  unsigned r = 0u;
  unsigned k;
  for (k = 0u; k < 7u; k++)
    if (x & (1u << k))
      r |= 1u << (6u - k);
  return r;
}

static uint16_t mk_pow_q(unsigned b, unsigned e) {
  uint32_t r = 1u;
  uint32_t x = b % MK_Q;
  while (e > 0u) {
    if (e & 1u)
      r = (r * x) % MK_Q;
    x = (x * x) % MK_Q;
    e >>= 1u;
  }
  return (uint16_t)r;
}

static uint16_t MK_ZE[128];
static uint16_t MK_GA[128];

static void mk_init_tables(void) {
  unsigned i;
  for (i = 0u; i < 128u; i++) {
    unsigned br = mk_br7(i);
    MK_ZE[i] = mk_pow_q(17u, br);
    MK_GA[i] = mk_pow_q(17u, 2u * br + 1u);
  }
}

static void mk_ntt(uint16_t f[256]) {
  unsigned idx = 1u;
  unsigned len;
  unsigned s;
  unsigned j;
  for (len = 128u; len >= 2u; len >>= 1u) {
    for (s = 0u; s < 256u; s += 2u * len) {
      uint32_t z = MK_ZE[idx++];
      for (j = s; j < s + len; j++) {
        uint32_t t = (z * (uint32_t)f[j + len]) % MK_Q;
        uint32_t a = f[j];
        f[j + len] = (uint16_t)((a + MK_Q - t) % MK_Q);
        f[j] = (uint16_t)((a + t) % MK_Q);
      }
    }
  }
}

static void mk_intt(uint16_t f[256]) {
  unsigned idx = 127u;
  unsigned len;
  unsigned s;
  unsigned j;
  for (len = 2u; len <= 128u; len <<= 1u) {
    for (s = 0u; s < 256u; s += 2u * len) {
      uint32_t z = MK_ZE[idx--];
      for (j = s; j < s + len; j++) {
        uint32_t t = f[j];
        uint32_t b = f[j + len];
        f[j] = (uint16_t)((t + b) % MK_Q);
        f[j + len] = (uint16_t)((z * ((b + MK_Q - t) % MK_Q)) % MK_Q);
      }
    }
  }
  for (j = 0u; j < 256u; j++)
    f[j] = (uint16_t)(((uint32_t)f[j] * 3303u) % MK_Q);
}

static void mk_mulntt(const uint16_t a[256], const uint16_t b[256], uint16_t out[256]) {
  unsigned i;
  for (i = 0u; i < 128u; i++) {
    uint32_t a0 = a[2u * i];
    uint32_t a1 = a[2u * i + 1u];
    uint32_t b0 = b[2u * i];
    uint32_t b1 = b[2u * i + 1u];
    out[2u * i] = (uint16_t)((a0 * b0 + ((a1 * b1) % MK_Q) * (uint32_t)MK_GA[i]) % MK_Q);
    out[2u * i + 1u] = (uint16_t)((a0 * b1 + a1 * b0) % MK_Q);
  }
}

static void mk_schoolbook(const uint16_t a[256], const uint16_t b[256], uint16_t out[256]) {
  uint32_t c[256];
  unsigned i;
  unsigned j;
  for (i = 0u; i < 256u; i++)
    c[i] = 0u;
  for (i = 0u; i < 256u; i++) {
    for (j = 0u; j < 256u; j++) {
      uint32_t p = ((uint32_t)a[i] * (uint32_t)b[j]) % MK_Q;
      unsigned k = i + j;
      if (k < 256u)
        c[k] = (c[k] + p) % MK_Q;
      else
        c[k - 256u] = (c[k - 256u] + MK_Q - p) % MK_Q;
    }
  }
  for (i = 0u; i < 256u; i++)
    out[i] = (uint16_t)c[i];
}

static void mk_poly_add(const uint16_t a[256], const uint16_t b[256], uint16_t out[256]) {
  unsigned i;
  for (i = 0u; i < 256u; i++)
    out[i] = (uint16_t)(((uint32_t)a[i] + (uint32_t)b[i]) % MK_Q);
}

static void mk_poly_sub(const uint16_t a[256], const uint16_t b[256], uint16_t out[256]) {
  unsigned i;
  for (i = 0u; i < 256u; i++)
    out[i] = (uint16_t)(((uint32_t)a[i] + MK_Q - (uint32_t)b[i]) % MK_Q);
}

static int mk_sample_ntt_buf(const uint8_t buf[840], uint16_t out[256]) {
  unsigned j = 0u;
  unsigned pos;
  for (pos = 0u; pos + 3u <= 840u && j < 256u; pos += 3u) {
    uint16_t d1 = (uint16_t)((uint32_t)buf[pos] | (((uint32_t)buf[pos + 1u] & 0x0fu) << 8));
    uint16_t d2 = (uint16_t)(((uint32_t)buf[pos + 1u] >> 4) | ((uint32_t)buf[pos + 2u] << 4));
    if (d1 < MK_Q)
      out[j++] = d1;
    if (d2 < MK_Q && j < 256u)
      out[j++] = d2;
  }
  return j == 256u ? 1 : 0;
}

static int mk_sample_ntt(const uint8_t rho[32], uint8_t j, uint8_t i, uint16_t out[256]) {
  uint8_t in[34];
  uint8_t buf[840];
  memcpy(in, rho, 32u);
  in[32] = j;
  in[33] = i;
  mk_shake128(in, 34u, buf, 840u);
  return mk_sample_ntt_buf(buf, out);
}

static void mk_prf2(const uint8_t s[32], uint8_t b, uint8_t out[128]) {
  uint8_t in[33];
  memcpy(in, s, 32u);
  in[32] = b;
  mk_shake256(in, 33u, out, 128u);
}

static void mk_sample_cbd2(const uint8_t b[128], uint16_t out[256]) {
  unsigned i;
  for (i = 0u; i < 256u; i++) {
    unsigned bit = 4u * i;
    unsigned x = ((b[bit >> 3] >> (bit & 7u)) & 1u) +
                 ((b[(bit + 1u) >> 3] >> ((bit + 1u) & 7u)) & 1u);
    unsigned y = ((b[(bit + 2u) >> 3] >> ((bit + 2u) & 7u)) & 1u) +
                 ((b[(bit + 3u) >> 3] >> ((bit + 3u) & 7u)) & 1u);
    out[i] = (uint16_t)((x + MK_Q - y) % MK_Q);
  }
}

static uint16_t mk_compress(unsigned d, uint16_t x) {
  uint32_t mask = (1u << d) - 1u;
  return (uint16_t)(((((uint32_t)x << d) + 1664u) / MK_Q) & mask);
}

static uint16_t mk_decompress(unsigned d, uint16_t y) {
  return (uint16_t)((((uint32_t)y * MK_Q) + (1u << (d - 1u))) >> d);
}

static void mk_byte_encode(unsigned d, const uint16_t f[256], uint8_t *out) {
  unsigned i;
  unsigned j;
  memset(out, 0, 32u * d);
  for (i = 0u; i < 256u; i++) {
    uint32_t a = f[i];
    for (j = 0u; j < d; j++) {
      unsigned bit = i * d + j;
      if ((a >> j) & 1u)
        out[bit >> 3] |= (uint8_t)(1u << (bit & 7u));
    }
  }
}

static void mk_byte_decode(unsigned d, const uint8_t *in, uint16_t f[256]) {
  unsigned i;
  unsigned j;
  for (i = 0u; i < 256u; i++) {
    uint32_t acc = 0u;
    for (j = 0u; j < d; j++) {
      unsigned bit = i * d + j;
      acc |= (uint32_t)((in[bit >> 3] >> (bit & 7u)) & 1u) << j;
    }
    f[i] = (uint16_t)(d == 12u ? (acc % MK_Q) : acc);
  }
}

static int mk_byte_decode12_chk(const uint8_t in[384], uint16_t f[256]) {
  unsigned i;
  unsigned j;
  for (i = 0u; i < 256u; i++) {
    uint32_t acc = 0u;
    for (j = 0u; j < 12u; j++) {
      unsigned bit = i * 12u + j;
      acc |= (uint32_t)((in[bit >> 3] >> (bit & 7u)) & 1u) << j;
    }
    if (acc >= MK_Q)
      return 0;
    f[i] = (uint16_t)acc;
  }
  return 1;
}

static int mk_pke_keygen(const uint8_t d[32], uint8_t ek[1184], uint8_t dk[1152]) {
  uint8_t g_in[33];
  uint8_t g_out[64];
  const uint8_t *rho = g_out;
  const uint8_t *sigma = g_out + 32;
  uint16_t a_hat[MK_K][MK_K][256];
  uint16_t s_hat[MK_K][256];
  uint16_t e_hat[MK_K][256];
  uint16_t t_hat[MK_K][256];
  uint8_t prf[128];
  unsigned i;
  unsigned j;
  memcpy(g_in, d, 32u);
  g_in[32] = (uint8_t)MK_K;
  mk_sha3_512(g_in, 33u, g_out);
  for (i = 0u; i < MK_K; i++) {
    for (j = 0u; j < MK_K; j++)
      if (!mk_sample_ntt(rho, (uint8_t)j, (uint8_t)i, a_hat[i][j]))
        return 0;
  }
  for (i = 0u; i < MK_K; i++) {
    mk_prf2(sigma, (uint8_t)i, prf);
    mk_sample_cbd2(prf, s_hat[i]);
    mk_ntt(s_hat[i]);
    mk_prf2(sigma, (uint8_t)(MK_K + i), prf);
    mk_sample_cbd2(prf, e_hat[i]);
    mk_ntt(e_hat[i]);
  }
  for (i = 0u; i < MK_K; i++) {
    uint16_t acc[256];
    uint16_t prod[256];
    memset(acc, 0, sizeof acc);
    for (j = 0u; j < MK_K; j++) {
      mk_mulntt(a_hat[i][j], s_hat[j], prod);
      mk_poly_add(acc, prod, acc);
    }
    mk_poly_add(acc, e_hat[i], t_hat[i]);
    mk_byte_encode(12u, t_hat[i], ek + 384u * i);
    mk_byte_encode(12u, s_hat[i], dk + 384u * i);
  }
  memcpy(ek + 1152u, rho, 32u);
  return 1;
}

static int mk_pke_encrypt(const uint8_t ek[1184], const uint8_t m[32],
                          const uint8_t r[32], uint8_t c[1088]) {
  uint16_t t_hat[MK_K][256];
  uint16_t a_hat[MK_K][MK_K][256];
  uint16_t y_hat[MK_K][256];
  uint16_t e1[MK_K][256];
  uint16_t e2[256];
  uint16_t u[MK_K][256];
  uint16_t v[256];
  uint16_t mu[256];
  uint16_t tmp[256];
  uint8_t prf[128];
  const uint8_t *rho = ek + 1152u;
  unsigned i;
  unsigned j;
  for (i = 0u; i < MK_K; i++)
    mk_byte_decode(12u, ek + 384u * i, t_hat[i]);
  for (i = 0u; i < MK_K; i++) {
    for (j = 0u; j < MK_K; j++)
      if (!mk_sample_ntt(rho, (uint8_t)j, (uint8_t)i, a_hat[i][j]))
        return 0;
  }
  for (i = 0u; i < MK_K; i++) {
    mk_prf2(r, (uint8_t)i, prf);
    mk_sample_cbd2(prf, y_hat[i]);
    mk_ntt(y_hat[i]);
    mk_prf2(r, (uint8_t)(MK_K + i), prf);
    mk_sample_cbd2(prf, e1[i]);
  }
  mk_prf2(r, (uint8_t)(2u * MK_K), prf);
  mk_sample_cbd2(prf, e2);
  for (i = 0u; i < MK_K; i++) {
    memset(u[i], 0, sizeof u[i]);
    for (j = 0u; j < MK_K; j++) {
      mk_mulntt(a_hat[j][i], y_hat[j], tmp);
      mk_poly_add(u[i], tmp, u[i]);
    }
    mk_intt(u[i]);
    mk_poly_add(u[i], e1[i], u[i]);
    for (j = 0u; j < 256u; j++)
      tmp[j] = mk_compress(10u, u[i][j]);
    mk_byte_encode(10u, tmp, c + 320u * i);
  }
  mk_byte_decode(1u, m, mu);
  for (j = 0u; j < 256u; j++)
    mu[j] = mk_decompress(1u, mu[j]);
  memset(v, 0, sizeof v);
  for (j = 0u; j < MK_K; j++) {
    mk_mulntt(t_hat[j], y_hat[j], tmp);
    mk_poly_add(v, tmp, v);
  }
  mk_intt(v);
  mk_poly_add(v, e2, v);
  mk_poly_add(v, mu, v);
  for (j = 0u; j < 256u; j++)
    tmp[j] = mk_compress(4u, v[j]);
  mk_byte_encode(4u, tmp, c + 960u);
  return 1;
}

static void mk_pke_decrypt(const uint8_t dk[1152], const uint8_t c[1088], uint8_t m[32]) {
  uint16_t u[MK_K][256];
  uint16_t v[256];
  uint16_t s_hat[MK_K][256];
  uint16_t acc[256];
  uint16_t prod[256];
  uint16_t w[256];
  unsigned i;
  unsigned j;
  for (i = 0u; i < MK_K; i++) {
    mk_byte_decode(10u, c + 320u * i, u[i]);
    for (j = 0u; j < 256u; j++)
      u[i][j] = mk_decompress(10u, u[i][j]);
    mk_ntt(u[i]);
    mk_byte_decode(12u, dk + 384u * i, s_hat[i]);
  }
  mk_byte_decode(4u, c + 960u, v);
  for (j = 0u; j < 256u; j++)
    v[j] = mk_decompress(4u, v[j]);
  memset(acc, 0, sizeof acc);
  for (i = 0u; i < MK_K; i++) {
    mk_mulntt(s_hat[i], u[i], prod);
    mk_poly_add(acc, prod, acc);
  }
  mk_intt(acc);
  mk_poly_sub(v, acc, w);
  for (j = 0u; j < 256u; j++)
    w[j] = mk_compress(1u, w[j]);
  mk_byte_encode(1u, w, m);
}

static int mk_kem_keygen_internal(const uint8_t d[32], const uint8_t z[32],
                                  uint8_t ek[1184], uint8_t dk[2400]) {
  if (!mk_pke_keygen(d, ek, dk))
    return 0;
  memcpy(dk + 1152u, ek, 1184u);
  mk_sha3_256(ek, 1184u, dk + 2336u);
  memcpy(dk + 2368u, z, 32u);
  return 1;
}

static int mk_ek_check(const uint8_t ek[1184]) {
  uint16_t chk[256];
  unsigned i;
  for (i = 0u; i < MK_K; i++)
    if (!mk_byte_decode12_chk(ek + 384u * i, chk))
      return 0;
  return 1;
}

static int mk_dk_check(const uint8_t dk[2400]) {
  uint8_t h_chk[32];
  mk_sha3_256(dk + 1152u, 1184u, h_chk);
  if (memcmp(h_chk, dk + 2336u, 32u) != 0)
    return 0;
  return mk_ek_check(dk + 1152u);
}

static int mk_kem_encaps_internal(const uint8_t ek[1184], const uint8_t m[32],
                                  uint8_t k_out[32], uint8_t c[1088]) {
  uint8_t mh[64];
  uint8_t kr[64];
  if (!mk_ek_check(ek))
    return 0;
  memcpy(mh, m, 32u);
  mk_sha3_256(ek, 1184u, mh + 32u);
  mk_sha3_512(mh, 64u, kr);
  if (!mk_pke_encrypt(ek, m, kr + 32u, c))
    return 0;
  memcpy(k_out, kr, 32u);
  return 1;
}

static int mk_kem_decaps_internal(const uint8_t dk[2400], const uint8_t c[1088],
                                  uint8_t k_out[32]) {
  const uint8_t *dk_pke = dk;
  const uint8_t *ek_pke = dk + 1152u;
  const uint8_t *h = dk + 2336u;
  const uint8_t *z = dk + 2368u;
  uint8_t m_p[32];
  uint8_t mh[64];
  uint8_t kr[64];
  uint8_t zc[1120];
  uint8_t k_bar[32];
  uint8_t c_p[1088];
  if (!mk_dk_check(dk))
    return 0;
  mk_pke_decrypt(dk_pke, c, m_p);
  memcpy(mh, m_p, 32u);
  memcpy(mh + 32u, h, 32u);
  mk_sha3_512(mh, 64u, kr);
  memcpy(zc, z, 32u);
  memcpy(zc + 32u, c, 1088u);
  mk_shake256(zc, 1120u, k_bar, 32u);
  if (!mk_pke_encrypt(ek_pke, m_p, kr + 32u, c_p))
    return 0;
  if (memcmp(c, c_p, 1088u) == 0)
    memcpy(k_out, kr, 32u);
  else
    memcpy(k_out, k_bar, 32u);
  return 1;
}

static int mk_hex_val(char c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  return -1;
}

static int mk_hex_eq(const uint8_t *got, size_t n, const char *hex) {
  size_t i;
  for (i = 0u; i < n; i++) {
    int hi = mk_hex_val(hex[2u * i]);
    int lo = mk_hex_val(hex[2u * i + 1u]);
    if (hi < 0 || lo < 0 || got[i] != (uint8_t)((hi << 4) | lo))
      return 0;
  }
  return hex[2u * n] == '\0';
}

static void mk_gen_seq(uint8_t *buf, size_t n) {
  size_t i;
  for (i = 0u; i < n; i++)
    buf[i] = (uint8_t)(i & 0xffu);
}

static void mk_gen32(uint32_t s, uint8_t out[32]) {
  unsigned k;
  for (k = 0u; k < 8u; k++)
    mk_store_le32(out + 4u * k, (s + k) * 0x9e3779b1u);
}

static void mk_gen_words(uint32_t s, size_t nw, uint8_t *out) {
  size_t k;
  for (k = 0u; k < nw; k++)
    mk_store_le32(out + 4u * k, (s + (uint32_t)k) * 0x9e3779b1u);
}

static void mk_gen_poly(uint32_t s, uint16_t out[256]) {
  unsigned j;
  for (j = 0u; j < 256u; j++)
    out[j] = (uint16_t)(((s + j) * 0x9e3779b1u) % MK_Q);
}

static void mk_gen_vec(uint32_t s, uint16_t out[MK_K][256]) {
  mk_gen_poly(s, out[0]);
  mk_gen_poly(s + 256u, out[1]);
  mk_gen_poly(s + 512u, out[2]);
}

/* Startup self-checks for FIPS 202 SHA3/SHAKE KATs, Compress/Decompress,
   NTT/schoolbook, ByteEncode/ByteDecode, K-PKE, and internal ML-KEM-768. */
static void mk_self_checks(unsigned *bad) {
  uint8_t seq[176];
  uint8_t out[64];
  uint16_t f[256];
  uint16_t g[256];
  uint16_t fh[256];
  uint16_t gh[256];
  uint16_t pr[256];
  uint16_t sc[256];
  uint16_t dec[256];
  uint8_t enc[384];
  uint8_t d[32];
  uint8_t z[32];
  uint8_t m[32];
  uint8_t m2[32];
  uint8_t r[32];
  uint8_t ek[1184];
  uint8_t dk_pke[1152];
  uint8_t dk[2400];
  uint8_t c[1088];
  uint8_t k1[32];
  uint8_t k2[32];
  uint8_t k_exp[32];
  uint8_t zc[1120];
  unsigned x;
  unsigned ds[3] = {1u, 4u, 10u};
  unsigned di;
  mk_gen_seq(seq, sizeof seq);

  /* NIST FIPS 202 SHA3-256, SHA3-512, SHAKE128, SHAKE256 known answers. */
  mk_sha3_256((const uint8_t *)"", 0u, out);
  if (!mk_hex_eq(out, 32u, "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"))
    (*bad)++;
  mk_sha3_256((const uint8_t *)"abc", 3u, out);
  if (!mk_hex_eq(out, 32u, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"))
    (*bad)++;
  mk_sha3_256(seq, 135u, out);
  if (!mk_hex_eq(out, 32u, "fded8fd9d6551c601eeb3b7c6bc5e5cfd8aad1d015b7e9aaa9c9b9475231d5e2"))
    (*bad)++;
  mk_sha3_256(seq, 136u, out);
  if (!mk_hex_eq(out, 32u, "cf3ccff92480a29160c2d38317c430e14749bfee1788106957dfe73f8c4930e5"))
    (*bad)++;
  mk_sha3_256(seq, 137u, out);
  if (!mk_hex_eq(out, 32u, "ce9d7dc90913ee5d92745019479a5352c6d6279bef18ed07dc0a83ee8084daca"))
    (*bad)++;

  mk_sha3_512((const uint8_t *)"", 0u, out);
  if (!mk_hex_eq(out, 64u, "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"))
    (*bad)++;
  mk_sha3_512((const uint8_t *)"abc", 3u, out);
  if (!mk_hex_eq(out, 64u, "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"))
    (*bad)++;
  mk_sha3_512(seq, 71u, out);
  if (!mk_hex_eq(out, 64u, "3ccc850d53a1287af7b4560b2ef0d43eb5d9a80d62a0e9cf1dbc040135921104d4395168e90bfc871773ebb34bca1bd67056e1cc7dc7a48ff7c3167d389f117c"))
    (*bad)++;
  mk_sha3_512(seq, 72u, out);
  if (!mk_hex_eq(out, 64u, "5d63f2bbe971a983ac6847480106e4e1264ee3a0befd79954914e1d86e795b2e18238f12fc5e46cb9cc78efdec610a93647cc04e1c23d8caaa6a58c21dd26c07"))
    (*bad)++;
  mk_sha3_512(seq, 73u, out);
  if (!mk_hex_eq(out, 64u, "921d9b7b2b0f3066a1646dbb058c979cb3925dec0f8c269faaa7f9648e73465ae55ec527257d5d5e1cfdbf5d6799bea1004b6186f5108c74e3b92fe924166558"))
    (*bad)++;

  mk_shake128((const uint8_t *)"", 0u, out, 32u);
  if (!mk_hex_eq(out, 32u, "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"))
    (*bad)++;
  mk_shake128((const uint8_t *)"abc", 3u, out, 32u);
  if (!mk_hex_eq(out, 32u, "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"))
    (*bad)++;
  mk_shake128(seq, 167u, out, 32u);
  if (!mk_hex_eq(out, 32u, "1e552791cc4e93a0d4a8dc47ae49228c2faa869e40e628f6ace477aec3f1ca7a"))
    (*bad)++;
  mk_shake128(seq, 168u, out, 32u);
  if (!mk_hex_eq(out, 32u, "f15277eb61c4908d44a2853f3cde071ae2ed7a23461fbe162a1a98cf6875059c"))
    (*bad)++;
  mk_shake128(seq, 169u, out, 32u);
  if (!mk_hex_eq(out, 32u, "015be3338c986d9846affa0f94b4afc2a76bc289c709e1a596ec9eccf090a773"))
    (*bad)++;

  mk_shake256((const uint8_t *)"", 0u, out, 64u);
  if (!mk_hex_eq(out, 64u, "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"))
    (*bad)++;
  mk_shake256((const uint8_t *)"abc", 3u, out, 32u);
  if (!mk_hex_eq(out, 32u, "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"))
    (*bad)++;
  mk_shake256(seq, 135u, out, 32u);
  if (!mk_hex_eq(out, 32u, "c45dae624ad8a2f5aa7bac9d7557737fd91c96eedb70a6be5574d57a844eade0"))
    (*bad)++;
  mk_shake256(seq, 136u, out, 32u);
  if (!mk_hex_eq(out, 32u, "b7ff4073b3f5a8eabd6e17705ca7f6761a31058f9df781a6a47e3a3063b9d67a"))
    (*bad)++;
  mk_shake256(seq, 137u, out, 32u);
  if (!mk_hex_eq(out, 32u, "01d90952c642a5eb2a8fc9d713f843a45d7ac05132dddcb2efc9bebc27e37bcb"))
    (*bad)++;

  /* Exhaustive Compress_d vs exact half-up rounding and boundary checks. */
  for (di = 0u; di < 3u; di++) {
    unsigned dd = ds[di];
    uint32_t mask = (1u << dd) - 1u;
    for (x = 0u; x < MK_Q; x++) {
      uint32_t exact = (((((uint32_t)x << (dd + 1u)) + MK_Q) / (2u * MK_Q)) & mask);
      if (mk_compress(dd, (uint16_t)x) != exact)
        (*bad)++;
    }
  }
  if (mk_compress(1u, 832u) != 0u || mk_compress(1u, 833u) != 1u ||
      mk_compress(1u, 2496u) != 1u || mk_compress(1u, 2497u) != 0u ||
      mk_decompress(1u, 0u) != 0u || mk_decompress(1u, 1u) != 1665u)
    (*bad)++;

  /* NTT round-trip and negacyclic schoolbook equivalence. */
  mk_gen_poly(1u, f);
  mk_gen_poly(2u, g);
  memcpy(fh, f, sizeof f);
  mk_ntt(fh);
  mk_intt(fh);
  if (memcmp(f, fh, sizeof f) != 0)
    (*bad)++;
  memcpy(fh, f, sizeof f);
  memcpy(gh, g, sizeof g);
  mk_ntt(fh);
  mk_ntt(gh);
  mk_mulntt(fh, gh, pr);
  mk_intt(pr);
  mk_schoolbook(f, g, sc);
  if (memcmp(pr, sc, sizeof pr) != 0)
    (*bad)++;

  /* ByteEncode / ByteDecode round-trip for d in {1, 4, 10, 12} + Sec. 7.2 chk. */
  for (di = 0u; di < 3u; di++) {
    unsigned dd = ds[di];
    uint16_t mask = (uint16_t)((1u << dd) - 1u);
    for (x = 0u; x < 256u; x++)
      fh[x] = (uint16_t)(f[x] & mask);
    mk_byte_encode(dd, fh, enc);
    mk_byte_decode(dd, enc, dec);
    if (memcmp(fh, dec, sizeof fh) != 0)
      (*bad)++;
  }
  mk_byte_encode(12u, f, enc);
  mk_byte_decode(12u, enc, dec);
  if (memcmp(f, dec, sizeof f) != 0 || !mk_byte_decode12_chk(enc, dec))
    (*bad)++;
  memset(fh, 0, sizeof fh);
  fh[0] = 3328u;
  mk_byte_encode(12u, fh, enc);
  if (!mk_byte_decode12_chk(enc, dec))
    (*bad)++;
  fh[0] = 3329u;
  mk_byte_encode(12u, fh, enc);
  if (mk_byte_decode12_chk(enc, dec))
    (*bad)++;

  /* K-PKE and internal ML-KEM-768 round-trip, implicit reject, Sec. 7.2 & 7.3. */
  mk_gen32(101u, d);
  mk_gen32(202u, z);
  mk_gen32(303u, m);
  mk_gen32(404u, r);
  if (!mk_pke_keygen(d, ek, dk_pke) || !mk_pke_encrypt(ek, m, r, c))
    (*bad)++;
  mk_pke_decrypt(dk_pke, c, m2);
  if (memcmp(m, m2, 32u) != 0)
    (*bad)++;

  if (!mk_kem_keygen_internal(d, z, ek, dk))
    (*bad)++;
  if (!mk_kem_encaps_internal(ek, m, k1, c))
    (*bad)++;
  if (!mk_kem_decaps_internal(dk, c, k2) || memcmp(k1, k2, 32u) != 0)
    (*bad)++;
  /* Implicit reject on corrupted ciphertext. */
  c[0] ^= 1u;
  if (!mk_kem_decaps_internal(dk, c, k2))
    (*bad)++;
  memcpy(zc, z, 32u);
  memcpy(zc + 32u, c, 1088u);
  mk_shake256(zc, 1120u, k_exp, 32u);
  if (memcmp(k2, k_exp, 32u) != 0 || memcmp(k2, k1, 32u) == 0)
    (*bad)++;
  /* Sec. 7.2 Modulus check reject on ek. */
  ek[0] = 0x01u;
  ek[1] = (uint8_t)((ek[1] & 0xf0u) | 0x0du); /* coeff 0 = 0x0d01 = 3329 */
  if (mk_kem_encaps_internal(ek, m, k2, c))
    (*bad)++;
  /* Sec. 7.3 H(ek) check reject on dk. */
  dk[2336] ^= 1u;
  if (mk_kem_decaps_internal(dk, c, k2))
    (*bad)++;

  /* Pinned NIST ACVP FIPS 203 ML-KEM-768 startup self-checks (test/mlkem_acvp.h). */
  {
    size_t vi;
    for (vi = 0u; vi < sizeof MK_ACVP_KEYGEN / sizeof MK_ACVP_KEYGEN[0]; vi++) {
      if (!mk_kem_keygen_internal(MK_ACVP_KEYGEN[vi].d, MK_ACVP_KEYGEN[vi].z, ek, dk) ||
          memcmp(ek, MK_ACVP_KEYGEN[vi].ek, 1184u) != 0 ||
          memcmp(dk, MK_ACVP_KEYGEN[vi].dk, 2400u) != 0)
        (*bad)++;
    }
    for (vi = 0u; vi < sizeof MK_ACVP_ENCAPS / sizeof MK_ACVP_ENCAPS[0]; vi++) {
      if (!mk_kem_encaps_internal(MK_ACVP_ENCAPS[vi].ek, MK_ACVP_ENCAPS[vi].m, k1, c) ||
          memcmp(k1, MK_ACVP_ENCAPS[vi].k, 32u) != 0 ||
          memcmp(c, MK_ACVP_ENCAPS[vi].c, 1088u) != 0)
        (*bad)++;
    }
    for (vi = 0u; vi < sizeof MK_ACVP_DECAPS / sizeof MK_ACVP_DECAPS[0]; vi++) {
      if (!mk_kem_decaps_internal(MK_ACVP_DECAPS[vi].dk, MK_ACVP_DECAPS[vi].c, k1) ||
          memcmp(k1, MK_ACVP_DECAPS[vi].k, 32u) != 0)
        (*bad)++;
      if (!MK_ACVP_DECAPS[vi].valid) {
        memcpy(zc, MK_ACVP_DECAPS[vi].dk + 2368u, 32u);
        memcpy(zc + 32u, MK_ACVP_DECAPS[vi].c, 1088u);
        mk_shake256(zc, 1120u, k_exp, 32u);
        if (memcmp(k1, k_exp, 32u) != 0)
          (*bad)++;
      }
    }
    for (vi = 0u; vi < sizeof MK_ACVP_EKCHK / sizeof MK_ACVP_EKCHK[0]; vi++) {
      int ok_chk = mk_ek_check(MK_ACVP_EKCHK[vi].ek);
      int ok_enc = mk_kem_encaps_internal(MK_ACVP_EKCHK[vi].ek, MK_ACVP_ENCAPS[0].m, k1, c);
      if (ok_chk != MK_ACVP_EKCHK[vi].pass || ok_enc != MK_ACVP_EKCHK[vi].pass)
        (*bad)++;
    }
    for (vi = 0u; vi < sizeof MK_ACVP_DKCHK / sizeof MK_ACVP_DKCHK[0]; vi++) {
      int ok_chk = mk_dk_check(MK_ACVP_DKCHK[vi].dk);
      int ok_dec = mk_kem_decaps_internal(MK_ACVP_DKCHK[vi].dk, MK_ACVP_DECAPS[0].c, k1);
      if (ok_chk != MK_ACVP_DKCHK[vi].pass || ok_dec != MK_ACVP_DKCHK[vi].pass)
        (*bad)++;
    }
  }
}

static void mlkem_rows(unsigned *bad) {
  static const uint32_t s256_lens[] = {1u, 33u, 65u, 69u, 135u, 136u, 137u, 272u};
  static const uint32_t s512_lens[] = {33u, 64u, 71u, 72u, 73u, 145u};
  static const uint32_t x128_lens[] = {34u, 167u, 168u, 169u};
  static const uint32_t x256_lens[] = {33u, 135u, 136u, 137u};
  static const uint32_t bar_vals[] = {0u, 3328u, 3329u, 6657u, 6658u, 0x01000000u, 0xffffffffu};
  static const uint32_t comp1_vals[] = {0u, 832u, 833u, 2496u, 2497u, 3328u};
  static const uint32_t decomp1_vals[] = {0u, 1u};
  static const uint32_t comp4_vals[] = {104u, 105u};
  static const uint32_t decomp4_vals[] = {1u, 8u};
  uint8_t seq[300];
  uint8_t out[840];
  uint8_t buf[1184];
  uint16_t f[256];
  uint16_t g[256];
  uint16_t h[256];
  uint16_t v1[MK_K][256];
  uint16_t v2[MK_K][256];
  uint16_t va[MK_K][256];
  uint16_t vs[MK_K][256];
  uint32_t args[4];
  size_t i;
  unsigned j;

  mk_init_tables();
  mk_self_checks(bad);
  mk_gen_seq(seq, sizeof seq);

  /* Group 1: SHA3-256, SHA3-512, SHAKE128, SHAKE256, and fixed wrappers. */
  mk_sha3_256((const uint8_t *)"", 0u, out);
  args[0] = 0u;
  mk_put_row("mkS256Empty0", args, 1u, mk_load_le32(out));
  mk_put_row("mkS256Empty", args, 1u, mk_bytes_dig_l(out, 32u));
  mk_sha3_256((const uint8_t *)"abc", 3u, out);
  args[0] = 0x00636261u;
  mk_put_row("mkS256Abc", args, 1u, mk_bytes_dig_l(out, 32u));
  for (i = 0u; i < sizeof s256_lens / sizeof s256_lens[0]; i++) {
    mk_sha3_256(seq, s256_lens[i], out);
    args[0] = s256_lens[i];
    mk_put_row("mkS256Seq", args, 1u, mk_bytes_dig_l(out, 32u));
  }

  mk_sha3_512((const uint8_t *)"", 0u, out);
  args[0] = 0u;
  mk_put_row("mkS512Empty", args, 1u, mk_bytes_dig_l(out, 64u));
  mk_sha3_512((const uint8_t *)"abc", 3u, out);
  args[0] = 0x00636261u;
  mk_put_row("mkS512Abc", args, 1u, mk_bytes_dig_l(out, 64u));
  for (i = 0u; i < sizeof s512_lens / sizeof s512_lens[0]; i++) {
    mk_sha3_512(seq, s512_lens[i], out);
    args[0] = s512_lens[i];
    mk_put_row("mkS512Seq", args, 1u, mk_bytes_dig_l(out, 64u));
  }

  mk_shake128((const uint8_t *)"", 0u, out, 336u);
  args[0] = 0u;
  mk_put_row("mkX128Empty", args, 1u, mk_bytes_dig_r(out, 336u));
  mk_shake128((const uint8_t *)"abc", 3u, out, 168u);
  args[0] = 0x00636261u;
  mk_put_row("mkX128Abc", args, 1u, mk_bytes_dig_r(out, 168u));
  for (i = 0u; i < sizeof x128_lens / sizeof x128_lens[0]; i++) {
    mk_shake128(seq, x128_lens[i], out, 168u);
    args[0] = x128_lens[i];
    mk_put_row("mkX128Seq", args, 1u, mk_bytes_dig_r(out, 168u));
  }

  mk_shake256((const uint8_t *)"", 0u, out, 272u);
  args[0] = 0u;
  mk_put_row("mkX256Empty", args, 1u, mk_bytes_dig_r(out, 272u));
  mk_shake256((const uint8_t *)"abc", 3u, out, 136u);
  args[0] = 0x00636261u;
  mk_put_row("mkX256Abc", args, 1u, mk_bytes_dig_r(out, 136u));
  for (i = 0u; i < sizeof x256_lens / sizeof x256_lens[0]; i++) {
    mk_shake256(seq, x256_lens[i], out, 136u);
    args[0] = x256_lens[i];
    mk_put_row("mkX256Seq", args, 1u, mk_bytes_dig_r(out, 136u));
  }

  /* Fixed-length hot-path wrappers checked against generic NIST sponge. */
  mk_gen32(11u, buf);
  buf[32] = 3u;
  mk_sha3_512(buf, 33u, out);
  args[0] = 11u; args[1] = 3u;
  mk_put_row("mkG33D", args, 2u, mk_bytes_dig_l(out, 64u));

  mk_gen32(11u, buf);
  mk_gen32(22u, buf + 32u);
  mk_sha3_512(buf, 64u, out);
  args[0] = 11u; args[1] = 22u;
  mk_put_row("mkG64D", args, 2u, mk_bytes_dig_l(out, 64u));

  mk_gen32(11u, buf);
  buf[32] = 0x41u;
  mk_sha3_256(buf, 33u, out);
  args[0] = 11u; args[1] = 0x41u;
  mk_put_row("mkH33D", args, 2u, mk_bytes_dig_l(out, 32u));

  mk_gen32(11u, buf);
  mk_gen32(22u, buf + 32u);
  buf[64] = 0x52u;
  mk_sha3_256(buf, 65u, out);
  args[0] = 11u; args[1] = 22u; args[2] = 0x52u;
  mk_put_row("mkH65D", args, 3u, mk_bytes_dig_l(out, 32u));

  mk_gen32(11u, buf);
  mk_store_le32(buf + 32u, 0x01020304u);
  buf[36] = 0x31u;
  mk_gen32(33u, buf + 37u);
  mk_sha3_256(buf, 69u, out);
  args[0] = 11u; args[1] = 0x01020304u; args[2] = 0x31u; args[3] = 33u;
  mk_put_row("mkH69D", args, 4u, mk_bytes_dig_l(out, 32u));

  mk_gen_words(17u, 296u, buf);
  mk_sha3_256(buf, 1184u, out);
  args[0] = 17u;
  mk_put_row("mkH1184D", args, 1u, mk_bytes_dig_l(out, 32u));

  mk_gen32(19u, buf);
  mk_gen_words(23u, 272u, buf + 32u);
  mk_shake256(buf, 1120u, out, 32u);
  args[0] = 19u; args[1] = 23u;
  mk_put_row("mkJ1120D", args, 2u, mk_bytes_dig_l(out, 32u));

  mk_gen32(29u, buf);
  mk_prf2(buf, 5u, out);
  args[0] = 29u; args[1] = 5u;
  mk_put_row("mkPrf2D", args, 2u, mk_bytes_dig_l(out, 128u));

  mk_gen32(31u, buf);
  buf[32] = 2u;
  buf[33] = 1u;
  mk_shake128(buf, 34u, out, 840u);
  args[0] = 31u; args[1] = 2u; args[2] = 1u;
  mk_put_row("mkXof5D", args, 3u, mk_bytes_dig_r(out, 840u));

  /* Group 2: Field mod 3329, Barrett, Shoup, NTT, INTT, MultiplyNTTs, VecAddSub. */
  for (i = 0u; i < sizeof bar_vals / sizeof bar_vals[0]; i++) {
    args[0] = bar_vals[i];
    mk_put_row("mkBarR", args, 1u, bar_vals[i] % MK_Q);
  }
  args[0] = 3328u; args[1] = 3303u; args[2] = 0xfe00275fu;
  mk_put_row("mkMulCR", args, 3u, (3328u * 3303u) % MK_Q);
  args[0] = 3328u; args[1] = 17u; args[2] = 21931068u;
  mk_put_row("mkMulCR", args, 3u, (3328u * 17u) % MK_Q);
  {
    static const uint32_t pairs[3][2] = {{0u, 0u}, {0u, 1u}, {3328u, 3328u}};
    for (i = 0u; i < 3u; i++) {
      uint32_t a = pairs[i][0];
      uint32_t b = pairs[i][1];
      args[0] = a; args[1] = b;
      mk_put_row("mkAddSubR", args, 2u,
                 wk_fn(wk_fn(0x811c9dc5u, (a + b) % MK_Q), (a + MK_Q - b) % MK_Q));
    }
  }
  for (j = 1u; j <= 2u; j++) {
    mk_gen_poly(j, f);
    mk_ntt(f);
    args[0] = j;
    mk_put_row("mkNttR", args, 1u, mk_poly_dig(f));
    mk_gen_poly(j, f);
    mk_intt(f);
    mk_put_row("mkInttR", args, 1u, mk_poly_dig(f));
  }
  mk_gen_poly(3u, f);
  args[0] = 3u;
  mk_put_row("mkNttRtR", args, 1u, mk_poly_dig(f));

  mk_gen_poly(1u, f);
  mk_gen_poly(2u, g);
  mk_ntt(f);
  mk_ntt(g);
  mk_mulntt(f, g, h);
  args[0] = 1u; args[1] = 2u;
  mk_put_row("mkMulNttR", args, 2u, mk_poly_dig(h));

  mk_gen_poly(1u, f);
  mk_gen_poly(2u, g);
  mk_schoolbook(f, g, h);
  mk_put_row("mkMulPolyR", args, 2u, mk_poly_dig(h));

  mk_gen_vec(1u, v1);
  mk_gen_vec(7u, v2);
  for (j = 0u; j < MK_K; j++) {
    mk_poly_add(v1[j], v2[j], va[j]);
    mk_poly_sub(v1[j], v2[j], vs[j]);
  }
  args[0] = 1u; args[1] = 7u;
  mk_put_row("mkVecOpR", args, 2u, wk_fn(mk_vec_dig(va), mk_vec_dig(vs)));

  /* Group 3: SampleNTT (accept + custom stream < 256 reject) and SamplePolyCBD_2. */
  mk_gen32(1u, buf);
  if (!mk_sample_ntt(buf, 0u, 0u, f))
    (*bad)++;
  args[0] = 1u; args[1] = 0u; args[2] = 0u;
  mk_put_row("mkSampNttR", args, 3u, mk_poly_dig(f));

  mk_gen32(2u, buf);
  if (!mk_sample_ntt(buf, 2u, 1u, f))
    (*bad)++;
  args[0] = 2u; args[1] = 2u; args[2] = 1u;
  mk_put_row("mkSampNttR", args, 3u, mk_poly_dig(f));

  args[0] = 0u;
  mk_put_row("mkSampStreamR", args, 1u, MK_REJECT_TAG);
  args[0] = 255u;
  mk_put_row("mkSampStreamR", args, 1u, MK_REJECT_TAG);
  for (j = 0u; j < 256u; j++)
    f[j] = (uint16_t)j;
  args[0] = 256u;
  mk_put_row("mkSampStreamR", args, 1u, mk_poly_dig(f));

  mk_gen32(1u, buf);
  mk_prf2(buf, 0u, out);
  mk_sample_cbd2(out, f);
  args[0] = 1u; args[1] = 0u;
  mk_put_row("mkPrfCbd2R", args, 2u, mk_poly_dig(f));

  mk_prf2(buf, 5u, out);
  mk_sample_cbd2(out, f);
  args[0] = 1u; args[1] = 5u;
  mk_put_row("mkPrfCbd2R", args, 2u, mk_poly_dig(f));

  /* Group 4: ByteEncode / ByteDecode (d = 1, 4, 10, 12) + mkDec12Chk. */
  mk_gen_poly(1u, f);
  for (j = 0u; j < 256u; j++)
    g[j] = f[j] & 1u;
  mk_byte_encode(1u, g, buf);
  args[0] = 1u;
  mk_put_row("mkEncDec1R", args, 1u, wk_fn(mk_bytes_dig_l(buf, 32u), mk_poly_dig(g)));

  for (j = 0u; j < 256u; j++)
    g[j] = f[j] & 15u;
  mk_byte_encode(4u, g, buf);
  mk_put_row("mkEncDec4R", args, 1u, wk_fn(mk_bytes_dig_r(buf, 128u), mk_poly_dig(g)));

  for (j = 0u; j < 256u; j++)
    g[j] = f[j] & 1023u;
  mk_byte_encode(10u, g, buf);
  mk_put_row("mkEncDec10R", args, 1u, wk_fn(mk_bytes_dig_r(buf, 320u), mk_poly_dig(g)));

  mk_byte_encode(12u, f, buf);
  mk_put_row("mkEncDec12R", args, 1u, wk_fn(mk_bytes_dig_r(buf, 384u), mk_poly_dig(f)));

  for (j = 0u; j < 256u; j++)
    f[j] = (uint16_t)j;
  args[0] = 0u;
  mk_put_row("mkDec12ModR", args, 1u, mk_poly_dig(f));

  mk_gen_vec(1u, v1);
  for (j = 0u; j < MK_K; j++) {
    unsigned t;
    for (t = 0u; t < 256u; t++)
      v1[j][t] &= 1023u;
    mk_byte_encode(10u, v1[j], buf + 320u * j);
  }
  args[0] = 1u;
  mk_put_row("mkEncDec10VR", args, 1u, wk_fn(mk_bytes_dig_r(buf, 960u), mk_vec_dig(v1)));

  mk_gen_vec(1u, v1);
  for (j = 0u; j < MK_K; j++)
    mk_byte_encode(12u, v1[j], buf + 384u * j);
  mk_put_row("mkEncDec12VR", args, 1u, wk_fn(mk_bytes_dig_r(buf, 1152u), mk_vec_dig(v1)));

  memset(f, 0, sizeof f);
  f[0] = 3328u;
  args[0] = 3328u; args[1] = 0u;
  mk_put_row("mkDec12ChkR", args, 2u, mk_poly_dig(f));
  args[0] = 3329u; args[1] = 0u;
  mk_put_row("mkDec12ChkR", args, 2u, MK_REJECT_TAG);
  args[0] = 3329u; args[1] = 255u;
  mk_put_row("mkDec12ChkR", args, 2u, MK_REJECT_TAG);
  args[0] = 4095u; args[1] = 137u;
  mk_put_row("mkDec12ChkR", args, 2u, MK_REJECT_TAG);
  args[0] = 0u;
  mk_put_row("mkDec12ChkShortR", args, 1u, MK_REJECT_TAG);

  /* Group 5: Compress_d / Decompress_d (d = 1, 4, 10) boundaries + full poly. */
  for (i = 0u; i < sizeof comp1_vals / sizeof comp1_vals[0]; i++) {
    args[0] = comp1_vals[i];
    mk_put_row("mkComp1WR", args, 1u, mk_compress(1u, (uint16_t)comp1_vals[i]));
  }
  for (i = 0u; i < sizeof decomp1_vals / sizeof decomp1_vals[0]; i++) {
    args[0] = decomp1_vals[i];
    mk_put_row("mkDecomp1WR", args, 1u, mk_decompress(1u, (uint16_t)decomp1_vals[i]));
  }
  for (i = 0u; i < sizeof comp4_vals / sizeof comp4_vals[0]; i++) {
    args[0] = comp4_vals[i];
    mk_put_row("mkComp4WR", args, 1u, mk_compress(4u, (uint16_t)comp4_vals[i]));
  }
  for (i = 0u; i < sizeof decomp4_vals / sizeof decomp4_vals[0]; i++) {
    args[0] = decomp4_vals[i];
    mk_put_row("mkDecomp4WR", args, 1u, mk_decompress(4u, (uint16_t)decomp4_vals[i]));
  }
  {
    uint16_t c1[256];
    uint16_t c4[256];
    uint16_t c10[256];
    uint16_t d1[256];
    uint16_t d4[256];
    uint16_t d10[256];
    mk_gen_poly(1u, f);
    for (j = 0u; j < 256u; j++) {
      c1[j] = mk_compress(1u, f[j]);
      c4[j] = mk_compress(4u, f[j]);
      c10[j] = mk_compress(10u, f[j]);
      d1[j] = mk_decompress(1u, c1[j]);
      d4[j] = mk_decompress(4u, c4[j]);
      d10[j] = mk_decompress(10u, c10[j]);
    }
    args[0] = 1u;
    mk_put_row("mkCompPlR", args, 1u,
               wk_fn(wk_fn(mk_poly_dig(c1), mk_poly_dig(c4)), mk_poly_dig(c10)));
    mk_put_row("mkDecompPlR", args, 1u,
               wk_fn(wk_fn(mk_poly_dig(d1), mk_poly_dig(d4)), mk_poly_dig(d10)));
  }

  /* Group 6: Official NIST ACVP FIPS 203 ML-KEM-768 KAT rows (12 rows). */
  {
    uint8_t ek[1184];
    uint8_t dk[2400];
    uint8_t c[1088];
    uint8_t k[32];
    size_t vi;
    /* 3 ML-KEM.KeyGen_internal rows (tcId=26, 27, 28). */
    for (vi = 0u; vi < 3u; vi++) {
      if (!mk_kem_keygen_internal(MK_ACVP_KEYGEN[vi].d, MK_ACVP_KEYGEN[vi].z, ek, dk) ||
          memcmp(ek, MK_ACVP_KEYGEN[vi].ek, 1184u) != 0 ||
          memcmp(dk, MK_ACVP_KEYGEN[vi].dk, 2400u) != 0)
        (*bad)++;
      args[0] = (uint32_t)vi;
      mk_put_row("mkAcvpKgR", args, 1u,
                 wk_fn(mk_bytes_dig_r(ek, 1184u), mk_bytes_dig_r(dk, 2400u)));
    }
    /* 3 ML-KEM.Encaps_internal rows (tcId=26, 27, 28). */
    for (vi = 0u; vi < 3u; vi++) {
      if (!mk_kem_encaps_internal(MK_ACVP_ENCAPS[vi].ek, MK_ACVP_ENCAPS[vi].m, k, c) ||
          memcmp(k, MK_ACVP_ENCAPS[vi].k, 32u) != 0 ||
          memcmp(c, MK_ACVP_ENCAPS[vi].c, 1088u) != 0)
        (*bad)++;
      args[0] = (uint32_t)vi;
      mk_put_row("mkAcvpEncR", args, 1u,
                 wk_fn(mk_bytes_dig_l(k, 32u), mk_bytes_dig_r(c, 1088u)));
    }
    /* 1 Sec. 7.2 Modulus-check reject row (tgId=10 tcId=136, pass=0). */
    if (MK_ACVP_EKCHK[1].pass != 0 ||
        mk_kem_encaps_internal(MK_ACVP_EKCHK[1].ek, MK_ACVP_ENCAPS[0].m, k, c) != 0)
      (*bad)++;
    args[0] = 0u;
    mk_put_row("mkAcvpEncRejR", args, 1u, MK_REJECT_TAG);
    /* 3 valid ML-KEM.Decaps_internal rows (tgId=5 tcId=86, 88, 89). */
    for (vi = 0u; vi < 3u; vi++) {
      if (MK_ACVP_DECAPS[vi].valid != 1 ||
          !mk_kem_decaps_internal(MK_ACVP_DECAPS[vi].dk, MK_ACVP_DECAPS[vi].c, k) ||
          memcmp(k, MK_ACVP_DECAPS[vi].k, 32u) != 0)
        (*bad)++;
      args[0] = (uint32_t)vi;
      mk_put_row("mkAcvpDecR", args, 1u, mk_bytes_dig_l(k, 32u));
    }
    /* 1 implicit-reject ML-KEM.Decaps_internal row (tgId=5 tcId=87, modified c). */
    if (MK_ACVP_DECAPS[3].valid != 0 ||
        !mk_kem_decaps_internal(MK_ACVP_DECAPS[3].dk, MK_ACVP_DECAPS[3].c, k) ||
        memcmp(k, MK_ACVP_DECAPS[3].k, 32u) != 0)
      (*bad)++;
    args[0] = 0u;
    mk_put_row("mkAcvpDecImpR", args, 1u, mk_bytes_dig_l(k, 32u));
    /* 1 Sec. 7.3 dk hash-check reject row (tgId=9 tcId=126, modified H). */
    if (MK_ACVP_DKCHK[1].pass != 0 ||
        mk_kem_decaps_internal(MK_ACVP_DKCHK[1].dk, MK_ACVP_DECAPS[0].c, k) != 0)
      (*bad)++;
    args[0] = 0u;
    mk_put_row("mkAcvpDecRejR", args, 1u, MK_REJECT_TAG);
  }
}

/* S14b2 U4 (Q-S14b2-3..7 (a)): independent C99 BDDMN17 base-OT reference over
   ML-KEM-768 K-PKE (FIPS 203). Emits test/crypto/wrk oracle rows. */
static void bot_rho(const uint8_t sid[32], uint8_t rho[32]) {
  uint8_t in[33];
  memcpy(in, sid, 32u);
  in[32] = 0x41u;
  mk_sha3_256(in, 33u, rho);
}

static int bot_gen_a(const uint8_t sid[32], uint16_t a_hat[MK_K][MK_K][256]) {
  uint8_t rho[32];
  unsigned i;
  unsigned j;
  bot_rho(sid, rho);
  for (i = 0u; i < MK_K; i++) {
    for (j = 0u; j < MK_K; j++)
      if (!mk_sample_ntt(rho, (uint8_t)j, (uint8_t)i, a_hat[i][j]))
        return 0;
  }
  return 1;
}

static void bot_sd_sub(const uint8_t sd[32], const uint8_t sid[32], uint8_t tag, uint8_t out[32]) {
  uint8_t in[65];
  memcpy(in, sd, 32u);
  memcpy(in + 32u, sid, 32u);
  in[64] = tag;
  mk_sha3_256(in, 65u, out);
}

static void bot_sd_expand(const uint8_t sd[32], uint32_t tag, uint32_t ix, uint8_t out[64]) {
  uint32_t key[8];
  uint32_t nonce[3] = {0u, 0u, 0u};
  uint32_t blk[16];
  unsigned i;
  for (i = 0u; i < 8u; i++)
    key[i] = mk_load_le32(sd + 4u * i);
  nonce[0] = tag;
  cc_block(key, ix, nonce, blk);
  for (i = 0u; i < 16u; i++)
    mk_store_le32(out + 4u * i, blk[i]);
}

static void bot_send_expand(const uint8_t sd[32], uint32_t j, uint32_t phase, uint8_t out[64]) {
  /* Doubling j loses its high bit in the counter. Preserve it in the nonce. */
  bot_sd_expand(sd, 0x424f5453u ^ (j & 0x80000000u), (j << 1) + phase, out);
}

static int bot_ro1(const uint8_t sid[32], uint32_t j, const uint8_t s[32],
                   uint16_t q_hat[MK_K][256]) {
  uint8_t in[69];
  uint8_t seed[32];
  unsigned i;
  memcpy(in, sid, 32u);
  mk_store_le32(in + 32u, j);
  in[36] = 0x31u;
  memcpy(in + 37u, s, 32u);
  mk_sha3_256(in, 69u, seed);
  for (i = 0u; i < MK_K; i++)
    if (!mk_sample_ntt(seed, (uint8_t)i, 0u, q_hat[i]))
      return 0;
  return 1;
}

static void bot_ro2(const uint8_t sid[32], uint32_t j, const uint8_t p[32], uint8_t out[32]) {
  uint8_t in[69];
  memcpy(in, sid, 32u);
  mk_store_le32(in + 32u, j);
  in[36] = 0x32u;
  memcpy(in + 37u, p, 32u);
  mk_sha3_256(in, 69u, out);
}

static void bot_pke_keygen_a(const uint16_t a_hat[MK_K][MK_K][256], const uint8_t sigma[32],
                             uint16_t t_hat[MK_K][256], uint16_t s_hat[MK_K][256]) {
  uint16_t e_hat[MK_K][256];
  uint8_t prf[128];
  unsigned i;
  unsigned j;
  for (i = 0u; i < MK_K; i++) {
    mk_prf2(sigma, (uint8_t)i, prf);
    mk_sample_cbd2(prf, s_hat[i]);
    mk_ntt(s_hat[i]);
    mk_prf2(sigma, (uint8_t)(MK_K + i), prf);
    mk_sample_cbd2(prf, e_hat[i]);
    mk_ntt(e_hat[i]);
  }
  for (i = 0u; i < MK_K; i++) {
    uint16_t acc[256];
    uint16_t prod[256];
    memset(acc, 0, sizeof acc);
    for (j = 0u; j < MK_K; j++) {
      mk_mulntt(a_hat[i][j], s_hat[j], prod);
      mk_poly_add(acc, prod, acc);
    }
    mk_poly_add(acc, e_hat[i], t_hat[i]);
  }
}

static void bot_encrypt_a(const uint16_t a_hat[MK_K][MK_K][256], const uint16_t t_hat[MK_K][256],
                          const uint8_t m[32], const uint8_t r[32], uint8_t ct[1088]) {
  uint16_t y_hat[MK_K][256];
  uint16_t e1[MK_K][256];
  uint16_t e2[256];
  uint16_t u[MK_K][256];
  uint16_t v[256];
  uint16_t mu[256];
  uint16_t tmp[256];
  uint8_t prf[128];
  unsigned i;
  unsigned j;
  for (i = 0u; i < MK_K; i++) {
    mk_prf2(r, (uint8_t)i, prf);
    mk_sample_cbd2(prf, y_hat[i]);
    mk_ntt(y_hat[i]);
    mk_prf2(r, (uint8_t)(MK_K + i), prf);
    mk_sample_cbd2(prf, e1[i]);
  }
  mk_prf2(r, (uint8_t)(2u * MK_K), prf);
  mk_sample_cbd2(prf, e2);
  for (i = 0u; i < MK_K; i++) {
    memset(u[i], 0, sizeof u[i]);
    for (j = 0u; j < MK_K; j++) {
      mk_mulntt(a_hat[j][i], y_hat[j], tmp);
      mk_poly_add(u[i], tmp, u[i]);
    }
    mk_intt(u[i]);
    mk_poly_add(u[i], e1[i], u[i]);
    for (j = 0u; j < 256u; j++)
      tmp[j] = mk_compress(10u, u[i][j]);
    mk_byte_encode(10u, tmp, ct + 320u * i);
  }
  mk_byte_decode(1u, m, mu);
  for (j = 0u; j < 256u; j++)
    mu[j] = mk_decompress(1u, mu[j]);
  memset(v, 0, sizeof v);
  for (j = 0u; j < MK_K; j++) {
    mk_mulntt(t_hat[j], y_hat[j], tmp);
    mk_poly_add(v, tmp, v);
  }
  mk_intt(v);
  mk_poly_add(v, e2, v);
  mk_poly_add(v, mu, v);
  for (j = 0u; j < 256u; j++)
    tmp[j] = mk_compress(4u, v[j]);
  mk_byte_encode(4u, tmp, ct + 960u);
}

static void bot_pke_dec(const uint16_t s_hat[MK_K][256], const uint8_t ct[1088], uint8_t m[32]) {
  uint16_t u[MK_K][256];
  uint16_t v[256];
  uint16_t acc[256];
  uint16_t prod[256];
  uint16_t w[256];
  unsigned i;
  unsigned j;
  for (i = 0u; i < MK_K; i++) {
    mk_byte_decode(10u, ct + 320u * i, u[i]);
    for (j = 0u; j < 256u; j++)
      u[i][j] = mk_decompress(10u, u[i][j]);
    mk_ntt(u[i]);
  }
  mk_byte_decode(4u, ct + 960u, v);
  for (j = 0u; j < 256u; j++)
    v[j] = mk_decompress(4u, v[j]);
  memset(acc, 0, sizeof acc);
  for (i = 0u; i < MK_K; i++) {
    mk_mulntt(s_hat[i], u[i], prod);
    mk_poly_add(acc, prod, acc);
  }
  mk_intt(acc);
  mk_poly_sub(v, acc, w);
  for (j = 0u; j < 256u; j++)
    w[j] = mk_compress(1u, w[j]);
  mk_byte_encode(1u, w, m);
}

static int bot_r1_one(const uint16_t a_hat[MK_K][MK_K][256], const uint8_t sd_recv[32],
                      const uint8_t sid[32], uint32_t j, uint32_t c, uint8_t out[1184]) {
  uint8_t exp[64];
  uint16_t t_hat[MK_K][256];
  uint16_t s_hat[MK_K][256];
  uint16_t q_hat[MK_K][256];
  uint16_t pk0[MK_K][256];
  unsigned i;
  bot_sd_expand(sd_recv, 0x424f5452u, j, exp);
  bot_pke_keygen_a(a_hat, exp, t_hat, s_hat);
  if (!bot_ro1(sid, j, exp + 32u, q_hat))
    return 0;
  for (i = 0u; i < MK_K; i++) {
    if (c == 0u)
      memcpy(pk0[i], t_hat[i], sizeof pk0[i]);
    else
      mk_poly_sub(q_hat[i], t_hat[i], pk0[i]);
  }
  memcpy(out, exp + 32u, 32u);
  for (i = 0u; i < MK_K; i++)
    mk_byte_encode(12u, pk0[i], out + 32u + 384u * i);
  return 1;
}

static int bot_send_one(const uint16_t a_hat[MK_K][MK_K][256], const uint8_t sd_send[32],
                        const uint8_t sid[32], uint32_t j, const uint8_t rec[1184],
                        uint8_t out[2240]) {
  uint16_t pk0[MK_K][256];
  uint16_t q_hat[MK_K][256];
  uint16_t pk1[MK_K][256];
  uint8_t ps[64];
  uint8_t rs[64];
  uint8_t ms[64];
  uint8_t pp0[32];
  uint8_t pp1[32];
  unsigned i;
  for (i = 0u; i < MK_K; i++)
    if (!mk_byte_decode12_chk(rec + 32u + 384u * i, pk0[i]))
      return 0;
  if (!bot_ro1(sid, j, rec, q_hat))
    return 0;
  for (i = 0u; i < MK_K; i++)
    mk_poly_sub(q_hat[i], pk0[i], pk1[i]);
  bot_send_expand(sd_send, j, 0u, ps);
  bot_send_expand(sd_send, j, 1u, rs);
  bot_sd_expand(sd_send, 0x424f544du, j, ms);
  bot_ro2(sid, j, ps, pp0);
  bot_ro2(sid, j, ps + 32u, pp1);
  for (i = 0u; i < 32u; i++) {
    out[i] = (uint8_t)(pp0[i] ^ ms[i]);
    out[32u + i] = (uint8_t)(pp1[i] ^ ms[32u + i]);
  }
  bot_encrypt_a(a_hat, pk0, ps, rs, out + 64u);
  bot_encrypt_a(a_hat, pk1, ps + 32u, rs + 32u, out + 64u + 1088u);
  return 1;
}

static void bot_r2_one(const uint8_t sd_recv[32], const uint8_t sid[32], uint32_t j, uint32_t c,
                       const uint8_t rec[2240], uint8_t msg[32]) {
  uint8_t exp[64];
  uint8_t prf[128];
  uint16_t s_hat[MK_K][256];
  uint8_t p[32];
  uint8_t pp[32];
  const uint8_t *mp = (c == 0u) ? rec : (rec + 32u);
  const uint8_t *ct = (c == 0u) ? (rec + 64u) : (rec + 64u + 1088u);
  unsigned i;
  bot_sd_expand(sd_recv, 0x424f5452u, j, exp);
  for (i = 0u; i < MK_K; i++) {
    mk_prf2(exp, (uint8_t)i, prf);
    mk_sample_cbd2(prf, s_hat[i]);
    mk_ntt(s_hat[i]);
  }
  bot_pke_dec(s_hat, ct, p);
  bot_ro2(sid, j, p, pp);
  for (i = 0u; i < 32u; i++)
    msg[i] = (uint8_t)(mp[i] ^ pp[i]);
}

static void bot_self_checks(unsigned *bad) {
  static const uint32_t INDEX_CASES[] = {0u, 1u, 0x80000000u, 0xffffffffu};
  uint8_t sid0[32];
  uint8_t sid1[32];
  uint8_t sd_rm[32];
  uint8_t sd_sm[32];
  uint8_t sd_r[32];
  uint8_t sd_s[32];
  uint8_t p[32];
  uint8_t o0[32];
  uint8_t o1[32];
  uint8_t o2[32];
  uint16_t a_hat[MK_K][MK_K][256];
  uint8_t r1[1184];
  uint8_t s_out[2240];
  uint8_t got[32];
  uint8_t ms[64];
  uint8_t low[64];
  uint8_t high[64];
  uint8_t next[64];
  size_t ix;
  unsigned phase;
  uint32_t j;
  uint32_t c;
  uint32_t w;
  mk_gen32(1u, sid0);
  mk_gen32(2u, sid1);
  mk_gen32(10u, sd_rm);
  mk_gen32(20u, sd_sm);
  mk_gen32(30u, p);
  bot_ro2(sid0, 0u, p, o0);
  bot_ro2(sid0, 1u, p, o1);
  bot_ro2(sid1, 0u, p, o2);
  if (memcmp(o0, o1, 32u) == 0 || memcmp(o0, o2, 32u) == 0)
    (*bad)++;
  if (!bot_gen_a(sid0, a_hat)) {
    (*bad)++;
    return;
  }
  bot_sd_sub(sd_rm, sid0, 0x52u, sd_r);
  bot_sd_sub(sd_sm, sid0, 0x53u, sd_s);
  for (phase = 0u; phase < 2u; phase++) {
    bot_send_expand(sd_s, 0u, phase, low);
    bot_send_expand(sd_s, 0x80000000u, phase, high);
    bot_send_expand(sd_s, 1u, phase, next);
    if (memcmp(low, high, sizeof low) == 0 || memcmp(low, next, sizeof low) == 0)
      (*bad)++;
  }
  for (ix = 0u; ix < sizeof INDEX_CASES / sizeof INDEX_CASES[0]; ix++) {
    j = INDEX_CASES[ix];
    bot_sd_expand(sd_s, 0x424f544du, j, ms);
    if (memcmp(ms, ms + 32u, 32u) == 0)
      (*bad)++;
    for (c = 0u; c < 2u; c++) {
      if (!bot_r1_one(a_hat, sd_r, sid0, j, c, r1) ||
          !bot_send_one(a_hat, sd_s, sid0, j, r1, s_out)) {
        (*bad)++;
        continue;
      }
      bot_r2_one(sd_r, sid0, j, c, s_out, got);
      if (memcmp(got, c == 0u ? ms : (ms + 32u), 32u) != 0)
        (*bad)++;
    }
  }
  if (!bot_r1_one(a_hat, sd_r, sid0, 0u, 0u, r1)) {
    (*bad)++;
    return;
  }
  w = mk_load_le32(r1 + 32u);
  w = (w & 0xfffff000u) | 3329u;
  mk_store_le32(r1 + 32u, w);
  if (bot_send_one(a_hat, sd_s, sid0, 0u, r1, s_out) != 0)
    (*bad)++;
}

static void bot_rows(unsigned *bad) {
  static const uint32_t RO1_CASES[3][3] = {{1u, 0u, 10u}, {1u, 1u, 10u}, {2u, 0u, 10u}};
  static const uint32_t RO2_CASES[3][3] = {{1u, 0u, 20u}, {1u, 1u, 20u}, {2u, 0u, 20u}};
  static const uint32_t R1_CASES[3][4] = {
      {10u, 1u, 0u, 0u}, {10u, 1u, 0u, 1u}, {10u, 1u, 1u, 0u}};
  static const uint32_t SEND_CASES[5][5] = {
      {10u, 20u, 1u, 0u, 0u}, {10u, 20u, 1u, 0u, 1u}, {10u, 20u, 1u, 1u, 1u},
      {10u, 20u, 1u, 0x80000000u, 0u}, {10u, 20u, 1u, 0xffffffffu, 1u}};
  static const uint32_t R2_CASES[6][5] = {
      {10u, 20u, 1u, 0u, 0u}, {10u, 20u, 1u, 0u, 1u},
      {10u, 20u, 1u, 1u, 0u}, {10u, 20u, 1u, 1u, 1u},
      {10u, 20u, 1u, 0x80000000u, 0u}, {10u, 20u, 1u, 0xffffffffu, 1u}};
  uint32_t args[5];
  uint8_t sid[32];
  uint8_t sd_rm[32];
  uint8_t sd_sm[32];
  uint8_t sd_r[32];
  uint8_t sd_s[32];
  uint8_t x32[32];
  uint8_t out32[32];
  uint16_t a_hat[MK_K][MK_K][256];
  uint16_t q_hat[MK_K][256];
  uint16_t poly[256];
  uint16_t dec[256];
  uint8_t enc[384];
  uint8_t r1[1184];
  uint8_t s_out[2240];
  uint8_t ms[64];
  uint8_t got[32];
  uint32_t w;
  size_t k;
  bot_self_checks(bad);
  /* Sender PRG values cover both phases and the index bit lost by doubling. */
  for (k = 0u; k < 4u; k++) {
    uint8_t coins[64];
    args[0] = 20u;
    args[1] = (k & 2u) != 0u ? 0x80000000u : 0u;
    args[2] = (uint32_t)(k & 1u);
    mk_gen32(args[0], sd_sm);
    bot_send_expand(sd_sm, args[1], args[2], coins);
    wk_put_row("botPrgD", args, 3u, mk_bytes_dig_l(coins, 32u));
  }
  /* 2 rho derivation rows */
  for (k = 0u; k < 2u; k++) {
    args[0] = (uint32_t)(k + 1u);
    mk_gen32(args[0], sid);
    bot_rho(sid, out32);
    wk_put_row("botRhoD", args, 1u, mk_bytes_dig_l(out32, 32u));
  }
  /* 3 F_RO1 rows (j=0 vs j=1, distinct sid) */
  for (k = 0u; k < 3u; k++) {
    memcpy(args, RO1_CASES[k], 3u * sizeof args[0]);
    mk_gen32(args[0], sid);
    mk_gen32(args[2], x32);
    if (!bot_ro1(sid, args[1], x32, q_hat))
      (*bad)++;
    wk_put_row("botRo1D", args, 3u, mk_vec_dig(q_hat));
  }
  /* 3 F_RO2 rows (j=0 vs j=1 kills o2, distinct sid) */
  for (k = 0u; k < 3u; k++) {
    memcpy(args, RO2_CASES[k], 3u * sizeof args[0]);
    mk_gen32(args[0], sid);
    mk_gen32(args[2], x32);
    bot_ro2(sid, args[1], x32, out32);
    wk_put_row("botRo2D", args, 3u, mk_bytes_dig_l(out32, 32u));
  }
  /* 2 mkDec12Chk accept + reject at coeff 3329 rows */
  mk_gen_poly(5u, poly);
  mk_byte_encode(12u, poly, enc);
  args[0] = 5u;
  args[1] = 0u;
  if (!mk_byte_decode12_chk(enc, dec))
    (*bad)++;
  wk_put_row("botDec12ChkD", args, 2u, mk_poly_dig(dec));
  w = mk_load_le32(enc);
  w = (w & 0xfffff000u) | 3329u;
  mk_store_le32(enc, w);
  args[1] = 3329u;
  if (mk_byte_decode12_chk(enc, dec) != 0)
    (*bad)++;
  wk_put_row("botDec12ChkD", args, 2u, MK_REJECT_TAG);
  /* 1 mkBotSendOne Sec. 7.2 coeff 3329 reject row (kills o1) */
  args[0] = 10u;
  args[1] = 20u;
  args[2] = 1u;
  args[3] = 0u;
  mk_gen32(args[0], sd_rm);
  mk_gen32(args[1], sd_sm);
  mk_gen32(args[2], sid);
  if (!bot_gen_a(sid, a_hat))
    (*bad)++;
  bot_sd_sub(sd_rm, sid, 0x52u, sd_r);
  bot_sd_sub(sd_sm, sid, 0x53u, sd_s);
  if (!bot_r1_one(a_hat, sd_r, sid, args[3], 0u, r1))
    (*bad)++;
  w = mk_load_le32(r1 + 32u);
  w = (w & 0xfffff000u) | 3329u;
  mk_store_le32(r1 + 32u, w);
  if (bot_send_one(a_hat, sd_s, sid, args[3], r1, s_out) != 0)
    (*bad)++;
  wk_put_row("botSendRejD", args, 4u, MK_REJECT_TAG);
  /* 3 single-OT R1 digest rows (c=0, c=1, j0=1) */
  for (k = 0u; k < 3u; k++) {
    memcpy(args, R1_CASES[k], 4u * sizeof args[0]);
    mk_gen32(args[0], sd_rm);
    mk_gen32(args[1], sid);
    if (!bot_gen_a(sid, a_hat))
      (*bad)++;
    bot_sd_sub(sd_rm, sid, 0x52u, sd_r);
    if (!bot_r1_one(a_hat, sd_r, sid, args[2], args[3], r1))
      (*bad)++;
    wk_put_row("botR1D", args, 4u, mk_bytes_dig_r(r1, 1184u));
  }
  /* 5 single-OT Send digest rows, including the full Word index range. */
  for (k = 0u; k < sizeof SEND_CASES / sizeof SEND_CASES[0]; k++) {
    memcpy(args, SEND_CASES[k], 5u * sizeof args[0]);
    mk_gen32(args[0], sd_rm);
    mk_gen32(args[1], sd_sm);
    mk_gen32(args[2], sid);
    if (!bot_gen_a(sid, a_hat))
      (*bad)++;
    bot_sd_sub(sd_rm, sid, 0x52u, sd_r);
    bot_sd_sub(sd_sm, sid, 0x53u, sd_s);
    if (!bot_r1_one(a_hat, sd_r, sid, args[3], args[4], r1) ||
        !bot_send_one(a_hat, sd_s, sid, args[3], r1, s_out))
      (*bad)++;
    wk_put_row("botSendD", args, 5u, mk_bytes_dig_r(s_out, 2240u));
  }
  /* 6 full 1-OT round-trip recovery rows, including high-bit indices. */
  for (k = 0u; k < sizeof R2_CASES / sizeof R2_CASES[0]; k++) {
    memcpy(args, R2_CASES[k], 5u * sizeof args[0]);
    mk_gen32(args[0], sd_rm);
    mk_gen32(args[1], sd_sm);
    mk_gen32(args[2], sid);
    if (!bot_gen_a(sid, a_hat))
      (*bad)++;
    bot_sd_sub(sd_rm, sid, 0x52u, sd_r);
    bot_sd_sub(sd_sm, sid, 0x53u, sd_s);
    if (!bot_r1_one(a_hat, sd_r, sid, args[3], args[4], r1) ||
        !bot_send_one(a_hat, sd_s, sid, args[3], r1, s_out))
      (*bad)++;
    bot_r2_one(sd_r, sid, args[3], args[4], s_out, got);
    bot_sd_expand(sd_s, 0x424f544du, args[3], ms);
    if (memcmp(got, args[4] == 0u ? ms : (ms + 32u), 32u) != 0)
      (*bad)++;
    wk_put_row("botR2D", args, 5u, mk_bytes_dig_l(args[4] == 0u ? ms : (ms + 32u), 32u));
  }
}

/* S14b3 U2 (D-5): independent C99 OOS17 binary COT, wkCotInit, wkTnRand, and
   tag/D-7 pair-separation reference. */
static uint32_t cot_words_dig_r(const uint32_t *w, size_t n) {
  uint32_t d = 0x811c9dc5u;
  size_t i;
  for (i = n; i > 0u; i--)
    d = wk_fn(d, w[i - 1u]);
  return d;
}

static void cot_gen_seed(uint32_t s, uint32_t out[8]) {
  uint32_t k;
  for (k = 0u; k < 8u; k++)
    out[k] = (s + k) * 0x9e3779b1u;
}

static void cot_expand_w(const uint32_t key[8], uint32_t tag, uint32_t ix, uint32_t out[16]) {
  uint32_t nonce[3] = {0u, 0u, 0u};
  nonce[0] = tag;
  cc_block(key, ix, nonce, out);
}

static void cot_rdel(const uint32_t sd[8], uint32_t r[4]) {
  uint32_t blk[16];
  cot_expand_w(sd, 0x5244454cu, 0u, blk);
  memcpy(r, blk, 4u * sizeof(uint32_t));
}

static void cot_sd_send(const uint32_t sd[8], const uint32_t sid[8], uint32_t out[8]) {
  uint8_t sd_b[32], sid_b[32], sub_b[32];
  uint32_t i;
  for (i = 0u; i < 8u; i++) {
    mk_store_le32(sd_b + 4u * i, sd[i]);
    mk_store_le32(sid_b + 4u * i, sid[i]);
  }
  bot_sd_sub(sd_b, sid_b, 0x53u, sub_b);
  for (i = 0u; i < 8u; i++)
    out[i] = mk_load_le32(sub_b + 4u * i);
}

static void cot_gen_w512(uint32_t wseed, uint32_t s, uint32_t w[16]) {
  uint32_t i;
  for (i = 0u; i < 16u; i++)
    w[i] = (wseed + i) * 0x9e3779b1u;
  if (s == 40u) {
    w[14] &= 0x00ffffffu;
    w[15] = 0u;
  } else {
    w[12] = 0u;
    w[13] = 0u;
    w[14] = 0u;
    w[15] = 0u;
  }
}

static void cot_init_ref(const uint32_t sd[8], uint32_t out[132]) {
  uint32_t r[4];
  uint32_t k;
  cot_rdel(sd, r);
  for (k = 0u; k < 128u; k++)
    out[k] = (r[k >> 5] >> (k & 31u)) & 1u;
  for (k = 0u; k < 4u; k++)
    out[128u + k] = r[k];
}

static void cot_tnrand_ref(const uint32_t sd[8], uint32_t purp, uint32_t k0,
                           uint32_t cnt, uint32_t *out) {
  uint32_t nb = cnt >> 9;
  uint32_t b;
  for (b = 0u; b < nb; b++)
    cot_expand_w(sd, 0x54520000u | purp, (k0 >> 9) + b, out + 16u * b);
}

/* Independent C99 OOS17 L=512 reference (1 block per column). */
static void cot_r1_512(const uint32_t sd_r[8], const uint32_t sid[8],
                       uint32_t n, uint32_t me, uint32_t peer, uint32_t bt,
                       uint32_t s, const uint32_t w_in[16],
                       uint32_t u_out[2048], uint32_t t_out[2048],
                       uint32_t w_full[16], uint32_t segs_out[4119]) {
  uint32_t pc = me * n + peer;
  uint32_t j0 = pc << 7;
  uint32_t mr[16], sd_s[8], t0_col[128][16];
  uint32_t col, i, g, q, c, r;
  cot_expand_w(sd_r, 0x4d520000u | (pc << 8), bt, mr);
  memcpy(w_full, w_in, 16u * sizeof(uint32_t));
  if (s == 40u) {
    w_full[14] |= (mr[0] & 0xffu) << 24;
    w_full[15] = (mr[0] >> 8) | ((mr[1] & 0xffu) << 24);
  } else {
    w_full[12] = mr[0];
    w_full[13] = mr[1];
    w_full[14] = mr[2];
    w_full[15] = mr[3];
  }
  cot_sd_send(sd_r, sid, sd_s);
  for (col = 0u; col < 128u; col++) {
    uint32_t ms[16], c0[16], c1[16];
    cot_expand_w(sd_s, 0x424f544du, j0 + col, ms);
    cot_expand_w(ms, 0x4f4f5343u, bt, c0);
    cot_expand_w(ms + 8u, 0x4f4f5343u, bt, c1);
    for (i = 0u; i < 16u; i++) {
      t0_col[col][i] = c0[i];
      u_out[col * 16u + i] = c0[i] ^ c1[i] ^ w_full[i];
    }
  }
  for (g = 0u; g < 16u; g++) {
    for (q = 0u; q < 4u; q++) {
      uint32_t mat_in[32], mat_out[32];
      for (c = 0u; c < 32u; c++)
        mat_in[c] = t0_col[32u * q + c][g];
      wk_transpose(mat_in, mat_out);
      for (r = 0u; r < 32u; r++)
        t_out[4u * (32u * g + r) + q] = mat_out[r];
    }
  }
  segs_out[0] = 2u;
  segs_out[1] = peer;
  segs_out[2] = 1u;
  segs_out[3] = 2048u;
  segs_out[4] = 0xfffffffeu;
  segs_out[5] = 2u;
  segs_out[6] = 2064u;
  memcpy(segs_out + 7u, u_out, 2048u * sizeof(uint32_t));
  memcpy(segs_out + 2055u, t_out, 2048u * sizeof(uint32_t));
  memcpy(segs_out + 4103u, w_full, 16u * sizeof(uint32_t));
}

static void cot_s1_512(const uint32_t sd_s_party[8], const uint32_t m_in[128][8],
                       uint32_t n, uint32_t me, uint32_t peer, uint32_t bt,
                       const uint32_t u_in[2048], uint32_t chs_out[8],
                       uint32_t q_out[2048], uint32_t segs_out[2063]) {
  uint32_t pc = peer * n + me;
  uint32_t r_me[4], ch_blk[16], q_col[128][16];
  uint32_t col, i, g, q, c, r;
  cot_rdel(sd_s_party, r_me);
  cot_expand_w(sd_s_party, 0x4f4b0000u | (pc << 8), bt, ch_blk);
  memcpy(chs_out, ch_blk, 8u * sizeof(uint32_t));
  for (col = 0u; col < 128u; col++) {
    uint32_t b_col = (r_me[col >> 5] >> (col & 31u)) & 1u;
    uint32_t mask = 0u - b_col;
    uint32_t t[16];
    cot_expand_w(m_in[col], 0x4f4f5343u, bt, t);
    for (i = 0u; i < 16u; i++)
      q_col[col][i] = (mask & u_in[col * 16u + i]) ^ t[i];
  }
  for (g = 0u; g < 16u; g++) {
    for (q = 0u; q < 4u; q++) {
      uint32_t mat_in[32], mat_out[32];
      for (c = 0u; c < 32u; c++)
        mat_in[c] = q_col[32u * q + c][g];
      wk_transpose(mat_in, mat_out);
      for (r = 0u; r < 32u; r++)
        q_out[4u * (32u * g + r) + q] = mat_out[r];
    }
  }
  segs_out[0] = 2u;
  segs_out[1] = peer;
  segs_out[2] = 3u;
  segs_out[3] = 8u;
  segs_out[4] = 0xfffffffeu;
  segs_out[5] = 4u;
  segs_out[6] = 2048u;
  memcpy(segs_out + 7u, chs_out, 8u * sizeof(uint32_t));
  memcpy(segs_out + 15u, q_out, 2048u * sizeof(uint32_t));
}

static void cot_r2_512(uint32_t peer, uint32_t s, const uint32_t chs[8],
                       const uint32_t t_rows[2048], const uint32_t w_full[16],
                       uint32_t *ck_out, uint32_t *segs_out) {
  uint32_t m = 512u - s;
  uint32_t l, i, q;
  for (l = 0u; l < s; l++) {
    uint32_t x[16];
    uint32_t acc[4] = {0u, 0u, 0u, 0u};
    uint32_t aw = 0u;
    cot_expand_w(chs, 0x4f4b5856u, l, x);
    for (i = 0u; i < m; i++) {
      if ((x[i >> 5] >> (i & 31u)) & 1u) {
        for (q = 0u; q < 4u; q++)
          acc[q] ^= t_rows[4u * i + q];
        aw ^= (w_full[i >> 5] >> (i & 31u)) & 1u;
      }
    }
    for (q = 0u; q < 4u; q++)
      acc[q] ^= t_rows[4u * (m + l) + q];
    aw ^= (w_full[(m + l) >> 5] >> ((m + l) & 31u)) & 1u;
    for (q = 0u; q < 4u; q++)
      ck_out[5u * l + q] = acc[q];
    ck_out[5u * l + 4u] = aw;
  }
  segs_out[0] = 1u;
  segs_out[1] = peer;
  segs_out[2] = 5u;
  segs_out[3] = 5u * s;
  memcpy(segs_out + 4u, ck_out, (5u * s) * sizeof(uint32_t));
}

static int cot_s2_512(const uint32_t sd_s_party[8], uint32_t s,
                      const uint32_t chs[8], const uint32_t q_rows[2048],
                      const uint32_t *ck) {
  uint32_t m = 512u - s;
  uint32_t r_me[4];
  uint32_t l, i, q;
  cot_rdel(sd_s_party, r_me);
  for (l = 0u; l < s; l++) {
    uint32_t x[16];
    uint32_t acc[4] = {0u, 0u, 0u, 0u};
    uint32_t wl = ck[5u * l + 4u];
    uint32_t mask;
    if (wl >= 2u)
      return 0;
    mask = 0u - wl;
    cot_expand_w(chs, 0x4f4b5856u, l, x);
    for (i = 0u; i < m; i++) {
      if ((x[i >> 5] >> (i & 31u)) & 1u) {
        for (q = 0u; q < 4u; q++)
          acc[q] ^= q_rows[4u * i + q];
      }
    }
    for (q = 0u; q < 4u; q++)
      acc[q] ^= q_rows[4u * (m + l) + q];
    for (q = 0u; q < 4u; q++) {
      if ((ck[5u * l + q] ^ acc[q]) != (mask & r_me[q]))
        return 0;
    }
  }
  return 1;
}

static void cot_make_m128(const uint32_t sd_r[8], const uint32_t sd_s_party[8],
                          const uint32_t sid[8], uint32_t n, uint32_t a,
                          uint32_t b, uint32_t m_out[128][8]) {
  uint32_t pc = a * n + b;
  uint32_t j0 = pc << 7;
  uint32_t sd_s[8], r_b[4];
  uint32_t col;
  cot_sd_send(sd_r, sid, sd_s);
  cot_rdel(sd_s_party, r_b);
  for (col = 0u; col < 128u; col++) {
    uint32_t ms[16];
    uint32_t bit = (r_b[col >> 5] >> (col & 31u)) & 1u;
    cot_expand_w(sd_s, 0x424f544du, j0 + col, ms);
    memcpy(m_out[col], bit ? (ms + 8u) : ms, 8u * sizeof(uint32_t));
  }
}

static void cot_self_checks(unsigned *bad) {
  static const uint32_t TAGS[10] = {
    0x5244454cu, /* RDEL */
    0x4f4f5343u, /* OOSC */
    0x4f4b0100u, /* OK | pc=1 */
    0x4f4b5856u, /* OKXV */
    0x4d520100u, /* MR | pc=1 */
    0x54520001u, /* TR | purpose=1 */
    0x434d0000u, /* CM */
    0x43480001u, /* CH | kind=1 */
    0x46524e44u, /* FRND */
    0x48540001u  /* HT | pc=1 */
  };
  uint32_t sd0[8], sd1[8], sid[8], blks[10][16];
  uint8_t seen_j[2048];
  uint32_t i, k, a, b, s_idx;
  cot_gen_seed(10u, sd0);
  cot_gen_seed(20u, sd1);
  cot_gen_seed(1u, sid);
  /* Tag distinctness: numerically and under ChaCha20 on same (sd, ix). */
  for (i = 0u; i < 10u; i++) {
    cot_expand_w(sd0, TAGS[i], 0u, blks[i]);
    for (k = 0u; k < i; k++) {
      if (TAGS[i] == TAGS[k] || memcmp(blks[i], blks[k], sizeof blks[i]) == 0)
        (*bad)++;
    }
  }
  /* D-7 j-range disjointness across all 12 directed pairs at n = 4. */
  memset(seen_j, 0, sizeof seen_j);
  for (a = 0u; a < 4u; a++) {
    for (b = 0u; b < 4u; b++) {
      uint32_t pc, j0, col;
      if (a == b)
        continue;
      pc = a * 4u + b;
      j0 = pc << 7;
      for (col = 0u; col < 128u; col++) {
        uint32_t j = j0 + col;
        if (j >= 2048u || seen_j[j] != 0u)
          (*bad)++;
        else
          seen_j[j] = 1u;
      }
    }
  }
  /* Full OOS17 L=512 self-check for s=40 and s=128 (correlation + fault reject + pair sep). */
  for (s_idx = 0u; s_idx < 2u; s_idx++) {
    uint32_t s = s_idx == 0u ? 40u : 128u;
    uint32_t w_in[16], w_full[16], u1[2048], t1[2048], seg_r1[4119];
    uint32_t u2[2048], t2[2048], w_full2[16], seg_r1_b[4119];
    uint32_t m_in[128][8], chs[8], q1[2048], seg_s1[2063];
    uint32_t ck[640], seg_r2[644], r_b[4];
    uint32_t row_i, q;
    cot_gen_w512(7u, s, w_in);
    cot_r1_512(sd0, sid, 3u, 0u, 1u, 0u, s, w_in, u1, t1, w_full, seg_r1);
    cot_r1_512(sd0, sid, 3u, 0u, 2u, 0u, s, w_in, u2, t2, w_full2, seg_r1_b);
    if (memcmp(u1, u2, sizeof u1) == 0)
      (*bad)++;
    cot_make_m128(sd0, sd1, sid, 3u, 0u, 1u, m_in);
    cot_s1_512(sd1, m_in, 3u, 1u, 0u, 0u, u1, chs, q1, seg_s1);
    cot_rdel(sd1, r_b);
    for (row_i = 0u; row_i < 512u; row_i++) {
      uint32_t wi = (w_full[row_i >> 5] >> (row_i & 31u)) & 1u;
      uint32_t mask = 0u - wi;
      for (q = 0u; q < 4u; q++) {
        if (q1[4u * row_i + q] != (t1[4u * row_i + q] ^ (mask & r_b[q])))
          (*bad)++;
      }
    }
    cot_r2_512(1u, s, chs, t1, w_full, ck, seg_r2);
    if (!cot_s2_512(sd1, s, chs, q1, ck))
      (*bad)++;
    /* Flip 1 bit in t^(0) -> must reject. */
    ck[0] ^= 1u;
    if (cot_s2_512(sd1, s, chs, q1, ck))
      (*bad)++;
    ck[0] ^= 1u;
    /* Flip 1 bit in w^(0) -> must reject. */
    ck[4] ^= 1u;
    if (cot_s2_512(sd1, s, chs, q1, ck))
      (*bad)++;
    ck[4] ^= 1u;
    /* Flip 1 bit in u in a column where b_col == 1 -> S1 + S2 must reject. */
    {
      uint32_t fcol = 0u;
      while (fcol < 128u && (((r_b[fcol >> 5] >> (fcol & 31u)) & 1u) == 0u))
        fcol++;
      if (fcol == 128u) {
        (*bad)++;
      } else {
        uint32_t m_row = 512u - s;
        u1[fcol * 16u + (m_row >> 5)] ^= (1u << (m_row & 31u));
        cot_s1_512(sd1, m_in, 3u, 1u, 0u, 0u, u1, chs, q1, seg_s1);
        cot_r2_512(1u, s, chs, t1, w_full, ck, seg_r2);
        if (cot_s2_512(sd1, s, chs, q1, ck))
          (*bad)++;
      }
    }
  }
}

static void cot_rows(unsigned *bad) {
  static const uint32_t TAG_CASES[10][3] = {
    {10u, 0x5244454cu, 0u},
    {10u, 0x4f4f5343u, 0u},
    {10u, 0x4f4b0100u, 0u},
    {10u, 0x4f4b5856u, 0u},
    {10u, 0x4d520100u, 0u},
    {10u, 0x54520001u, 0u},
    {10u, 0x434d0000u, 0u},
    {10u, 0x43480001u, 0u},
    {10u, 0x46524e44u, 0u},
    {10u, 0x48540001u, 0u}
  };
  static const uint32_t INIT_CASES[3][3] = {
    {10u, 2u, 0u},
    {20u, 3u, 1u},
    {30u, 4u, 3u}
  };
  static const uint32_t RAND_CASES[3][4] = {
    {10u, 1u, 0u, 512u},
    {20u, 2u, 512u, 1024u},
    {30u, 3u, 4096u, 512u}
  };
  static const uint32_t R1_CASES[4][8] = {
    {10u, 1u, 3u, 0u, 1u, 0u, 40u, 7u},
    {10u, 1u, 3u, 0u, 2u, 0u, 40u, 7u},
    {20u, 2u, 3u, 1u, 2u, 3u, 128u, 13u},
    {30u, 3u, 4u, 3u, 0u, 1u, 40u, 29u}
  };
  static const uint32_t BATCH_CASES[2][9] = {
    {10u, 20u, 1u, 3u, 0u, 1u, 0u, 40u, 7u},
    {20u, 30u, 2u, 3u, 1u, 2u, 3u, 128u, 13u}
  };
  uint32_t k;
  cot_self_checks(bad);
  /* 10 tag distinctness rows. */
  for (k = 0u; k < 10u; k++) {
    uint32_t sd[8], blk[16];
    cot_gen_seed(TAG_CASES[k][0], sd);
    cot_expand_w(sd, TAG_CASES[k][1], TAG_CASES[k][2], blk);
    wk_put_row("cotTagD", TAG_CASES[k], 3u, cot_words_dig_r(blk, 16u));
  }
  /* 3 wkCotInit accept rows + 1 reject row. */
  for (k = 0u; k < 3u; k++) {
    uint32_t sd[8], out[132];
    cot_gen_seed(INIT_CASES[k][0], sd);
    cot_init_ref(sd, out);
    wk_put_row("cotInitD", INIT_CASES[k], 3u, cot_words_dig_r(out, 132u));
  }
  {
    uint32_t bad_init[3] = {10u, 3u, 3u};
    wk_put_row("cotInitD", bad_init, 3u, 0xdeadbeefu);
  }
  /* 3 wkTnRand accept rows + 1 reject row. */
  for (k = 0u; k < 3u; k++) {
    uint32_t sd[8], out[32];
    uint32_t nw = RAND_CASES[k][3] >> 5;
    cot_gen_seed(RAND_CASES[k][0], sd);
    cot_tnrand_ref(sd, RAND_CASES[k][1], RAND_CASES[k][2], RAND_CASES[k][3], out);
    wk_put_row("cotTnRandD", RAND_CASES[k], 4u, cot_words_dig_r(out, nw));
  }
  {
    uint32_t bad_rand[4] = {10u, 1u, 32u, 512u};
    wk_put_row("cotTnRandD", bad_rand, 4u, 0xdeadbeefu);
  }
  /* 4 wkCotR1 accept rows (incl. pair separation 0->1 vs 0->2) + 2 mask-bit reject rows. */
  for (k = 0u; k < 4u; k++) {
    uint32_t sd_r[8], sid[8], w_in[16], w_full[16], u[2048], t[2048], segs[4119];
    cot_gen_seed(R1_CASES[k][0], sd_r);
    cot_gen_seed(R1_CASES[k][1], sid);
    cot_gen_w512(R1_CASES[k][7], R1_CASES[k][6], w_in);
    cot_r1_512(sd_r, sid, R1_CASES[k][2], R1_CASES[k][3], R1_CASES[k][4],
               R1_CASES[k][5], R1_CASES[k][6], w_in, u, t, w_full, segs);
    wk_put_row("cotR1D", R1_CASES[k], 8u, cot_words_dig_r(segs, 4119u));
  }
  {
    uint32_t bad40[8] = {10u, 1u, 3u, 0u, 1u, 0u, 40u, 7u};
    uint32_t bad128[8] = {20u, 2u, 3u, 1u, 2u, 3u, 128u, 13u};
    wk_put_row("cotR1MaskRejD", bad40, 8u, 0xdeadbeefu);
    wk_put_row("cotR1MaskRejD", bad128, 8u, 0xdeadbeefu);
  }
  /* 2 full OOS17 batches (s=40 and s=128): S1, R2, S2 accept, S2 bad-CK reject. */
  for (k = 0u; k < 2u; k++) {
    uint32_t sd_r[8], sd_s[8], sid[8], w_in[16], w_full[16];
    uint32_t u[2048], t[2048], seg_r1[4119];
    uint32_t m_in[128][8], chs[8], q[2048], seg_s1[2063];
    uint32_t ck[640], seg_r2[644];
    uint32_t n = BATCH_CASES[k][3], a = BATCH_CASES[k][4], b = BATCH_CASES[k][5];
    uint32_t bt = BATCH_CASES[k][6], s = BATCH_CASES[k][7], ws = BATCH_CASES[k][8];
    uint32_t m_val = 512u - s;
    cot_gen_seed(BATCH_CASES[k][0], sd_r);
    cot_gen_seed(BATCH_CASES[k][1], sd_s);
    cot_gen_seed(BATCH_CASES[k][2], sid);
    cot_gen_w512(ws, s, w_in);
    cot_r1_512(sd_r, sid, n, a, b, bt, s, w_in, u, t, w_full, seg_r1);
    cot_make_m128(sd_r, sd_s, sid, n, a, b, m_in);
    cot_s1_512(sd_s, m_in, n, b, a, bt, u, chs, q, seg_s1);
    cot_r2_512(b, s, chs, t, w_full, ck, seg_r2);
    if (!cot_s2_512(sd_s, s, chs, q, ck))
      (*bad)++;
    wk_put_row("cotS1D", BATCH_CASES[k], 9u, cot_words_dig_r(seg_s1, 2063u));
    wk_put_row("cotR2D", BATCH_CASES[k], 9u, cot_words_dig_r(seg_r2, 4u + 5u * s));
    wk_put_row("cotS2D", BATCH_CASES[k], 9u, cot_words_dig_r(&m_val, 1u));
    wk_put_row("cotS2RejD", BATCH_CASES[k], 9u, 0xdeadbeefu);
  }
}

/* S14b3 U3 (D-5): independent C99 references for F_Commit/Open and F_Rand. */
static void tn_kc_words(const uint32_t *w, size_t nw, uint32_t out[8]) {
  uint8_t msg[512];
  unsigned char d[32];
  size_t i;
  for (i = 0u; i < nw; i++)
    mk_store_le32(msg + 4u * i, w[i]);
  keccak256(msg, 4u * nw, d);
  for (i = 0u; i < 8u; i++)
    out[i] = mk_load_le32(d + 4u * i);
}

static void tn_commit_ref(const uint32_t sd[8], uint32_t me, uint32_t ctr,
                          const uint32_t *v, uint32_t k, uint32_t *out) {
  uint32_t blk[16], msg[73], c[8], i;
  cot_expand_w(sd, 0x434d0000u, ctr, blk);
  for (i = 0u; i < k; i++)
    msg[i] = v[i];
  msg[k] = me;
  for (i = 0u; i < 8u; i++)
    msg[k + 1u + i] = blk[i];
  tn_kc_words(msg, (size_t)k + 9u, c);
  out[0] = 2u;
  out[1] = 0xffffffffu;
  out[2] = 6u;
  out[3] = 8u;
  out[4] = 0xfffffffeu;
  out[5] = 7u;
  out[6] = k + 8u;
  for (i = 0u; i < 8u; i++)
    out[7u + i] = c[i];
  for (i = 0u; i < k; i++)
    out[15u + i] = v[i];
  for (i = 0u; i < 8u; i++)
    out[15u + k + i] = blk[i];
}

static void tn_rows(unsigned *bad) {
  static const uint32_t KC_NWS[7] = {1u, 33u, 34u, 35u, 64u, 68u, 73u};
  static const uint32_t CM_CASES[5][6] = {
    {10u, 3u, 0u, 0u, 1u, 0x100u},
    {11u, 3u, 1u, 1u, 25u, 0x200u},
    {12u, 3u, 2u, 2u, 26u, 0x300u},
    {13u, 4u, 3u, 5u, 56u, 0x400u},
    {14u, 2u, 1u, 9u, 64u, 0x500u}
  };
  static const uint32_t OPEN_CASES[5][7] = {
    {10u, 3u, 0u, 0u, 1u, 0x100u, 0u},
    {12u, 3u, 2u, 2u, 26u, 0x300u, 0u},
    {14u, 2u, 1u, 9u, 64u, 0x500u, 0u},
    {10u, 3u, 0u, 0u, 1u, 0x100u, 1u},
    {14u, 2u, 1u, 9u, 64u, 0x500u, 0x80000000u}
  };
  static const uint32_t COINS_ACC[3][4] = {
    {21u, 1u, 0u, 16u},
    {22u, 2u, 16u, 32u},
    {23u, 3u, 48u, 64u}
  };
  static const uint32_t COINS_REJ[4][4] = {
    {21u, 0u, 0u, 16u},
    {21u, 4u, 0u, 16u},
    {21u, 1u, 0u, 1040u},
    {21u, 1u, 8u, 16u}
  };
  uint32_t k;
  (void)bad;
  /* 7 tnKc rows across Keccak rate-34-Word and walk-64-Word boundaries. */
  for (k = 0u; k < 7u; k++) {
    uint32_t nw = KC_NWS[k], b = 0x11110000u + k * 0x100u;
    uint32_t k1 = nw <= 64u ? nw : 64u, k2 = nw - k1;
    uint32_t w[128], d[8], args[3], i;
    for (i = 0u; i < nw; i++)
      w[i] = b + i;
    tn_kc_words(w, nw, d);
    args[0] = b;
    args[1] = k1;
    args[2] = k2;
    wk_put_row("tnKcD", args, 3u, cot_words_dig_r(d, 8u));
  }
  /* 5 tnCommit accept rows + 2 reject rows (k=65, n=5). */
  for (k = 0u; k < 5u; k++) {
    uint32_t sd[8], v[64], out[87], i;
    uint32_t kv = CM_CASES[k][4], bv = CM_CASES[k][5];
    cot_gen_seed(CM_CASES[k][0], sd);
    for (i = 0u; i < kv; i++)
      v[i] = bv + i;
    tn_commit_ref(sd, CM_CASES[k][2], CM_CASES[k][3], v, kv, out);
    wk_put_row("tnCommitD", CM_CASES[k], 6u, cot_words_dig_r(out, (size_t)kv + 23u));
  }
  {
    uint32_t bad_k[6] = {10u, 3u, 0u, 0u, 65u, 0x100u};
    uint32_t bad_n[6] = {10u, 5u, 0u, 0u, 1u, 0x100u};
    wk_put_row("tnCommitD", bad_k, 6u, 0xdeadbeefu);
    wk_put_row("tnCommitD", bad_n, 6u, 0xdeadbeefu);
  }
  /* 3 tnOpen round-trip accept rows + 2 bad-hash reject rows (kills U5 c1). */
  for (k = 0u; k < 5u; k++) {
    uint32_t v[64], i;
    uint32_t kv = OPEN_CASES[k][4], bv = OPEN_CASES[k][5], badf = OPEN_CASES[k][6];
    for (i = 0u; i < kv; i++)
      v[i] = bv + i;
    wk_put_row("tnOpenRtD", OPEN_CASES[k], 7u, badf == 0u ? cot_words_dig_r(v, kv) : 0xdeadbeefu);
  }
  /* 3 tnCoins accept rows + 4 reject rows (kind 0/4, cnt 1040, k0 8). */
  for (k = 0u; k < 3u; k++) {
    uint32_t sd[8], out[64], j;
    uint32_t kind = COINS_ACC[k][1], k0 = COINS_ACC[k][2], cnt = COINS_ACC[k][3];
    cot_gen_seed(COINS_ACC[k][0], sd);
    for (j = 0u; j < (cnt >> 4); j++)
      cot_expand_w(sd, 0x43480000u | kind, (k0 >> 4) + j, out + 16u * j);
    wk_put_row("tnCoinsD", COINS_ACC[k], 4u, cot_words_dig_r(out, cnt));
  }
  for (k = 0u; k < 4u; k++)
    wk_put_row("tnCoinsD", COINS_REJ[k], 4u, 0xdeadbeefu);
}

/* S14b3 U3 items 4-11 (D-5): independent C99 references + self-checks for
   Pi_Open, Fig. 4.16 bits check, H_g, and raw AND triples. */
static void tn_tk(uint32_t tag, uint32_t idx, uint32_t out[4]) {
  uint32_t sd[8], blk[16];
  cot_gen_seed(tag, sd);
  cot_expand_w(sd, 0x544b0000u, idx, blk);
  memcpy(out, blk, 4u * sizeof(uint32_t));
}

static void tn_gen_k32(uint32_t tag, uint32_t out[128]) {
  uint32_t i;
  for (i = 0u; i < 32u; i++)
    tn_tk(tag, i, out + 4u * i);
}

static void tn_gen_m32(uint32_t tag, uint32_t bw, const uint32_t r_peer[4], uint32_t out[128]) {
  uint32_t i, j;
  for (i = 0u; i < 32u; i++) {
    uint32_t k[4], mask = 0u - ((bw >> i) & 1u);
    tn_tk(tag, i, k);
    for (j = 0u; j < 4u; j++)
      out[4u * i + j] = k[j] ^ (mask & r_peer[j]);
  }
}

static uint32_t tn_hg_ref(const uint32_t b[4], uint32_t g, uint32_t pc) {
  uint32_t args[10], out[4];
  memcpy(args, b, 4u * sizeof(uint32_t));
  memset(args + 4, 0, 4u * sizeof(uint32_t));
  args[8] = g;
  args[9] = 0x48540000u | pc;
  wk_hash(args, out);
  return out[0] & 1u;
}

static void tn_pow_x(uint32_t h, uint32_t out[4]) {
  memset(out, 0, 4u * sizeof(uint32_t));
  out[h >> 5] = 1u << (h & 31u);
}

static void tn_bit_acc_ref(uint32_t n, uint32_t me, uint32_t k0, uint32_t cnt, uint32_t is_mask,
                           const uint32_t ch_sd[8], const uint32_t r_all[3][4], uint32_t *acc) {
  uint32_t peers[2], np = n - 1u, tag_b = is_mask ? 300u : 200u, i, p, j;
  peers[0] = (me == 0u) ? 1u : 0u;
  peers[1] = (me > 1u) ? 1u : 2u;
  for (i = 0u; i < cnt; i++) {
    uint32_t idx = k0 + i, chi[4], blk[16];
    uint32_t x = (((tag_b + me + idx) * 0x9e3779b1u) >> 17) & 1u;
    if (is_mask) {
      tn_pow_x(idx, chi);
    } else {
      cot_expand_w(ch_sd, 0x43480001u, idx >> 2, blk);
      memcpy(chi, blk + 4u * (idx & 3u), 4u * sizeof(uint32_t));
    }
    if (x)
      for (j = 0u; j < 4u; j++)
        acc[j] ^= chi[j];
    for (p = 0u; p < np; p++) {
      uint32_t kp[4], mp[4], km[4], prod[4];
      uint32_t pj = peers[p];
      tn_tk(tag_b + me * 4u + pj, idx, kp);
      for (j = 0u; j < 4u; j++)
        mp[j] = kp[j] ^ ((0u - x) & r_all[pj][j]);
      tn_tk(tag_b + pj * 4u + me, idx, km);
      wk_gf_mul(chi, mp, prod);
      for (j = 0u; j < 4u; j++)
        acc[4u + 8u * p + j] ^= prod[j];
      wk_gf_mul(chi, km, prod);
      for (j = 0u; j < 4u; j++)
        acc[8u + 8u * p + j] ^= prod[j];
    }
  }
}

static void tn_bit_z_ref(const uint32_t sd_me[8], uint32_t n, uint32_t me, uint32_t ctr,
                         const uint32_t c_tot[4], const uint32_t *acc, uint32_t *v_out, uint32_t *seg_out) {
  uint32_t r_me[4], diff[4], prod[4], z_me[4], i, j;
  uint32_t np = n - 1u;
  cot_rdel(sd_me, r_me);
  for (j = 0u; j < 4u; j++) {
    diff[j] = c_tot[j] ^ acc[j];
    z_me[j] = 0u;
    for (i = 0u; i < np; i++)
      z_me[j] ^= acc[8u + 8u * i + j];
  }
  wk_gf_mul(diff, r_me, prod);
  for (j = 0u; j < 4u; j++)
    z_me[j] ^= prod[j];
  memcpy(v_out, acc, 4u * sizeof(uint32_t));
  for (i = 0u; i < n; i++) {
    if (i == me) {
      memcpy(v_out + 4u * (1u + i), z_me, 4u * sizeof(uint32_t));
    } else {
      uint32_t sl = (i < me) ? i : (i - 1u);
      memcpy(v_out + 4u * (1u + i), acc + 4u + 8u * sl, 4u * sizeof(uint32_t));
    }
  }
  tn_commit_ref(sd_me, me, ctr, v_out, 4u * (n + 1u), seg_out);
}

static int tn_bit_chk_ref(const uint32_t sd_me[8], uint32_t n, uint32_t me,
                          const uint32_t opened[3][16], const uint32_t *acc_me) {
  uint32_t r_me[4], i, j, w;
  cot_rdel(sd_me, r_me);
  for (j = 0u; j < n; j++) {
    for (w = 0u; w < 4u; w++) {
      uint32_t s = 0u;
      for (i = 0u; i < n; i++)
        s ^= opened[i][4u * (1u + j) + w];
      if (s != 0u)
        return 0;
    }
  }
  for (j = 0u; j < n; j++) {
    uint32_t sl, prod[4];
    if (j == me)
      continue;
    sl = (j < me) ? j : (j - 1u);
    wk_gf_mul(opened[j], r_me, prod);
    for (w = 0u; w < 4u; w++) {
      if (opened[j][4u * (1u + me) + w] != (acc_me[8u + 8u * sl + w] ^ prod[w]))
        return 0;
    }
  }
  return 1;
}

static void tn_tri_d_ref(const uint32_t sd_me[8], uint32_t n, uint32_t me, uint32_t peer,
                         uint32_t g0, const uint32_t k_in[128], uint32_t yw,
                         uint32_t *d_out, uint32_t *u_out, uint32_t seg[9]) {
  uint32_t r_me[4], pc = peer * n + me, u = 0u, d = 0u, bi;
  cot_rdel(sd_me, r_me);
  for (bi = 0u; bi < 32u; bi++) {
    uint32_t kr[4], j, ub, vb, yb = (yw >> bi) & 1u;
    ub = tn_hg_ref(k_in + 4u * bi, g0 + bi, pc);
    for (j = 0u; j < 4u; j++)
      kr[j] = k_in[4u * bi + j] ^ r_me[j];
    vb = tn_hg_ref(kr, g0 + bi, pc);
    u |= ub << bi;
    d |= (ub ^ vb ^ yb) << bi;
  }
  *d_out = d;
  *u_out = u;
  seg[0] = 2u;
  seg[1] = peer;
  seg[2] = 9u;
  seg[3] = 1u;
  seg[4] = 0xfffffffeu;
  seg[5] = 10u;
  seg[6] = 1u;
  seg[7] = d;
  seg[8] = u;
}

static void tn_tri_w_ref(uint32_t n, uint32_t me, uint32_t peer, uint32_t g0,
                         const uint32_t m_in[128], uint32_t xw, uint32_t dw,
                         uint32_t *w_out, uint32_t seg[5]) {
  uint32_t pc = me * n + peer, h = 0u, bi;
  for (bi = 0u; bi < 32u; bi++)
    h |= tn_hg_ref(m_in + 4u * bi, g0 + bi, pc) << bi;
  *w_out = h ^ (xw & dw);
  seg[0] = 1u;
  seg[1] = 0xfffffffeu;
  seg[2] = 11u;
  seg[3] = 1u;
  seg[4] = *w_out;
}

static void tn_self_checks(unsigned *bad) {
  uint32_t sds[3][8], rs[3][4], ch_sd[8], acc[3][20], c_tot[4], opened[3][16], seg[64];
  uint32_t p, j, w;
  cot_gen_seed(10u, sds[0]);
  cot_gen_seed(20u, sds[1]);
  cot_gen_seed(30u, sds[2]);
  cot_gen_seed(77u, ch_sd);
  for (p = 0u; p < 3u; p++)
    cot_rdel(sds[p], rs[p]);
  /* Fig. 4.16 check on 4 bits + 128 mask bits across all 3 parties. */
  memset(acc, 0, sizeof acc);
  memset(c_tot, 0, sizeof c_tot);
  for (p = 0u; p < 3u; p++) {
    tn_bit_acc_ref(3u, p, 0u, 4u, 0u, ch_sd, rs, acc[p]);
    tn_bit_acc_ref(3u, p, 0u, 128u, 1u, ch_sd, rs, acc[p]);
    for (w = 0u; w < 4u; w++)
      c_tot[w] ^= acc[p][w];
  }
  for (p = 0u; p < 3u; p++)
    tn_bit_z_ref(sds[p], 3u, p, p + 1u, c_tot, acc[p], opened[p], seg);
  for (p = 0u; p < 3u; p++) {
    if (!tn_bit_chk_ref(sds[p], 3u, p, opened, acc[p]))
      (*bad)++;
  }
  /* Verify C*R_i (wrong formula) would fail nonzero sum. */
  {
    uint32_t bad_z[3][16], prod[4];
    memcpy(bad_z, opened, sizeof bad_z);
    for (p = 0u; p < 3u; p++) {
      wk_gf_mul(acc[p], rs[p], prod);
      for (w = 0u; w < 4u; w++)
        bad_z[p][4u * (1u + p) + w] ^= prod[w];
    }
    if (tn_bit_chk_ref(sds[0], 3u, 0u, bad_z, acc[0]))
      (*bad)++;
  }
  /* Verify balanced tamper (zero sum, bad MAC) fails. */
  {
    uint32_t bad_mac[3][16];
    memcpy(bad_mac, opened, sizeof bad_mac);
    bad_mac[0][4] ^= 1u;
    bad_mac[1][4] ^= 1u;
    if (tn_bit_chk_ref(sds[0], 3u, 0u, bad_mac, acc[0]))
      (*bad)++;
  }
  /* Raw AND triple self-check: XOR z^i == (XOR x^i) AND (XOR y^i). */
  {
    uint32_t xs[3], ys[3], zs[3], u[3][3], d[3][3], wv[3][3];
    for (p = 0u; p < 3u; p++) {
      xs[p] = (50u + p) * 0x9e3779b1u;
      ys[p] = (60u + p) * 0x9e3779b1u;
    }
    for (p = 0u; p < 3u; p++) {
      for (j = 0u; j < 3u; j++) {
        uint32_t k_in[128], m_in[128], sd9[9], sw5[5];
        if (p == j)
          continue;
        tn_gen_k32(400u + j * 4u + p, k_in);
        tn_tri_d_ref(sds[p], 3u, p, j, 7u, k_in, ys[p], &d[p][j], &u[p][j], sd9);
        tn_gen_m32(400u + j * 4u + p, xs[j], rs[p], m_in);
        tn_tri_w_ref(3u, j, p, 7u, m_in, xs[j], d[p][j], &wv[j][p], sw5);
      }
    }
    for (p = 0u; p < 3u; p++) {
      zs[p] = xs[p] & ys[p];
      for (j = 0u; j < 3u; j++) {
        if (j != p)
          zs[p] ^= wv[p][j] ^ u[p][j];
      }
    }
    if ((zs[0] ^ zs[1] ^ zs[2]) != ((xs[0] ^ xs[1] ^ xs[2]) & (ys[0] ^ ys[1] ^ ys[2])))
      (*bad)++;
  }
}

static void tn_u3_rows(unsigned *bad) {
  uint32_t sds[3][8], rs[3][4], ch_sd[8], acc[3][20], c_tot[4], opened[3][16], seg[64];
  uint32_t k, p, w;
  tn_self_checks(bad);
  cot_gen_seed(10u, sds[0]);
  cot_gen_seed(20u, sds[1]);
  cot_gen_seed(30u, sds[2]);
  cot_gen_seed(77u, ch_sd);
  for (p = 0u; p < 3u; p++)
    cot_rdel(sds[p], rs[p]);
  /* 3 tnOpenOut accept rows (broadcast n=3, broadcast n=2, private to=1) + 1 reject (to=me). */
  {
    static const uint32_t OO[4][7] = {
      {10u, 20u, 30u, 3u, 0u, 0xffffffffu, 5u},
      {10u, 20u, 30u, 2u, 1u, 0xffffffffu, 6u},
      {10u, 20u, 30u, 3u, 0u, 1u, 7u},
      {10u, 20u, 30u, 3u, 1u, 1u, 5u}
    };
    for (k = 0u; k < 3u; k++) {
      uint32_t n = OO[k][3], me = OO[k][4], to = OO[k][5], bw = OO[k][6] * 0x9e3779b1u;
      uint32_t out[265], off = 0u;
      if (to != 0xffffffffu) {
        out[0] = 1u; out[1] = to; out[2] = 8u; out[3] = 129u; out[4] = bw;
        tn_gen_m32(100u + me * 4u + to, bw, rs[to], out + 5u);
        off = 133u;
      } else {
        uint32_t p0 = (me == 0u) ? 1u : 0u, p1 = (me > 1u) ? 1u : 2u;
        if (n == 2u) {
          out[0] = 1u; out[1] = p0; out[2] = 8u; out[3] = 129u; out[4] = bw;
          tn_gen_m32(100u + me * 4u + p0, bw, rs[p0], out + 5u);
          off = 133u;
        } else {
          out[0] = 2u; out[1] = p0; out[2] = 8u; out[3] = 129u;
          out[4] = p1; out[5] = 8u; out[6] = 129u;
          out[7] = bw;
          tn_gen_m32(100u + me * 4u + p0, bw, rs[p0], out + 8u);
          out[136] = bw;
          tn_gen_m32(100u + me * 4u + p1, bw, rs[p1], out + 137u);
          off = 265u;
        }
      }
      wk_put_row("tnOpenOutD", OO[k], 7u, cot_words_dig_r(out, off));
    }
    wk_put_row("tnOpenOutD", OO[3], 7u, 0xdeadbeefu);
  }
  /* 2 tnOpenChk accept rows + 2 reject rows (bad MAC o1, from=me). */
  {
    static const uint32_t OC[4][7] = {
      {10u, 20u, 3u, 0u, 1u, 5u, 0u},
      {30u, 10u, 3u, 2u, 0u, 9u, 0u},
      {10u, 20u, 3u, 0u, 1u, 5u, 1u},
      {10u, 20u, 3u, 1u, 1u, 5u, 0u}
    };
    for (k = 0u; k < 4u; k++) {
      uint32_t bw = OC[k][5] * 0x9e3779b1u;
      uint32_t ok = (OC[k][3] != OC[k][4]) && (OC[k][6] == 0u);
      wk_put_row("tnOpenChkD", OC[k], 7u, ok ? cot_words_dig_r(&bw, 1u) : 0xdeadbeefu);
    }
  }
  /* 5 tnBitAcc accept rows (4 bits + low/high masks, n=2 and n=3) + 2 rejects. */
  {
    static const uint32_t BA[7][9] = {
      {10u, 20u, 30u, 77u, 3u, 0u, 0u, 4u, 0u},
      {10u, 20u, 30u, 77u, 3u, 1u, 0u, 4u, 0u},
      {10u, 20u, 30u, 77u, 2u, 0u, 4u, 4u, 0u},
      {10u, 20u, 30u, 77u, 3u, 0u, 0u, 4u, 1u},
      {10u, 20u, 30u, 77u, 3u, 2u, 124u, 4u, 1u},
      {10u, 20u, 30u, 77u, 3u, 0u, 128u, 4u, 1u},
      {10u, 20u, 30u, 77u, 3u, 0u, 0u, 6u, 0u}
    };
    for (k = 0u; k < 5u; k++) {
      uint32_t a[20];
      memset(a, 0, sizeof a);
      tn_bit_acc_ref(BA[k][4], BA[k][5], BA[k][6], BA[k][7], BA[k][8], ch_sd, rs, a);
      wk_put_row("tnBitAccD", BA[k], 9u, cot_words_dig_r(a, 4u + 8u * (BA[k][4] - 1u)));
    }
    wk_put_row("tnBitAccD", BA[5], 9u, 0xdeadbeefu);
    wk_put_row("tnBitAccD", BA[6], 9u, 0xdeadbeefu);
  }
  /* 3 tnBitZ rows (n=3, me=0,1,2) + 5 tnBitChk rows (3 accept, nonzero-sum, bad-MAC). */
  memset(acc, 0, sizeof acc);
  memset(c_tot, 0, sizeof c_tot);
  for (p = 0u; p < 3u; p++) {
    tn_bit_acc_ref(3u, p, 0u, 4u, 0u, ch_sd, rs, acc[p]);
    tn_bit_acc_ref(3u, p, 0u, 4u, 1u, ch_sd, rs, acc[p]);
    for (w = 0u; w < 4u; w++)
      c_tot[w] ^= acc[p][w];
  }
  for (p = 0u; p < 3u; p++) {
    uint32_t args[6] = {10u, 20u, 30u, 77u, p + 1u, p};
    tn_bit_z_ref(sds[p], 3u, p, p + 1u, c_tot, acc[p], opened[p], seg);
    wk_put_row("tnBitZD", args, 6u, cot_words_dig_r(seg, 39u));
  }
  {
    uint32_t one = 1u, ok_dig = cot_words_dig_r(&one, 1u);
    static const uint32_t BC[5][6] = {
      {10u, 20u, 30u, 77u, 0u, 0u},
      {10u, 20u, 30u, 77u, 1u, 0u},
      {10u, 20u, 30u, 77u, 2u, 0u},
      {10u, 20u, 30u, 77u, 0u, 1u},
      {10u, 20u, 30u, 77u, 0u, 2u}
    };
    for (k = 0u; k < 5u; k++)
      wk_put_row("tnBitChkD", BC[k], 6u, BC[k][5] == 0u ? ok_dig : 0xdeadbeefu);
  }
  /* 2 tnHg rows + 3 tnTriD rows + 2 tnTriW rows + 4 tnTriZ / tnTriAll rows. */
  {
    static const uint32_t HG[2][3] = {{401u, 7u, 1u}, {401u, 8u, 3u}};
    for (k = 0u; k < 2u; k++) {
      uint32_t b[4];
      tn_tk(HG[k][0], 0u, b);
      wk_put_row("tnHgD", HG[k], 3u, tn_hg_ref(b, HG[k][1], HG[k][2]));
    }
  }
  {
    static const uint32_t TD[3][6] = {
      {10u, 3u, 0u, 1u, 7u, 60u},
      {20u, 3u, 1u, 0u, 7u, 61u},
      {10u, 3u, 1u, 1u, 7u, 60u}
    };
    for (k = 0u; k < 2u; k++) {
      uint32_t sd[8], k_in[128], d_v, u_v, sd9[9];
      cot_gen_seed(TD[k][0], sd);
      tn_gen_k32(400u + TD[k][3] * 4u + TD[k][2], k_in);
      tn_tri_d_ref(sd, TD[k][1], TD[k][2], TD[k][3], TD[k][4], k_in, TD[k][5] * 0x9e3779b1u, &d_v, &u_v, sd9);
      wk_put_row("tnTriDD", TD[k], 6u, cot_words_dig_r(sd9, 9u));
    }
    wk_put_row("tnTriDD", TD[2], 6u, 0xdeadbeefu);
  }
  {
    static const uint32_t TW[2][9] = {
      {10u, 20u, 3u, 0u, 1u, 7u, 50u, 61u, 0u},
      {10u, 20u, 3u, 0u, 1u, 7u, 50u, 61u, 1u}
    };
    for (k = 0u; k < 2u; k++) {
      uint32_t sd_p[8], r_p[4], k_in[128], m_in[128], d_v, u_v, w_v, sd9[9], sw5[5];
      uint32_t tg = 400u + TW[k][3] * 4u + TW[k][4];
      uint32_t xw = TW[k][6] * 0x9e3779b1u, yw = TW[k][7] * 0x9e3779b1u;
      cot_gen_seed(TW[k][1], sd_p);
      cot_rdel(sd_p, r_p);
      tn_gen_k32(tg, k_in);
      tn_tri_d_ref(sd_p, TW[k][2], TW[k][4], TW[k][3], TW[k][5], k_in, yw, &d_v, &u_v, sd9);
      tn_gen_m32(tg, xw, r_p, m_in);
      tn_tri_w_ref(TW[k][2], TW[k][3], TW[k][4], TW[k][5], m_in, xw, d_v ^ TW[k][8], &w_v, sw5);
      wk_put_row("tnTriWD", TW[k], 9u, cot_words_dig_r(sw5, 5u));
    }
  }
  {
    uint32_t xs[3], ys[3], u[3][3], d[3][3], wv[3][3], j;
    for (p = 0u; p < 3u; p++) {
      xs[p] = (50u + p) * 0x9e3779b1u;
      ys[p] = (60u + p) * 0x9e3779b1u;
    }
    for (p = 0u; p < 3u; p++) {
      for (j = 0u; j < 3u; j++) {
        uint32_t k_in[128], m_in[128], sd9[9], sw5[5];
        if (p == j)
          continue;
        tn_gen_k32(400u + j * 4u + p, k_in);
        tn_tri_d_ref(sds[p], 3u, p, j, 7u, k_in, ys[p], &d[p][j], &u[p][j], sd9);
        tn_gen_m32(400u + j * 4u + p, xs[j], rs[p], m_in);
        tn_tri_w_ref(3u, j, p, 7u, m_in, xs[j], d[p][j], &wv[j][p], sw5);
      }
    }
    for (p = 0u; p < 3u; p++) {
      uint32_t zp = xs[p] & ys[p];
      uint32_t args[7] = {10u, 20u, 30u, 7u, 50u, 60u, p};
      for (j = 0u; j < 3u; j++)
        if (j != p)
          zp ^= wv[p][j] ^ u[p][j];
      wk_put_row("tnTriZD", args, 7u, cot_words_dig_r(&zp, 1u));
    }
    {
      uint32_t args[6] = {10u, 20u, 30u, 7u, 50u, 60u};
      wk_put_row("tnTriAllD", args, 6u, 0u);
    }
  }
}

/* S14b3 U4 (U1-design Sec. 4.6, HSS17 Fig. 4.17): independent C99 oracle for
 * triple bucketing (wkBkDE, wkBkF, wkBkComb), cut-and-choose, sacrifice, combine. */
static void bq_lin_ref(const uint32_t r_me[4], uint32_t me, uint32_t peer,
                       uint32_t nrec, uint32_t dw, uint32_t ew,
                       const uint32_t b[4], const uint32_t m[4][128],
                       const uint32_t k[4][128], uint32_t out[257]) {
  uint32_t bi, w;
  uint32_t d_use = nrec >= 3u ? dw : 0u;
  uint32_t e_use = nrec >= 4u ? ew : 0u;
  uint32_t f0 = (me == 0u) ? 0xffffffffu : 0u;
  uint32_t kf = (peer == 0u && me != 0u) ? 1u : 0u;
  out[0] = b[0] ^ b[1] ^ (d_use & b[2]) ^ (e_use & b[3]) ^ (f0 & (d_use & e_use));
  for (bi = 0u; bi < 32u; bi++) {
    uint32_t db = (d_use >> bi) & 1u;
    uint32_t eb = (e_use >> bi) & 1u;
    uint32_t cb = kf & db & eb;
    for (w = 0u; w < 4u; w++) {
      uint32_t mv = m[0][4u * bi + w] ^ m[1][4u * bi + w];
      uint32_t kv = k[0][4u * bi + w] ^ k[1][4u * bi + w];
      if (db != 0u) {
        mv ^= m[2][4u * bi + w];
        kv ^= k[2][4u * bi + w];
      }
      if (eb != 0u) {
        mv ^= m[3][4u * bi + w];
        kv ^= k[3][4u * bi + w];
      }
      if (cb != 0u)
        kv ^= r_me[w];
      out[1u + 4u * bi + w] = mv;
      out[129u + 4u * bi + w] = kv;
    }
  }
}

static void bq_mk_rec32(uint32_t base, uint32_t me, uint32_t peer, uint32_t bw,
                        const uint32_t r_peer[4], uint32_t *b_out,
                        uint32_t m_out[128], uint32_t k_out[128]) {
  *b_out = bw;
  tn_gen_m32(base + me * 4u + peer, bw, r_peer, m_out);
  tn_gen_k32(base + peer * 4u + me, k_out);
}

static void bq_tri_shares(uint32_t s, uint32_t err_z, uint32_t x[3], uint32_t y[3], uint32_t z[3]) {
  uint32_t p;
  for (p = 0u; p < 3u; p++) {
    x[p] = (s + p) * 0x9e3779b1u;
    y[p] = (s + 3u + p) * 0x9e3779b1u;
  }
  z[1] = (s + 6u) * 0x9e3779b1u;
  z[2] = (s + 7u) * 0x9e3779b1u;
  z[0] = (((x[0] ^ x[1] ^ x[2]) & (y[0] ^ y[1] ^ y[2])) ^ z[1] ^ z[2]) ^ err_z;
}

static int bq_chk_macs3(const uint32_t rs[3][4], const uint32_t rec[3][3][257]) {
  uint32_t a, b, bi, w;
  for (a = 0u; a < 3u; a++) {
    for (b = 0u; b < 3u; b++) {
      if (a == b)
        continue;
      for (bi = 0u; bi < 32u; bi++) {
        uint32_t bit = (rec[a][b][0] >> bi) & 1u;
        for (w = 0u; w < 4u; w++) {
          uint32_t want = rec[b][a][129u + 4u * bi + w] ^ (bit ? rs[b][w] : 0u);
          if (rec[a][b][1u + 4u * bi + w] != want)
            return 0;
        }
      }
    }
  }
  return 1;
}

static void bq_self_checks(unsigned *bad) {
  uint32_t sds[3][8], rs[3][4], x1[3], y1[3], z1[3], x2[3], y2[3], z2[3];
  uint32_t p, q, d, e;
  uint32_t f_rec[3][3][257], x_rec[3][3][257], z_rec[3][3][257];
  for (p = 0u; p < 3u; p++) {
    cot_gen_seed(10u * (p + 1u), sds[p]);
    cot_rdel(sds[p], rs[p]);
  }
  /* 1. Cut-and-choose accept on good triple and reject on bad triple. */
  bq_tri_shares(100u, 0u, x1, y1, z1);
  if (((x1[0] ^ x1[1] ^ x1[2]) & (y1[0] ^ y1[1] ^ y1[2])) != (z1[0] ^ z1[1] ^ z1[2]))
    (*bad)++;
  bq_tri_shares(200u, 0x00010005u, x2, y2, z2);
  if (((x2[0] ^ x2[1] ^ x2[2]) & (y2[0] ^ y2[1] ^ y2[2])) == (z2[0] ^ z2[1] ^ z2[2]))
    (*bad)++;
  /* 2. Sacrifice on two valid triples: f == 0 and all 6 directed MAC views verify. */
  bq_tri_shares(200u, 0u, x2, y2, z2);
  d = (x1[0] ^ x1[1] ^ x1[2]) ^ (x2[0] ^ x2[1] ^ x2[2]);
  e = (y1[0] ^ y1[1] ^ y1[2]) ^ (y2[0] ^ y2[1] ^ y2[2]);
  for (p = 0u; p < 3u; p++) {
    for (q = 0u; q < 3u; q++) {
      uint32_t b[4], m[4][128], k[4][128];
      if (p == q)
        continue;
      bq_mk_rec32(700u, p, q, z1[p], rs[q], &b[0], m[0], k[0]);
      bq_mk_rec32(720u, p, q, z2[p], rs[q], &b[1], m[1], k[1]);
      bq_mk_rec32(740u, p, q, y1[p], rs[q], &b[2], m[2], k[2]);
      bq_mk_rec32(760u, p, q, x1[p], rs[q], &b[3], m[3], k[3]);
      bq_lin_ref(rs[p], p, q, 4u, d, e, b, m, k, f_rec[p][q]);
    }
  }
  if ((f_rec[0][1][0] ^ f_rec[1][0][0] ^ f_rec[2][0][0]) != 0u || !bq_chk_macs3(rs, f_rec))
    (*bad)++;
  /* Mutant b1 check: dropping e*[x] makes f != 0 on valid triples. */
  {
    uint32_t f_b1[3];
    for (p = 0u; p < 3u; p++) {
      uint32_t q0 = (p == 0u) ? 1u : 0u;
      uint32_t b[4], m[4][128], k[4][128], out[257];
      bq_mk_rec32(700u, p, q0, z1[p], rs[q0], &b[0], m[0], k[0]);
      bq_mk_rec32(720u, p, q0, z2[p], rs[q0], &b[1], m[1], k[1]);
      bq_mk_rec32(740u, p, q0, y1[p], rs[q0], &b[2], m[2], k[2]);
      b[3] = 0u;
      memset(m[3], 0, sizeof m[3]);
      memset(k[3], 0, sizeof k[3]);
      bq_lin_ref(rs[p], p, q0, 4u, d, e, b, m, k, out);
      f_b1[p] = out[0];
    }
    if ((f_b1[0] ^ f_b1[1] ^ f_b1[2]) == 0u)
      (*bad)++;
  }
  /* 3. Sacrifice with bad T' (err_z = 0x00010005): f == err_z and MACs still hold. */
  bq_tri_shares(200u, 0x00010005u, x2, y2, z2);
  for (p = 0u; p < 3u; p++) {
    for (q = 0u; q < 3u; q++) {
      uint32_t b[4], m[4][128], k[4][128];
      if (p == q)
        continue;
      bq_mk_rec32(700u, p, q, z1[p], rs[q], &b[0], m[0], k[0]);
      bq_mk_rec32(720u, p, q, z2[p], rs[q], &b[1], m[1], k[1]);
      bq_mk_rec32(740u, p, q, y1[p], rs[q], &b[2], m[2], k[2]);
      bq_mk_rec32(760u, p, q, x1[p], rs[q], &b[3], m[3], k[3]);
      bq_lin_ref(rs[p], p, q, 4u, d, e, b, m, k, f_rec[p][q]);
    }
  }
  if ((f_rec[0][1][0] ^ f_rec[1][0][0] ^ f_rec[2][0][0]) != 0x00010005u || !bq_chk_macs3(rs, f_rec))
    (*bad)++;
  /* 4. Bucket combine on two valid triples: z'' == x'' & y'', all MACs verify. */
  bq_tri_shares(200u, 0u, x2, y2, z2);
  d = (y1[0] ^ y1[1] ^ y1[2]) ^ (y2[0] ^ y2[1] ^ y2[2]);
  for (p = 0u; p < 3u; p++) {
    for (q = 0u; q < 3u; q++) {
      uint32_t b[4], m[4][128], k[4][128];
      if (p == q)
        continue;
      memset(b, 0, sizeof b);
      memset(m, 0, sizeof m);
      memset(k, 0, sizeof k);
      bq_mk_rec32(800u, p, q, x1[p], rs[q], &b[0], m[0], k[0]);
      bq_mk_rec32(820u, p, q, x2[p], rs[q], &b[1], m[1], k[1]);
      bq_lin_ref(rs[p], p, q, 2u, 0u, 0u, b, m, k, x_rec[p][q]);
      bq_mk_rec32(840u, p, q, z1[p], rs[q], &b[0], m[0], k[0]);
      bq_mk_rec32(860u, p, q, z2[p], rs[q], &b[1], m[1], k[1]);
      bq_mk_rec32(820u, p, q, x2[p], rs[q], &b[2], m[2], k[2]);
      bq_lin_ref(rs[p], p, q, 3u, d, 0u, b, m, k, z_rec[p][q]);
    }
  }
  {
    uint32_t x_tot = x_rec[0][1][0] ^ x_rec[1][0][0] ^ x_rec[2][0][0];
    uint32_t y_tot = y1[0] ^ y1[1] ^ y1[2];
    uint32_t z_tot = z_rec[0][1][0] ^ z_rec[1][0][0] ^ z_rec[2][0][0];
    if ((x_tot & y_tot) != z_tot || !bq_chk_macs3(rs, x_rec) || !bq_chk_macs3(rs, z_rec))
      (*bad)++;
    /* Mutant b2 check: dropping d*[x'] breaks z'' == x'' & y''. */
    if ((x_tot & y_tot) == (z1[0] ^ z1[1] ^ z1[2] ^ z2[0] ^ z2[1] ^ z2[2]))
      (*bad)++;
  }
}

static void bq_u4_rows(unsigned *bad) {
  uint32_t k;
  bq_self_checks(bad);
  /* 4 bqDED rows (3 accepts across pairs + 1 bad header peer == me). */
  {
    static const uint32_t DE[4][7] = {
      {10u, 20u, 3u, 0u, 1u, 11u, 22u},
      {20u, 10u, 3u, 1u, 0u, 33u, 44u},
      {30u, 20u, 3u, 2u, 1u, 55u, 66u},
      {10u, 10u, 3u, 1u, 1u, 11u, 22u}
    };
    for (k = 0u; k < 3u; k++) {
      uint32_t sd_m[8], sd_p[8], r_m[4], r_p[4], b[4], m[4][128], kv[4][128], out[257];
      memset(b, 0, sizeof b);
      memset(m, 0, sizeof m);
      memset(kv, 0, sizeof kv);
      cot_gen_seed(DE[k][0], sd_m);
      cot_rdel(sd_m, r_m);
      cot_gen_seed(DE[k][1], sd_p);
      cot_rdel(sd_p, r_p);
      bq_mk_rec32(500u, DE[k][3], DE[k][4], DE[k][5] * 0x9e3779b1u, r_p, &b[0], m[0], kv[0]);
      bq_mk_rec32(520u, DE[k][3], DE[k][4], DE[k][6] * 0x9e3779b1u, r_p, &b[1], m[1], kv[1]);
      bq_lin_ref(r_m, DE[k][3], DE[k][4], 2u, 0u, 0u, b, m, kv, out);
      wk_put_row("bqDED", DE[k], 7u, cot_words_dig_r(out, 257u));
    }
    wk_put_row("bqDED", DE[3], 7u, 0xdeadbeefu);
  }
  /* 5 bqFD rows (me=0 f0 active, peer=0 kf active, me!=0/peer!=0, (2,0), bad n=5). */
  {
    static const uint32_t BF[5][11] = {
      {10u, 20u, 3u, 0u, 1u, 7u, 13u, 17u, 19u, 23u, 29u},
      {20u, 10u, 3u, 1u, 0u, 7u, 13u, 31u, 37u, 41u, 43u},
      {20u, 30u, 3u, 1u, 2u, 7u, 13u, 47u, 53u, 59u, 61u},
      {30u, 10u, 3u, 2u, 0u, 5u, 9u, 67u, 71u, 73u, 79u},
      {10u, 20u, 5u, 0u, 1u, 7u, 13u, 17u, 19u, 23u, 29u}
    };
    for (k = 0u; k < 4u; k++) {
      uint32_t sd_m[8], sd_p[8], r_m[4], r_p[4], b[4], m[4][128], kv[4][128], out[257];
      cot_gen_seed(BF[k][0], sd_m);
      cot_rdel(sd_m, r_m);
      cot_gen_seed(BF[k][1], sd_p);
      cot_rdel(sd_p, r_p);
      bq_mk_rec32(540u, BF[k][3], BF[k][4], BF[k][7] * 0x9e3779b1u, r_p, &b[0], m[0], kv[0]);
      bq_mk_rec32(560u, BF[k][3], BF[k][4], BF[k][8] * 0x9e3779b1u, r_p, &b[1], m[1], kv[1]);
      bq_mk_rec32(580u, BF[k][3], BF[k][4], BF[k][9] * 0x9e3779b1u, r_p, &b[2], m[2], kv[2]);
      bq_mk_rec32(600u, BF[k][3], BF[k][4], BF[k][10] * 0x9e3779b1u, r_p, &b[3], m[3], kv[3]);
      bq_lin_ref(r_m, BF[k][3], BF[k][4], 4u, BF[k][5] * 0x9e3779b1u, BF[k][6] * 0x9e3779b1u, b, m, kv, out);
      wk_put_row("bqFD", BF[k], 11u, cot_words_dig_r(out, 257u));
    }
    wk_put_row("bqFD", BF[4], 11u, 0xdeadbeefu);
  }
  /* 4 bqCombD rows (3 accepts + bad header n=1). */
  {
    static const uint32_t BC[4][9] = {
      {10u, 20u, 3u, 0u, 1u, 15u, 21u, 27u, 35u},
      {20u, 10u, 3u, 1u, 0u, 15u, 39u, 45u, 51u},
      {30u, 20u, 3u, 2u, 1u, 15u, 57u, 63u, 69u},
      {10u, 20u, 1u, 0u, 1u, 15u, 21u, 27u, 35u}
    };
    for (k = 0u; k < 3u; k++) {
      uint32_t sd_m[8], sd_p[8], r_m[4], r_p[4], b[4], m[4][128], kv[4][128], out[257];
      memset(b, 0, sizeof b);
      memset(m, 0, sizeof m);
      memset(kv, 0, sizeof kv);
      cot_gen_seed(BC[k][0], sd_m);
      cot_rdel(sd_m, r_m);
      cot_gen_seed(BC[k][1], sd_p);
      cot_rdel(sd_p, r_p);
      bq_mk_rec32(620u, BC[k][3], BC[k][4], BC[k][6] * 0x9e3779b1u, r_p, &b[0], m[0], kv[0]);
      bq_mk_rec32(640u, BC[k][3], BC[k][4], BC[k][7] * 0x9e3779b1u, r_p, &b[1], m[1], kv[1]);
      bq_mk_rec32(660u, BC[k][3], BC[k][4], BC[k][8] * 0x9e3779b1u, r_p, &b[2], m[2], kv[2]);
      bq_lin_ref(r_m, BC[k][3], BC[k][4], 3u, BC[k][5] * 0x9e3779b1u, 0u, b, m, kv, out);
      wk_put_row("bqCombD", BC[k], 9u, cot_words_dig_r(out, 257u));
    }
    wk_put_row("bqCombD", BC[3], 9u, 0xdeadbeefu);
  }
  /* 2 bqSac3D rows (good -> 0, bad triple -> errZ) + 2 bqComb3D rows (both -> 0). */
  {
    static const uint32_t S3[2][6] = {
      {10u, 20u, 30u, 100u, 200u, 0u},
      {10u, 20u, 30u, 100u, 200u, 0x00010005u}
    };
    static const uint32_t C3[2][5] = {
      {10u, 20u, 30u, 100u, 200u},
      {10u, 20u, 30u, 310u, 420u}
    };
    wk_put_row("bqSac3D", S3[0], 6u, 0u);
    wk_put_row("bqSac3D", S3[1], 6u, 0x00010005u);
    wk_put_row("bqComb3D", C3[0], 5u, 0u);
    wk_put_row("bqComb3D", C3[1], 5u, 0u);
  }
}

/* S14b4 U2 (D-5): independent C99 HSS17 garbling oracle (wkGbKeys..wkGbJoin,
   end-to-end algebraic check, and D-7 tag disjointness). */
typedef struct {
  uint32_t bit;
  uint32_t m[3][4];
  uint32_t k[3][4];
} GbArecRef;

static void gb_gen_blk(uint32_t tag, uint32_t out[4]) {
  uint32_t i;
  for (i = 0u; i < 4u; i++)
    out[i] = (tag + i) * 0x9e3779b1u;
}

static void gb_gen_arec(uint32_t n, uint32_t bit, uint32_t tag, GbArecRef *a) {
  uint32_t p;
  memset(a, 0, sizeof *a);
  a->bit = bit;
  for (p = 0u; p + 1u < n; p++) {
    gb_gen_blk(tag + 8u * p, a->m[p]);
    gb_gen_blk(tag + 8u * p + 4u, a->k[p]);
  }
}

static size_t gb_pack_arec(uint32_t n, const GbArecRef *a, uint32_t *out) {
  size_t pos = 0u;
  uint32_t p, i;
  out[pos++] = a->bit;
  for (p = 0u; p + 1u < n; p++) {
    for (i = 0u; i < 4u; i++)
      out[pos++] = a->m[p][i];
    for (i = 0u; i < 4u; i++)
      out[pos++] = a->k[p][i];
  }
  return pos;
}

static void gb_arec_xor(uint32_t n, const GbArecRef *a, const GbArecRef *b, GbArecRef *out) {
  uint32_t p, i;
  memset(out, 0, sizeof *out);
  out->bit = a->bit ^ b->bit;
  for (p = 0u; p + 1u < n; p++) {
    for (i = 0u; i < 4u; i++) {
      out->m[p][i] = a->m[p][i] ^ b->m[p][i];
      out->k[p][i] = a->k[p][i] ^ b->k[p][i];
    }
  }
}

static void gb_arec_sel(uint32_t n, uint32_t c, const GbArecRef *a, GbArecRef *out) {
  uint32_t mask = 0u - (c & 1u);
  uint32_t p, i;
  memset(out, 0, sizeof *out);
  out->bit = (c & 1u) & a->bit;
  for (p = 0u; p + 1u < n; p++) {
    for (i = 0u; i < 4u; i++) {
      out->m[p][i] = mask & a->m[p][i];
      out->k[p][i] = mask & a->k[p][i];
    }
  }
}

static void gb_arec_flip(uint32_t me, const uint32_t r_me[4], const GbArecRef *a, GbArecRef *out) {
  uint32_t i;
  *out = *a;
  if (me == 0u) {
    out->bit ^= 1u;
  } else {
    for (i = 0u; i < 4u; i++)
      out->k[0][i] ^= r_me[i];
  }
}

static void gb_sj(uint32_t n, uint32_t me, const uint32_t r_me[4],
                  const GbArecRef *a, uint32_t j, uint32_t out[4]) {
  uint32_t i, p;
  if (j == me) {
    uint32_t mask = 0u - (a->bit & 1u);
    for (i = 0u; i < 4u; i++) {
      uint32_t acc = mask & r_me[i];
      for (p = 0u; p + 1u < n; p++)
        acc ^= a->k[p][i];
      out[i] = acc;
    }
  } else {
    uint32_t idx = (j < me) ? j : (j - 1u);
    for (i = 0u; i < 4u; i++)
      out[i] = a->m[idx][i];
  }
}

static void gb_keys_ref(const uint32_t sd[8], uint32_t k0, uint32_t cnt, uint32_t *out) {
  uint32_t nb = cnt >> 2;
  uint32_t blk0 = k0 >> 2;
  uint32_t k;
  for (k = 0u; k < nb; k++)
    cot_expand_w(sd, 0x574b0000u, blk0 + k, out + 16u * k);
}

static void gb_rows_ref(uint32_t n, uint32_t me, const uint32_t r_me[4], uint32_t g,
                        const uint32_t k0u[4], const uint32_t k0v[4], const uint32_t k0w[4],
                        const GbArecRef *au, const GbArecRef *av, const GbArecRef *auvw,
                        uint32_t *out) {
  uint32_t j, ab, i;
  for (j = 0u; j < n; j++) {
    uint32_t su[4], sv[4], suvw[4];
    gb_sj(n, me, r_me, au, j, su);
    gb_sj(n, me, r_me, av, j, sv);
    gb_sj(n, me, r_me, auvw, j, suvw);
    for (ab = 0u; ab < 4u; ab++) {
      uint32_t a = ab >> 1;
      uint32_t b = ab & 1u;
      uint32_t h_args[10], h[4];
      uint32_t ma = 0u - a;
      uint32_t mb = 0u - b;
      uint32_t mab = 0u - (a & b);
      for (i = 0u; i < 4u; i++) {
        h_args[i] = k0u[i] ^ (ma & r_me[i]);
        h_args[4u + i] = k0v[i] ^ (mb & r_me[i]);
      }
      h_args[8] = g;
      h_args[9] = j;
      wk_hash(h_args, h);
      for (i = 0u; i < 4u; i++) {
        uint32_t v = h[i] ^ suvw[i] ^ (ma & sv[i]) ^ (mb & su[i]);
        if (j == me)
          v ^= (mab & r_me[i]) ^ k0w[i];
        out[4u * (4u * j + ab) + i] = v;
      }
    }
  }
}

static size_t gb_zs_ref(const uint32_t sd[8], uint32_t n, uint32_t me, uint32_t *out) {
  uint32_t cnt = (n - 1u) - me;
  size_t pos = 0u;
  uint32_t q;
  out[pos++] = cnt;
  for (q = n; q > me + 1u; q--) {
    uint32_t qq = q - 1u;
    out[pos++] = qq;
    out[pos++] = 12u;
    out[pos++] = 8u;
  }
  for (q = n; q > me + 1u; q--) {
    uint32_t qq = q - 1u;
    uint32_t pc = me * n + qq;
    uint32_t blk[16];
    uint32_t i;
    cot_expand_w(sd, 0x5a530000u | (pc << 8), 0u, blk);
    for (i = 0u; i < 8u; i++)
      out[pos++] = blk[i];
  }
  return pos;
}

static size_t gb_mask_ref(uint32_t n, uint32_t blk0, uint32_t nblks,
                          const uint32_t pair_sds[3][8], const uint32_t *gs, uint32_t *out) {
  uint32_t b, p, i;
  uint32_t nw = nblks << 4;
  out[0] = 1u;
  out[1] = 0xffffffffu;
  out[2] = 13u;
  out[3] = nw;
  for (b = 0u; b < nblks; b++) {
    uint32_t m[16];
    memset(m, 0, sizeof m);
    for (p = 0u; p + 1u < n; p++) {
      uint32_t blk[16];
      cot_expand_w(pair_sds[p], 0x5a580000u, blk0 + b, blk);
      for (i = 0u; i < 16u; i++)
        m[i] ^= blk[i];
    }
    for (i = 0u; i < 16u; i++)
      out[4u + 16u * b + i] = gs[16u * b + i] ^ m[i];
  }
  return 4u + (size_t)nw;
}

static size_t gb_join_ref(uint32_t n, uint32_t nw, const uint32_t *shares[4], uint32_t *out) {
  uint32_t i, p;
  out[0] = 1u;
  out[1] = 0xffffffffu;
  out[2] = 14u;
  out[3] = nw;
  for (i = 0u; i < nw; i++) {
    uint32_t v = 0u;
    for (p = 0u; p < n; p++)
      v ^= shares[p][i];
    out[4u + i] = v;
  }
  return 4u + (size_t)nw;
}

static void gb_auth_arec_ref(uint32_t n, uint32_t me, uint32_t wid, uint32_t bmask,
                             const uint32_t r[4][4], GbArecRef *a) {
  uint32_t q, idx = 0u, i;
  uint32_t bme = (bmask >> me) & 1u;
  uint32_t mb = 0u - bme;
  memset(a, 0, sizeof *a);
  a->bit = bme;
  for (q = 0u; q < n; q++) {
    uint32_t key_mq[4], key_qm[4];
    if (q == me)
      continue;
    gb_gen_blk(wid * 100u + (me << 4) + (q << 2), key_mq);
    gb_gen_blk(wid * 100u + (q << 4) + (me << 2), key_qm);
    for (i = 0u; i < 4u; i++) {
      a->m[idx][i] = key_mq[i] ^ (mb & r[q][i]);
      a->k[idx][i] = key_qm[i];
    }
    idx++;
  }
}

static void gb_self_checks(unsigned *bad) {
  /* 1. D-7 tag disjointness: WK, all ZS pairs (n=2,3,4), ZX, ATSK vs all 10 S14b3 tags. */
  static const uint32_t ALL_TAGS[20] = {
    0x574b0000u, /* WK */
    0x5a530100u, /* ZS pc=1 (0,1) */
    0x5a530200u, /* ZS pc=2 (0,2) */
    0x5a530300u, /* ZS pc=3 (0,3) */
    0x5a530500u, /* ZS pc=5 (1,2) n=3 */
    0x5a530600u, /* ZS pc=6 (1,2) n=4 */
    0x5a530700u, /* ZS pc=7 (1,3) n=4 */
    0x5a530b00u, /* ZS pc=11 (2,3) n=4 */
    0x5a580000u, /* ZX */
    0x5244454cu, /* RDEL */
    0x4f4f5343u, /* OOSC */
    0x4f4b0100u, /* OK */
    0x4f4b5856u, /* OKXV */
    0x4d520100u, /* MR */
    0x54520001u, /* TR */
    0x434d0000u, /* CM */
    0x43480001u, /* CH */
    0x46524e44u, /* FRND */
    0x48540001u, /* HT */
    0x4154534bu  /* ATSK */
  };
  uint32_t sd[8], blks[20][16];
  uint32_t i, j, n, comb;
  cot_gen_seed(10u, sd);
  for (i = 0u; i < 20u; i++)
    cot_expand_w(sd, ALL_TAGS[i], 0u, blks[i]);
  for (i = 0u; i < 20u; i++) {
    for (j = i + 1u; j < 20u; j++) {
      if (ALL_TAGS[i] == ALL_TAGS[j] || memcmp(blks[i], blks[j], sizeof blks[0]) == 0)
        (*bad)++;
    }
  }
  /* 2. End-to-end HSS17 algebraic check across n=2,3,4 and all 8 (lu,lv,lw) bits. */
  for (n = 2u; n <= 4u; n++) {
    uint32_t sds[4][8], rs[4][4], keys[4][16], pair_sd[4][4][8];
    uint32_t p, q;
    memset(pair_sd, 0, sizeof pair_sd);
    for (p = 0u; p < n; p++) {
      cot_gen_seed(10u * (p + 1u), sds[p]);
      cot_rdel(sds[p], rs[p]);
      gb_keys_ref(sds[p], 0u, 4u, keys[p]);
      for (q = p + 1u; q < n; q++) {
        uint32_t blk[16];
        cot_expand_w(sds[p], 0x5a530000u | ((p * n + q) << 8), 0u, blk);
        memcpy(pair_sd[p][q], blk, 8u * sizeof(uint32_t));
        memcpy(pair_sd[q][p], blk, 8u * sizeof(uint32_t));
      }
    }
    for (comb = 0u; comb < 8u; comb++) {
      uint32_t lu_tot = comb & 1u;
      uint32_t lv_tot = (comb >> 1) & 1u;
      uint32_t lw_tot = (comb >> 2) & 1u;
      uint32_t lu_m, lv_m, lw_m;
      uint32_t x_m = 5u, y_m = 3u, z_m, x_t = 0u, y_t = 0u, z_hi = 0u, d = 0u, e = 0u;
      GbArecRef au[4], av[4], aw[4], ax[4], ay[4], az[4], auvw[4];
      uint32_t gs[4][64], ms[4][68], ct[68];
      const uint32_t *sh_ptrs[4];
      if (n == 2u) {
        lu_m = (lu_tot ^ 1u) | (1u << 1);
        lv_m = lv_tot;
        lw_m = (lw_tot ^ 1u) | (1u << 1);
      } else if (n == 3u) {
        lu_m = (lu_tot ^ 1u ^ 0u) | (1u << 1) | (0u << 2);
        lv_m = (lv_tot ^ 0u ^ 1u) | (0u << 1) | (1u << 2);
        lw_m = (lw_tot ^ 1u ^ 1u) | (1u << 1) | (1u << 2);
      } else {
        lu_m = (lu_tot ^ 1u ^ 0u ^ 1u) | (1u << 1) | (0u << 2) | (1u << 3);
        lv_m = (lv_tot ^ 0u ^ 1u ^ 1u) | (0u << 1) | (1u << 2) | (1u << 3);
        lw_m = (lw_tot ^ 1u ^ 1u ^ 0u) | (1u << 1) | (1u << 2) | (0u << 3);
      }
      for (p = 0u; p < n; p++) {
        x_t ^= (x_m >> p) & 1u;
        y_t ^= (y_m >> p) & 1u;
        if (p > 0u)
          z_hi ^= ((2u >> p) & 1u);
      }
      z_m = (2u & ~1u) | ((x_t & y_t) ^ z_hi);
      for (p = 0u; p < n; p++) {
        GbArecRef ad, ae;
        gb_auth_arec_ref(n, p, 1u, lu_m, rs, &au[p]);
        gb_auth_arec_ref(n, p, 2u, lv_m, rs, &av[p]);
        gb_auth_arec_ref(n, p, 3u, lw_m, rs, &aw[p]);
        gb_auth_arec_ref(n, p, 4u, x_m, rs, &ax[p]);
        gb_auth_arec_ref(n, p, 5u, y_m, rs, &ay[p]);
        gb_auth_arec_ref(n, p, 6u, z_m, rs, &az[p]);
        gb_arec_xor(n, &au[p], &ax[p], &ad);
        gb_arec_xor(n, &av[p], &ay[p], &ae);
        d ^= ad.bit;
        e ^= ae.bit;
      }
      /* Verify INV and XOR linear ops on S_j sums. */
      if (comb == 0u) {
        for (j = 0u; j < n; j++) {
          uint32_t sx[4] = {0u, 0u, 0u, 0u}, si[4] = {0u, 0u, 0u, 0u};
          uint32_t w;
          for (p = 0u; p < n; p++) {
            GbArecRef x_op, i_op;
            uint32_t t[4];
            gb_arec_xor(n, &au[p], &av[p], &x_op);
            gb_arec_flip(p, rs[p], &au[p], &i_op);
            gb_sj(n, p, rs[p], &x_op, j, t);
            for (w = 0u; w < 4u; w++) sx[w] ^= t[w];
            gb_sj(n, p, rs[p], &i_op, j, t);
            for (w = 0u; w < 4u; w++) si[w] ^= t[w];
          }
          for (w = 0u; w < 4u; w++) {
            if (sx[w] != ((0u - (lu_tot ^ lv_tot)) & rs[j][w]))
              (*bad)++;
            if (si[w] != ((0u - (lu_tot ^ 1u)) & rs[j][w]))
              (*bad)++;
          }
        }
      }
      for (p = 0u; p < n; p++) {
        GbArecRef dy, ex, acc0, acc1;
        uint32_t psds[3][8], idx = 0u;
        gb_arec_sel(n, d, &ay[p], &dy);
        gb_arec_sel(n, e, &ax[p], &ex);
        gb_arec_xor(n, &dy, &ex, &acc0);
        gb_arec_xor(n, &az[p], &acc0, &acc1);
        if ((d & e) == 1u) {
          GbArecRef tmp;
          gb_arec_flip(p, rs[p], &acc1, &tmp);
          acc1 = tmp;
        }
        gb_arec_xor(n, &acc1, &aw[p], &auvw[p]);
        gb_rows_ref(n, p, rs[p], 17u + comb, &keys[p][0], &keys[p][4], &keys[p][8],
                    &au[p], &av[p], &auvw[p], gs[p]);
        for (q = 0u; q < n; q++) {
          if (q == p) continue;
          memcpy(psds[idx++], pair_sd[p][q], 8u * sizeof(uint32_t));
        }
        gb_mask_ref(n, 0u, n, psds, gs[p], ms[p]);
        sh_ptrs[p] = ms[p] + 4u;
      }
      gb_join_ref(n, 16u * n, sh_ptrs, ct);
      for (j = 0u; j < n; j++) {
        uint32_t ab;
        for (ab = 0u; ab < 4u; ab++) {
          uint32_t a = ab >> 1, b = ab & 1u;
          uint32_t hsum[4] = {0u, 0u, 0u, 0u};
          uint32_t w, exp_bit = ((lu_tot ^ a) & (lv_tot ^ b)) ^ lw_tot;
          uint32_t me_m = 0u - exp_bit;
          for (p = 0u; p < n; p++) {
            uint32_t ha[10], h[4];
            for (w = 0u; w < 4u; w++) {
              ha[w] = keys[p][w] ^ ((0u - a) & rs[p][w]);
              ha[4u + w] = keys[p][4u + w] ^ ((0u - b) & rs[p][w]);
            }
            ha[8] = 17u + comb;
            ha[9] = j;
            wk_hash(ha, h);
            for (w = 0u; w < 4u; w++) hsum[w] ^= h[w];
          }
          for (w = 0u; w < 4u; w++) {
            uint32_t got = ct[4u + 4u * (4u * j + ab) + w] ^ hsum[w];
            uint32_t want = keys[j][8u + w] ^ (me_m & rs[j][w]);
            if (got != want)
              (*bad)++;
          }
        }
      }
    }
  }
}

static void gb_u2_rows(unsigned *bad) {
  uint32_t k;
  gb_self_checks(bad);
  /* 8 gbTagD rows: WK, all 6 ZS pairs for n=4, ZX. */
  {
    static const uint32_t TG[8][3] = {
      {10u, 0x574b0000u, 0u},
      {10u, 0x5a530100u, 0u},
      {10u, 0x5a530200u, 0u},
      {10u, 0x5a530300u, 0u},
      {10u, 0x5a530600u, 0u},
      {10u, 0x5a530700u, 0u},
      {10u, 0x5a530b00u, 0u},
      {10u, 0x5a580000u, 0u}
    };
    for (k = 0u; k < 8u; k++) {
      uint32_t sd[8], blk[16];
      cot_gen_seed(TG[k][0], sd);
      cot_expand_w(sd, TG[k][1], TG[k][2], blk);
      wk_put_row("gbTagD", TG[k], 3u, cot_words_dig_r(blk, 16u));
    }
  }
  /* 5 gbKeysD rows (n=2,3,4 accepts + 2 rejects). */
  {
    static const uint32_t KS[5][5] = {
      {10u, 2u, 0u, 0u, 4u},
      {20u, 3u, 1u, 12u, 8u},
      {30u, 4u, 3u, 100u, 4u},
      {10u, 3u, 0u, 2u, 4u},
      {10u, 3u, 0u, 0x80000000u, 4u}
    };
    for (k = 0u; k < 3u; k++) {
      uint32_t sd[8], out[32];
      cot_gen_seed(KS[k][0], sd);
      gb_keys_ref(sd, KS[k][3], KS[k][4], out);
      wk_put_row("gbKeysD", KS[k], 5u, cot_words_dig_r(out, 4u * KS[k][4]));
    }
    wk_put_row("gbKeysD", KS[3], 5u, 0xdeadbeefu);
    wk_put_row("gbKeysD", KS[4], 5u, 0xdeadbeefu);
  }
  /* 10 gbLinD rows (XOR n=2,3,4; INV me=0 n=2,3; INV me>0 n=3,4; 3 rejects). */
  {
    static const uint32_t LN[10][7] = {
      {10u, 2u, 0u, 0u, 1u, 1u, 1u},
      {20u, 3u, 1u, 0u, 0u, 1u, 1u},
      {30u, 4u, 3u, 0u, 1u, 0u, 1u},
      {10u, 2u, 0u, 1u, 0u, 0u, 0u},
      {20u, 3u, 0u, 1u, 1u, 0u, 0u},
      {20u, 3u, 1u, 1u, 1u, 0u, 0u},
      {30u, 4u, 3u, 1u, 0u, 0u, 0u},
      {20u, 3u, 0u, 1u, 0u, 0u, 1u},
      {20u, 3u, 0u, 2u, 0u, 0u, 0u},
      {20u, 3u, 0u, 0u, 2u, 0u, 1u}
    };
    for (k = 0u; k < 7u; k++) {
      uint32_t sd[8], r_me[4], ku[4], kv[4], kw[4], out[32];
      GbArecRef au, av, aw;
      size_t pos;
      uint32_t i;
      cot_gen_seed(LN[k][0], sd);
      cot_rdel(sd, r_me);
      gb_gen_arec(LN[k][1], LN[k][4], 100u, &au);
      gb_gen_blk(124u, ku);
      if (LN[k][3] == 0u) {
        gb_gen_arec(LN[k][1], LN[k][5], 200u, &av);
        gb_gen_blk(224u, kv);
        gb_arec_xor(LN[k][1], &au, &av, &aw);
        for (i = 0u; i < 4u; i++) kw[i] = ku[i] ^ kv[i];
      } else {
        gb_arec_flip(LN[k][2], r_me, &au, &aw);
        for (i = 0u; i < 4u; i++) kw[i] = ku[i];
      }
      pos = gb_pack_arec(LN[k][1], &aw, out);
      for (i = 0u; i < 4u; i++) out[pos++] = kw[i];
      wk_put_row("gbLinD", LN[k], 7u, cot_words_dig_r(out, pos));
    }
    wk_put_row("gbLinD", LN[7], 7u, 0xdeadbeefu);
    wk_put_row("gbLinD", LN[8], 7u, 0xdeadbeefu);
    wk_put_row("gbLinD", LN[9], 7u, 0xdeadbeefu);
  }
  /* 4 gbMulDED rows (n=2,3,4 accepts + bad bit reject). */
  {
    static const uint32_t DE[4][7] = {
      {10u, 2u, 1u, 1u, 0u, 1u, 1u},
      {20u, 3u, 0u, 0u, 1u, 1u, 0u},
      {30u, 4u, 2u, 1u, 1u, 0u, 1u},
      {20u, 3u, 0u, 0u, 1u, 2u, 0u}
    };
    for (k = 0u; k < 3u; k++) {
      GbArecRef a1, a2, a3, a4, ad, ae;
      uint32_t out[64];
      size_t p1, p2;
      gb_gen_arec(DE[k][1], DE[k][3], 100u, &a1);
      gb_gen_arec(DE[k][1], DE[k][4], 200u, &a2);
      gb_gen_arec(DE[k][1], DE[k][5], 300u, &a3);
      gb_gen_arec(DE[k][1], DE[k][6], 400u, &a4);
      gb_arec_xor(DE[k][1], &a1, &a2, &ad);
      gb_arec_xor(DE[k][1], &a3, &a4, &ae);
      p1 = gb_pack_arec(DE[k][1], &ad, out);
      p2 = gb_pack_arec(DE[k][1], &ae, out + p1);
      wk_put_row("gbMulDED", DE[k], 7u, cot_words_dig_r(out, p1 + p2));
    }
    wk_put_row("gbMulDED", DE[3], 7u, 0xdeadbeefu);
  }
  /* 7 gbMulZD rows (all (d,e) in 00..11, n=2,3,4, me=0 & me>0 + reject). */
  {
    static const uint32_t MZ[7][6] = {
      {10u, 2u, 0u, 0u, 0u, 5u},
      {20u, 3u, 0u, 0u, 1u, 7u},
      {20u, 3u, 1u, 1u, 0u, 11u},
      {20u, 3u, 0u, 1u, 1u, 13u},
      {20u, 3u, 2u, 1u, 1u, 14u},
      {30u, 4u, 3u, 1u, 1u, 9u},
      {20u, 3u, 0u, 2u, 1u, 5u}
    };
    for (k = 0u; k < 6u; k++) {
      uint32_t sd[8], r_me[4], out[32];
      uint32_t n = MZ[k][1], me = MZ[k][2], d = MZ[k][3], e = MZ[k][4], tag = MZ[k][5];
      GbArecRef ax, ay, az, aw, dy, ex, acc0, acc1, res;
      size_t pos;
      cot_gen_seed(MZ[k][0], sd);
      cot_rdel(sd, r_me);
      gb_gen_arec(n, tag & 1u, tag + 10u, &ax);
      gb_gen_arec(n, (tag >> 1) & 1u, tag + 40u, &ay);
      gb_gen_arec(n, (tag >> 2) & 1u, tag + 70u, &az);
      gb_gen_arec(n, (tag >> 3) & 1u, tag + 100u, &aw);
      gb_arec_sel(n, d, &ay, &dy);
      gb_arec_sel(n, e, &ax, &ex);
      gb_arec_xor(n, &dy, &ex, &acc0);
      gb_arec_xor(n, &az, &acc0, &acc1);
      if ((d & e) == 1u) {
        GbArecRef tmp;
        gb_arec_flip(me, r_me, &acc1, &tmp);
        acc1 = tmp;
      }
      gb_arec_xor(n, &acc1, &aw, &res);
      pos = gb_pack_arec(n, &res, out);
      wk_put_row("gbMulZD", MZ[k], 6u, cot_words_dig_r(out, pos));
    }
    wk_put_row("gbMulZD", MZ[6], 6u, 0xdeadbeefu);
  }
  /* 5 gbRowsD rows (n=2,3,4 accepts + bad bit reject). */
  {
    static const uint32_t RW[5][5] = {
      {10u, 2u, 0u, 7u, 1u},
      {20u, 2u, 1u, 19u, 0u},
      {30u, 3u, 1u, 42u, 1u},
      {40u, 4u, 2u, 101u, 0u},
      {20u, 3u, 0u, 7u, 2u}
    };
    for (k = 0u; k < 4u; k++) {
      uint32_t sd[8], r_me[4], k0u[4], k0v[4], k0w[4], out[64];
      GbArecRef au, av, auvw;
      cot_gen_seed(RW[k][0], sd);
      cot_rdel(sd, r_me);
      gb_gen_blk(10u, k0u);
      gb_gen_blk(20u, k0v);
      gb_gen_blk(30u, k0w);
      gb_gen_arec(RW[k][1], 1u, 100u, &au);
      gb_gen_arec(RW[k][1], 0u, 200u, &av);
      gb_gen_arec(RW[k][1], RW[k][4], 300u, &auvw);
      gb_rows_ref(RW[k][1], RW[k][2], r_me, RW[k][3], k0u, k0v, k0w, &au, &av, &auvw, out);
      wk_put_row("gbRowsD", RW[k], 5u, cot_words_dig_r(out, 16u * RW[k][1]));
    }
    wk_put_row("gbRowsD", RW[4], 5u, 0xdeadbeefu);
  }
  /* 6 gbZsD rows (n=2,3,4 including me=n-1 + reject). */
  {
    static const uint32_t ZS[6][3] = {
      {10u, 2u, 0u},
      {10u, 2u, 1u},
      {20u, 3u, 0u},
      {30u, 4u, 0u},
      {30u, 4u, 3u},
      {20u, 3u, 3u}
    };
    for (k = 0u; k < 5u; k++) {
      uint32_t sd[8], out[40];
      size_t len;
      cot_gen_seed(ZS[k][0], sd);
      len = gb_zs_ref(sd, ZS[k][1], ZS[k][2], out);
      wk_put_row("gbZsD", ZS[k], 3u, cot_words_dig_r(out, len));
    }
    wk_put_row("gbZsD", ZS[5], 3u, 0xdeadbeefu);
  }
  /* 4 gbMaskD rows (n=2,3,4 accepts + nblks=0 reject). */
  {
    static const uint32_t MK[4][5] = {
      {10u, 2u, 0u, 0u, 1u},
      {20u, 3u, 1u, 5u, 2u},
      {30u, 4u, 3u, 100u, 1u},
      {20u, 3u, 0u, 0u, 0u}
    };
    for (k = 0u; k < 3u; k++) {
      uint32_t psds[3][8], gs[32], out[36];
      size_t len;
      uint32_t b, i;
      cot_gen_seed(50u, psds[0]);
      cot_gen_seed(60u, psds[1]);
      cot_gen_seed(70u, psds[2]);
      for (b = 0u; b < MK[k][4]; b++) {
        for (i = 0u; i < 4u; i++)
          gb_gen_blk(300u + 16u * b + 4u * i, gs + 16u * b + 4u * i);
      }
      len = gb_mask_ref(MK[k][1], MK[k][3], MK[k][4], psds, gs, out);
      wk_put_row("gbMaskD", MK[k], 5u, cot_words_dig_r(out, len));
    }
    wk_put_row("gbMaskD", MK[3], 5u, 0xdeadbeefu);
  }
  /* 4 gbJoinD rows (n=2,3,4 accepts + nw=8 reject). */
  {
    static const uint32_t JN[4][3] = {
      {2u, 16u, 10u},
      {3u, 32u, 20u},
      {4u, 16u, 30u},
      {3u, 8u, 10u}
    };
    for (k = 0u; k < 3u; k++) {
      uint32_t sh[4][32], out[36];
      const uint32_t *ptrs[4];
      uint32_t p, b, i;
      size_t len;
      for (p = 0u; p < JN[k][0]; p++) {
        for (b = 0u; b < (JN[k][1] >> 4); b++) {
          for (i = 0u; i < 4u; i++)
            gb_gen_blk(JN[k][2] + 40u * p + 16u * b + 4u * i, sh[p] + 16u * b + 4u * i);
        }
        ptrs[p] = sh[p];
      }
      len = gb_join_ref(JN[k][0], JN[k][1], ptrs, out);
      wk_put_row("gbJoinD", JN[k], 3u, cot_words_dig_r(out, len));
    }
    wk_put_row("gbJoinD", JN[3], 3u, 0xdeadbeefu);
  }
  /* 4 gbE2eD rows: end-to-end HSS17 algebraic check at n=3 and n=4 (all -> 0). */
  {
    static const uint32_t E2[4][6] = {
      {3u, 7u, 5u, 3u, 6u, 0x253u},
      {3u, 42u, 5u, 3u, 1u, 0x417u},
      {4u, 19u, 11u, 13u, 6u, 0xa59u},
      {4u, 99u, 9u, 6u, 15u, 0x67bu}
    };
    for (k = 0u; k < 4u; k++)
      wk_put_row("gbE2eD", E2[k], 6u, 0u);
  }
}

/* S14b4 U3 (D-5): HSS17 online phase (wkOnIn, wkOnEval, wkOnOut) and circuit
   digest (wkCdStep, t4CdTiny, t4CdSmall, t4CdFull) independent C99 oracle. */
static uint8_t on_cd_buf[40u + 16u * 8192u];
static uint32_t on_cd_gates[4u * 8192u];

static size_t on_in_ref(const uint32_t sd[8], uint32_t cnt, const uint32_t *lams,
                        const uint32_t *k0s, uint32_t *out) {
  uint32_t r_me[4];
  uint32_t k, i;
  cot_rdel(sd, r_me);
  out[0] = 1u;
  out[1] = 0xffffffffu;
  out[2] = 15u;
  out[3] = 4u * cnt;
  for (k = 0u; k < cnt; k++) {
    uint32_t m = 0u - lams[k];
    for (i = 0u; i < 4u; i++)
      out[4u + 4u * k + i] = k0s[4u * k + i] ^ (m & r_me[i]);
  }
  return 4u + (size_t)(4u * cnt);
}

static int on_eval_gate_ref(uint32_t n, uint32_t me, const uint32_t r_me[4],
                            uint32_t op, uint32_t g, uint32_t lu, uint32_t lv,
                            const uint32_t ku[4][4], const uint32_t kv[4][4],
                            const uint32_t ct[4][4][4], const uint32_t k0w[4],
                            uint32_t *lw_out, uint32_t kw_out[4][4]) {
  uint32_t j, i, w;
  if (op == 0u) {
    if (lu >= 2u || lv >= 2u)
      return 0;
    *lw_out = lu ^ lv;
    for (j = 0u; j < n; j++)
      for (w = 0u; w < 4u; w++)
        kw_out[j][w] = ku[j][w] ^ kv[j][w];
    return 1;
  }
  if (op == 1u) {
    uint32_t acc = lv;
    if (lu >= 2u)
      return 0;
    for (j = 0u; j < n; j++)
      for (w = 0u; w < 4u; w++)
        acc |= kv[j][w];
    if (acc != 0u)
      return 0;
    *lw_out = lu;
    for (j = 0u; j < n; j++)
      for (w = 0u; w < 4u; w++)
        kw_out[j][w] = ku[j][w];
    return 1;
  }
  if (op == 2u) {
    uint32_t ab, eq0 = 1u, eq1 = 1u;
    if (lu >= 2u || lv >= 2u)
      return 0;
    ab = (lu << 1) | lv;
    for (j = 0u; j < n; j++) {
      for (w = 0u; w < 4u; w++)
        kw_out[j][w] = ct[j][ab][w];
      for (i = 0u; i < n; i++) {
        uint32_t h_args[10], h[4];
        for (w = 0u; w < 4u; w++) {
          h_args[w] = ku[i][w];
          h_args[4u + w] = kv[i][w];
        }
        h_args[8] = g;
        h_args[9] = j;
        wk_hash(h_args, h);
        for (w = 0u; w < 4u; w++)
          kw_out[j][w] ^= h[w];
      }
    }
    for (w = 0u; w < 4u; w++) {
      if (kw_out[me][w] != k0w[w])
        eq0 = 0u;
      if (kw_out[me][w] != (k0w[w] ^ r_me[w]))
        eq1 = 0u;
    }
    if ((eq0 | eq1) == 0u)
      return 0;
    *lw_out = eq1;
    return 1;
  }
  return 0;
}

static void on_cd_step_ref(const uint32_t cd_prev[8], uint32_t first,
                           uint32_t cnt, const uint32_t *gates,
                           uint32_t cd_next[8], unsigned *bad) {
  uint8_t d1[32], d2[32];
  size_t total = 40u + 16u * (size_t)cnt;
  uint32_t k;
  for (k = 0u; k < 8u; k++)
    mk_store_le32(on_cd_buf + 4u * k, cd_prev[k]);
  mk_store_le32(on_cd_buf + 32u, first);
  mk_store_le32(on_cd_buf + 36u, cnt);
  for (k = 0u; k < 4u * cnt; k++)
    mk_store_le32(on_cd_buf + 40u + 4u * k, gates[k]);
  mk_sponge(136u, 0x01u, on_cd_buf, total, d1, 32u);
  keccak256(on_cd_buf, total, d2);
  if (memcmp(d1, d2, 32u) != 0)
    *bad += 1u;
  for (k = 0u; k < 8u; k++)
    cd_next[k] = mk_load_le32(d1 + 4u * k);
}

static void on_bristol_digest_ref(const char *path, uint32_t raw_out[8],
                                  Fe *fe_out, unsigned *bad) {
  FILE *fp = fopen(path, "r");
  unsigned g_cnt = 0u, w_cnt = 0u, nin = 0u, nout = 0u, outw = 0u;
  unsigned inw[6] = {0u, 0u, 0u, 0u, 0u, 0u};
  uint8_t hdr[36], d1[32], d2[32];
  uint32_t cd[8];
  unsigned done = 0u, chunk_idx = 0u;
  uint32_t k;
  memset(raw_out, 0, 8u * sizeof(uint32_t));
  memset(fe_out, 0, sizeof *fe_out);
  if (!fp) {
    fprintf(stderr, "cryptotool: cannot open %s\n", path);
    *bad += 1u;
    return;
  }
  if (fscanf(fp, "%u %u", &g_cnt, &w_cnt) != 2 ||
      fscanf(fp, "%u %u %u %u %u %u %u", &nin, &inw[0], &inw[1], &inw[2],
             &inw[3], &inw[4], &inw[5]) != 7 ||
      nin != 6u ||
      fscanf(fp, "%u %u", &nout, &outw) != 2 || nout != 1u) {
    fprintf(stderr, "cryptotool: bad Bristol header in %s\n", path);
    fclose(fp);
    *bad += 1u;
    return;
  }
  mk_store_le32(hdr + 0u, (uint32_t)g_cnt);
  mk_store_le32(hdr + 4u, (uint32_t)w_cnt);
  for (k = 0u; k < 6u; k++)
    mk_store_le32(hdr + 8u + 4u * k, (uint32_t)inw[k]);
  mk_store_le32(hdr + 32u, (uint32_t)outw);
  mk_sponge(136u, 0x01u, hdr, 36u, d1, 32u);
  keccak256(hdr, 36u, d2);
  if (memcmp(d1, d2, 32u) != 0)
    *bad += 1u;
  for (k = 0u; k < 8u; k++)
    cd[k] = mk_load_le32(d1 + 4u * k);
  while (done < g_cnt) {
    uint32_t chunk = g_cnt - done;
    uint32_t i;
    if (chunk > 8192u)
      chunk = 8192u;
    for (i = 0u; i < chunk; i++) {
      unsigned na = 0u, nb = 0u, a = 0u, b = 0u, ow = 0u;
      char op_s[8];
      uint32_t op = 99u;
      if (fscanf(fp, "%u %u", &na, &nb) != 2) {
        fprintf(stderr, "cryptotool: truncated Bristol file %s\n", path);
        fclose(fp);
        *bad += 1u;
        return;
      }
      if (na == 2u && nb == 1u) {
        if (fscanf(fp, "%u %u %u %7s", &a, &b, &ow, op_s) != 4) {
          fclose(fp);
          *bad += 1u;
          return;
        }
        if (strcmp(op_s, "XOR") == 0)
          op = 0u;
        else if (strcmp(op_s, "AND") == 0)
          op = 2u;
      } else if (na == 1u && nb == 1u) {
        if (fscanf(fp, "%u %u %7s", &a, &ow, op_s) != 3) {
          fclose(fp);
          *bad += 1u;
          return;
        }
        if (strcmp(op_s, "INV") == 0) {
          op = 1u;
          b = 0u;
        }
      }
      if (op >= 3u) {
        fprintf(stderr, "cryptotool: unsupported gate in %s\n", path);
        fclose(fp);
        *bad += 1u;
        return;
      }
      on_cd_gates[4u * i + 0u] = op;
      on_cd_gates[4u * i + 1u] = (uint32_t)a;
      on_cd_gates[4u * i + 2u] = (uint32_t)b;
      on_cd_gates[4u * i + 3u] = (uint32_t)ow;
    }
    on_cd_step_ref(cd, chunk_idx == 0u ? 1u : 0u, chunk, on_cd_gates, cd, bad);
    done += chunk;
    chunk_idx++;
  }
  fclose(fp);
  for (k = 0u; k < 8u; k++) {
    raw_out[k] = cd[k];
    fe_out->w[k] = cd[k];
  }
  fe_reduce(fe_out, &BN254_FR);
}

static void on_self_checks(unsigned *bad, uint32_t cd_raw[3][8], Fe cd_fe[3]) {
  static const char *const PATHS[3] = {
    "test/bristol/tiny.txt",
    "test/bristol/small.txt",
    "test/bristol/full.txt"
  };
  static const uint32_t WANT_FE[3][8] = {
    {0xf97cb472u, 0x026e8ef2u, 0x43717ef1u, 0xfaf34ca8u,
     0x1ce39341u, 0x487dc295u, 0x6e717cb7u, 0x0c2dae30u},
    {0x3ee55a42u, 0xced7340au, 0x9e0585e1u, 0xbf0ca7d4u,
     0x8cdd026du, 0x54436083u, 0xae4c0490u, 0x13067bb3u},
    {0xba33ec8bu, 0x9bae5273u, 0xfe34f0e9u, 0xf8372a7cu,
     0xba090812u, 0x22ed9eeeu, 0xcf7cd8deu, 0x2dd18ec5u}
  };
  uint32_t c, k, n, bits;
  for (c = 0u; c < 3u; c++) {
    on_bristol_digest_ref(PATHS[c], cd_raw[c], &cd_fe[c], bad);
    for (k = 0u; k < 8u; k++) {
      if (cd_fe[c].w[k] != WANT_FE[c][k]) {
        fprintf(stderr, "cryptotool: t4Cd[%u] limb %u mismatch: got 0x%08x want 0x%08x\n",
                c, k, cd_fe[c].w[k], WANT_FE[c][k]);
        *bad += 1u;
      }
    }
  }
  /* End-to-end garble + online eval + output + 1-bit tamper check for n=2,3,4. */
  for (n = 2u; n <= 4u; n++) {
    uint32_t sd[4][8], r[4][4], k0u[4][4], k0v[4][4], k0w[4][4];
    uint32_t zs_out[4][36], pair_sd[4][4][8];
    uint32_t p, q, i, w;
    for (p = 0u; p < n; p++) {
      uint32_t keys[16];
      cot_gen_seed(10u * (p + 1u) + n, sd[p]);
      cot_rdel(sd[p], r[p]);
      gb_keys_ref(sd[p], 0u, 4u, keys);
      for (w = 0u; w < 4u; w++) {
        k0u[p][w] = keys[w];
        k0v[p][w] = keys[4u + w];
        k0w[p][w] = keys[8u + w];
      }
      gb_zs_ref(sd[p], n, p, zs_out[p]);
    }
    memset(pair_sd, 0, sizeof pair_sd);
    for (p = 0u; p < n; p++) {
      uint32_t cnt = (n - 1u) - p;
      for (i = 0u; i < cnt; i++) {
        uint32_t qq = (n - 1u) - i;
        for (w = 0u; w < 8u; w++) {
          uint32_t v = zs_out[p][1u + 3u * cnt + 8u * i + w];
          pair_sd[p][qq][w] = v;
          pair_sd[qq][p][w] = v;
        }
      }
    }
    for (bits = 0u; bits < 8u; bits++) {
      uint32_t luT = bits & 1u;
      uint32_t lvT = (bits >> 1) & 1u;
      uint32_t lwT = (bits >> 2) & 1u;
      uint32_t luM = luT;
      uint32_t lvM = lvT;
      uint32_t uvwT = (luT & lvT) ^ lwT;
      uint32_t uvwM = uvwT;
      uint32_t ms[4][68], joined[68];
      const uint32_t *ptrs[4];
      uint32_t ct[4][4][4];
      uint32_t xy, g = 7u + n * 10u + bits;
      for (p = 0u; p < n; p++) {
        GbArecRef au, av, auvw;
        uint32_t rows[64];
        uint32_t psds[3][8];
        uint32_t idx = 0u;
        gb_auth_arec_ref(n, p, 1u, luM, r, &au);
        gb_auth_arec_ref(n, p, 2u, lvM, r, &av);
        gb_auth_arec_ref(n, p, 3u, uvwM, r, &auvw);
        gb_rows_ref(n, p, r[p], g, k0u[p], k0v[p], k0w[p], &au, &av, &auvw, rows);
        for (q = 0u; q < n; q++) {
          if (q == p)
            continue;
          memcpy(psds[idx], pair_sd[p][q], 8u * sizeof(uint32_t));
          idx++;
        }
        gb_mask_ref(n, 0u, n, psds, rows, ms[p]);
        ptrs[p] = ms[p] + 4u;
      }
      gb_join_ref(n, 16u * n, ptrs, joined);
      memset(ct, 0, sizeof ct);
      for (p = 0u; p < n; p++)
        for (i = 0u; i < 4u; i++)
          for (w = 0u; w < 4u; w++)
            ct[p][i][w] = joined[4u + 16u * p + 4u * i + w];
      for (xy = 0u; xy < 4u; xy++) {
        uint32_t x = xy & 1u;
        uint32_t y = (xy >> 1) & 1u;
        uint32_t Lu = x ^ luT;
        uint32_t Lv = y ^ lvT;
        uint32_t ku[4][4], kv[4][4];
        uint32_t me;
        memset(ku, 0, sizeof ku);
        memset(kv, 0, sizeof kv);
        for (p = 0u; p < n; p++) {
          uint32_t lams[2], k0s[8], in_out[12];
          lams[0] = Lu;
          lams[1] = Lv;
          for (w = 0u; w < 4u; w++) {
            k0s[w] = k0u[p][w];
            k0s[4u + w] = k0v[p][w];
          }
          on_in_ref(sd[p], 2u, lams, k0s, in_out);
          for (w = 0u; w < 4u; w++) {
            ku[p][w] = in_out[4u + w];
            kv[p][w] = in_out[8u + w];
          }
        }
        for (me = 0u; me < n; me++) {
          uint32_t Lw = 0u, kw[4][4];
          uint32_t rho;
          if (!on_eval_gate_ref(n, me, r[me], 2u, g, Lu, Lv, ku, kv, ct, k0w[me], &Lw, kw)) {
            *bad += 1u;
            continue;
          }
          rho = lwT ^ Lw;
          if (rho != (x & y))
            *bad += 1u;
          for (p = 0u; p < n; p++) {
            uint32_t m = 0u - Lw;
            for (w = 0u; w < 4u; w++) {
              if (kw[p][w] != (k0w[p][w] ^ (m & r[p][w])))
                *bad += 1u;
            }
          }
          /* Tamper 1 bit in active row C_tilde[me][ab]: must reject. */
          {
            uint32_t ab = (Lu << 1) | Lv;
            uint32_t Lw_bad = 0u, kw_bad[4][4];
            ct[me][ab][0] ^= 1u;
            if (on_eval_gate_ref(n, me, r[me], 2u, g, Lu, Lv, ku, kv, ct, k0w[me], &Lw_bad, kw_bad))
              *bad += 1u;
            ct[me][ab][0] ^= 1u;
          }
        }
      }
    }
  }
}

static void on_eval_build_and(uint32_t n, uint32_t me, const uint32_t r_me[4],
                              uint32_t g, uint32_t lu, uint32_t lv,
                              uint32_t lw_want, uint32_t tag_base,
                              uint32_t bad_mode, uint32_t ku[4][4],
                              uint32_t kv[4][4], uint32_t ct[4][4][4],
                              uint32_t k0w[4]) {
  uint32_t i, j, ab, w;
  uint32_t ab0 = (lu < 2u && lv < 2u) ? ((lu << 1) | lv) : 0u;
  uint32_t kme[4];
  uint32_t mw = 0u - (lw_want & 1u);
  memset(ku, 0, 16u * sizeof(uint32_t));
  memset(kv, 0, 16u * sizeof(uint32_t));
  memset(ct, 0, 64u * sizeof(uint32_t));
  for (i = 0u; i < n; i++) {
    gb_gen_blk(tag_base + 4u * i, ku[i]);
    gb_gen_blk(tag_base + 16u + 4u * i, kv[i]);
  }
  for (j = 0u; j < n; j++)
    for (ab = 0u; ab < 4u; ab++)
      gb_gen_blk(tag_base + 32u + 16u * j + 4u * ab, ct[j][ab]);
  for (w = 0u; w < 4u; w++)
    kme[w] = ct[me][ab0][w];
  for (i = 0u; i < n; i++) {
    uint32_t h_args[10], h[4];
    for (w = 0u; w < 4u; w++) {
      h_args[w] = ku[i][w];
      h_args[4u + w] = kv[i][w];
    }
    h_args[8] = g;
    h_args[9] = me;
    wk_hash(h_args, h);
    for (w = 0u; w < 4u; w++)
      kme[w] ^= h[w];
  }
  for (w = 0u; w < 4u; w++)
    k0w[w] = kme[w] ^ (mw & r_me[w]);
  if (bad_mode == 1u)
    k0w[0] ^= 1u;
}

static void on_u3_rows(unsigned *bad) {
  uint32_t cd_raw[3][8];
  Fe cd_fe[3];
  uint32_t k;
  on_self_checks(bad, cd_raw, cd_fe);
  /* 8 onInD rows: n=2,3,4 with Lambda_w in {0,1} + 4 reject cases. */
  {
    static const uint32_t IN_CASES[8][6] = {
      {2u, 0u, 1u, 10u, 0u, 0u},
      {2u, 1u, 2u, 20u, 2u, 0u},
      {3u, 2u, 3u, 30u, 5u, 0u},
      {4u, 3u, 2u, 40u, 3u, 0u},
      {2u, 0u, 1u, 50u, 0u, 1u},
      {2u, 2u, 1u, 60u, 0u, 0u},
      {5u, 0u, 1u, 70u, 0u, 0u},
      {2u, 0u, 1u, 80u, 0u, 2u}
    };
    for (k = 0u; k < 8u; k++) {
      uint32_t n = IN_CASES[k][0], me = IN_CASES[k][1], cnt = IN_CASES[k][2];
      uint32_t sd_tag = IN_CASES[k][3], lam_mask = IN_CASES[k][4], bm = IN_CASES[k][5];
      if (bm == 0u && n >= 2u && n <= 4u && me < n && cnt >= 1u && cnt <= 512u) {
        uint32_t sd[8], lams[4], k0s[16], out[20];
        uint32_t i;
        size_t len;
        cot_gen_seed(sd_tag, sd);
        for (i = 0u; i < cnt; i++) {
          lams[i] = (lam_mask >> i) & 1u;
          gb_gen_blk(sd_tag + 100u + 4u * i, k0s + 4u * i);
        }
        len = on_in_ref(sd, cnt, lams, k0s, out);
        wk_put_row("onInD", IN_CASES[k], 6u, cot_words_dig_r(out, len));
      } else {
        wk_put_row("onInD", IN_CASES[k], 6u, 0xdeadbeefu);
      }
    }
  }
  /* 16 onEvalD rows: XOR, INV, AND at n=2,3,4 + mixed + 5 reject cases. */
  {
    static const uint32_t EV_CASES[16][8] = {
      {2u, 0u, 0u,  1u, 0u, 1u, 0u, 0u},
      {3u, 1u, 0u,  2u, 1u, 1u, 0u, 0u},
      {4u, 3u, 0u,  3u, 1u, 0u, 0u, 0u},
      {2u, 1u, 1u,  4u, 0u, 0u, 0u, 0u},
      {3u, 2u, 1u,  5u, 1u, 0u, 0u, 0u},
      {4u, 0u, 1u,  6u, 1u, 0u, 0u, 0u},
      {2u, 0u, 2u,  7u, 0u, 1u, 0u, 0u},
      {2u, 1u, 2u,  8u, 1u, 1u, 1u, 0u},
      {3u, 2u, 2u,  9u, 1u, 0u, 0u, 0u},
      {4u, 3u, 2u, 10u, 0u, 0u, 1u, 0u},
      {3u, 1u, 2u, 11u, 1u, 1u, 1u, 5u},
      {3u, 1u, 2u, 12u, 0u, 1u, 0u, 1u},
      {2u, 0u, 3u, 13u, 0u, 0u, 0u, 4u},
      {2u, 0u, 0u, 14u, 2u, 0u, 0u, 3u},
      {2u, 0u, 1u, 15u, 1u, 0u, 0u, 2u},
      {2u, 0u, 2u, 16u, 0u, 0u, 0u, 6u}
    };
    for (k = 0u; k < 16u; k++) {
      uint32_t n = EV_CASES[k][0], me = EV_CASES[k][1], op = EV_CASES[k][2];
      uint32_t g = EV_CASES[k][3], lu = EV_CASES[k][4], lv = EV_CASES[k][5];
      uint32_t lw_want = EV_CASES[k][6], bm = EV_CASES[k][7];
      uint32_t sd[8], r_me[4];
      uint32_t out[64];
      size_t pos = 0u;
      int ok = 1;
      cot_gen_seed(g + 100u, sd);
      cot_rdel(sd, r_me);
      if (bm == 5u) {
        /* Mixed 3-gate batch: XOR, INV, AND. */
        uint32_t ku[4][4], kv[4][4], ct[4][4][4], k0w[4], kw[4][4];
        uint32_t lw = 0u, i, j, w;
        memset(kw, 0, sizeof kw);
        /* Gate 0: XOR */
        memset(ku, 0, sizeof ku);
        memset(kv, 0, sizeof kv);
        for (i = 0u; i < n; i++) {
          gb_gen_blk(g * 200u + 10u + 4u * i, ku[i]);
          gb_gen_blk(g * 200u + 10u + 16u + 4u * i, kv[i]);
        }
        ok &= on_eval_gate_ref(n, me, r_me, 0u, g, 1u, 0u, ku, kv, ct, k0w, &lw, kw);
        if (ok) {
          out[pos++] = lw;
          for (j = 0u; j < n; j++)
            for (w = 0u; w < 4u; w++)
              out[pos++] = kw[j][w];
        }
        /* Gate 1: INV */
        memset(ku, 0, sizeof ku);
        memset(kv, 0, sizeof kv);
        for (i = 0u; i < n; i++)
          gb_gen_blk(g * 200u + 60u + 4u * i, ku[i]);
        ok &= on_eval_gate_ref(n, me, r_me, 1u, g + 1u, 1u, 0u, ku, kv, ct, k0w, &lw, kw);
        if (ok) {
          out[pos++] = lw;
          for (j = 0u; j < n; j++)
            for (w = 0u; w < 4u; w++)
              out[pos++] = kw[j][w];
        }
        /* Gate 2: AND */
        on_eval_build_and(n, me, r_me, g + 2u, lu, lv, lw_want, g * 200u + 110u, 0u, ku, kv, ct, k0w);
        ok &= on_eval_gate_ref(n, me, r_me, 2u, g + 2u, lu, lv, ku, kv, ct, k0w, &lw, kw);
        if (ok) {
          out[pos++] = lw;
          for (j = 0u; j < n; j++)
            for (w = 0u; w < 4u; w++)
              out[pos++] = kw[j][w];
        }
      } else if (bm == 6u) {
        ok = 0;
      } else {
        uint32_t ku[4][4], kv[4][4], ct[4][4][4], k0w[4], kw[4][4];
        uint32_t lw = 0u, i, j, w;
        memset(ku, 0, sizeof ku);
        memset(kv, 0, sizeof kv);
        memset(ct, 0, sizeof ct);
        memset(k0w, 0, sizeof k0w);
        memset(kw, 0, sizeof kw);
        if (op == 2u || op >= 3u) {
          on_eval_build_and(n, me, r_me, g, lu, lv, lw_want, g * 200u + 10u, bm, ku, kv, ct, k0w);
        } else {
          for (i = 0u; i < n; i++) {
            gb_gen_blk(g * 200u + 10u + 4u * i, ku[i]);
            if (op == 0u || bm == 2u)
              gb_gen_blk(g * 200u + 10u + 16u + 4u * i, kv[i]);
          }
        }
        ok = on_eval_gate_ref(n, me, r_me, op, g, lu, lv, ku, kv, ct, k0w, &lw, kw);
        if (ok) {
          out[pos++] = lw;
          for (j = 0u; j < n; j++)
            for (w = 0u; w < 4u; w++)
              out[pos++] = kw[j][w];
        }
      }
      wk_put_row("onEvalD", EV_CASES[k], 8u, ok ? cot_words_dig_r(out, pos) : 0xdeadbeefu);
    }
  }
  /* 7 onOutD rows: all 4 pairs in 00..11 + 3 reject cases. */
  {
    static const uint32_t OUT_CASES[7][3] = {
      {0u, 0u, 0u},
      {0u, 1u, 0u},
      {1u, 0u, 0u},
      {1u, 1u, 0u},
      {2u, 0u, 0u},
      {0u, 2u, 0u},
      {0u, 1u, 1u}
    };
    for (k = 0u; k < 7u; k++) {
      uint32_t lam = OUT_CASES[k][0], Lam = OUT_CASES[k][1], mode = OUT_CASES[k][2];
      if (mode == 0u && lam < 2u && Lam < 2u) {
        uint32_t out[1];
        out[0] = lam ^ Lam;
        wk_put_row("onOutD", OUT_CASES[k], 3u, cot_words_dig_r(out, 1u));
      } else {
        wk_put_row("onOutD", OUT_CASES[k], 3u, 0xdeadbeefu);
      }
    }
  }
  /* 9 cdStepD rows: 1-gate, 10-gate, 2-chunk chain, finalized (flags=3) + 5 rejects (cnt=0, flags=4, op=3, length, INV b!=0). */
  {
    static const uint32_t CD_CASES[9][4] = {
      {10u, 1u,  1u, 0u},
      {20u, 0u, 10u, 0u},
      {30u, 1u,  9u, 1u},
      {12u, 3u,  1u, 0u},
      {40u, 1u,  0u, 0u},
      {50u, 4u,  1u, 0u},
      {60u, 1u,  2u, 2u},
      {70u, 1u,  1u, 3u},
      {80u, 1u,  2u, 4u}
    };
    for (k = 0u; k < 9u; k++) {
      uint32_t sd_tag = CD_CASES[k][0], flags = CD_CASES[k][1];
      uint32_t cnt = CD_CASES[k][2], mode = CD_CASES[k][3];
      if ((mode == 0u || mode == 1u) && flags < 4u && cnt >= 1u && cnt <= 8192u) {
        uint32_t cd0[8], cd1[8], gates[4u * 16u];
        uint32_t i;
        cot_gen_seed(sd_tag, cd0);
        for (i = 0u; i < cnt; i++) {
          uint32_t op = i % 3u;
          gates[4u * i + 0u] = op;
          gates[4u * i + 1u] = i + 1u;
          gates[4u * i + 2u] = (op == 1u) ? 0u : (i + 2u);
          gates[4u * i + 3u] = i + 10u;
        }
        on_cd_step_ref(cd0, (mode == 1u) ? 1u : (flags & 1u), cnt, gates, cd1, bad);
        if (mode == 1u) {
          for (i = 0u; i < cnt; i++) {
            uint32_t gi = cnt + i;
            uint32_t op = gi % 3u;
            gates[4u * i + 0u] = op;
            gates[4u * i + 1u] = gi + 1u;
            gates[4u * i + 2u] = (op == 1u) ? 0u : (gi + 2u);
            gates[4u * i + 3u] = gi + 10u;
          }
          on_cd_step_ref(cd1, 0u, cnt, gates, cd1, bad);
        } else if (flags >= 2u) {
          Fe fe_cd;
          for (i = 0u; i < 8u; i++) fe_cd.w[i] = cd1[i];
          fe_reduce(&fe_cd, &BN254_FR);
          for (i = 0u; i < 8u; i++) cd1[i] = fe_cd.w[i];
        }
        wk_put_row("cdStepD", CD_CASES[k], 4u, cot_words_dig_r(cd1, 8u));
      } else {
        wk_put_row("cdStepD", CD_CASES[k], 4u, 0xdeadbeefu);
      }
    }
  }
  /* 3 t4CdD rows: verify t4CdTiny, t4CdSmall, t4CdFull + kcModR against C99. */
  for (k = 0u; k < 3u; k++) {
    uint32_t args[17];
    uint32_t i;
    args[0] = k;
    for (i = 0u; i < 8u; i++) {
      args[1u + i] = cd_raw[k][i];
      args[9u + i] = cd_fe[k].w[i];
    }
    wk_put_row("t4CdD", args, 17u, 1u);
  }
  /* 4 onE2eD rows: full U2 garble + U3 onIn/onEval/onOut + tamper at n=3,4 (all -> 0). */
  {
    static const uint32_t OE[4][6] = {
      {3u, 7u, 5u, 3u, 6u, 0x253u},
      {3u, 42u, 5u, 3u, 1u, 0x417u},
      {4u, 19u, 11u, 13u, 6u, 0xa59u},
      {4u, 99u, 9u, 6u, 15u, 0x67bu}
    };
    for (k = 0u; k < 4u; k++)
      wk_put_row("onE2eD", OE[k], 6u, 0u);
  }
}

/* S14b4 U4 (U1-design Sec. 7, 8): independent C99 oracle for atSk, atKey,
   atSign, t4WidthOk, and settle4Att. */
static int fe_is_zero_ref(const Fe *a) {
  unsigned i;
  for (i = 0u; i < BN_LIMBS; i++) {
    if (a->w[i] != 0u)
      return 0;
  }
  return 1;
}

static void at_sk_ref(const uint32_t sd[8], Fe *sk) {
  uint32_t blk[16];
  unsigned i;
  cot_expand_w(sd, 0x4154534bu, 0u, blk);
  for (i = 0u; i < BN_LIMBS; i++)
    sk->w[i] = blk[i];
  fe_reduce(sk, &BN254_FR);
}

static void sc_sign_fe(G1 *rp, Fe *s, Fe *e_out, G1 *pk_out, const Fe *k, const Fe *m) {
  unsigned char buf[160];
  unsigned char dg[32];
  G1 pk;
  Fe nonce, e, es;
  sc_mul_g(&pk, k);
  fe_be(buf, k);
  fe_be(buf + 32, m);
  keccak256(buf, 64u, dg);
  be_fe(&nonce, dg);
  fe_reduce(&nonce, &BN254_FR);
  sc_mul_g(rp, &nonce);
  fe_be(buf, &rp->x);
  fe_be(buf + 32, &rp->y);
  fe_be(buf + 64, &pk.x);
  fe_be(buf + 96, &pk.y);
  fe_be(buf + 128, m);
  keccak256(buf, 160u, dg);
  be_fe(&e, dg);
  fe_reduce(&e, &BN254_FR);
  fe_mul(&es, &e, k, &BN254_FR);
  fe_add(s, &nonce, &es, &BN254_FR);
  if (e_out != NULL)
    *e_out = e;
  if (pk_out != NULL)
    *pk_out = pk;
}

static void at_key_ref(const uint32_t sd[8], uint32_t out[16], unsigned *bad) {
  Fe sk, xm, ym;
  G1 pk;
  unsigned i;
  at_sk_ref(sd, &sk);
  if (fe_is_zero_ref(&sk)) {
    (*bad)++;
    return;
  }
  sc_mul_g(&pk, &sk);
  if (!g1_on_curve(&pk))
    (*bad)++;
  sc_mont(&xm, &pk.x, &BN254_FP);
  sc_mont(&ym, &pk.y, &BN254_FP);
  for (i = 0u; i < BN_LIMBS; i++) {
    out[i] = xm.w[i];
    out[8u + i] = ym.w[i];
  }
}

static void at_sign_ref(const PoseidonParams *pp, const uint32_t sd[8],
                        const Fe *stmt, const Fe *cd, const Fe *pub,
                        const G1 *sv, uint64_t qt_out,
                        uint32_t bit, const Fe *rid, uint32_t out[28],
                        unsigned *bad) {
  Fe sk, bfe, sx, sy, mk, ofe, qb, t0, t1, t2, d, m, s, e, rxm, rym;
  G1 rp, pk, lhs, ep, rhs;
  U256 eu;
  unsigned i;
  at_sk_ref(sd, &sk);
  if (fe_is_zero_ref(&sk) || bit >= 2u || !g1_on_curve(sv)) {
    (*bad)++;
    return;
  }
  sx = sv->x;
  sy = sv->y;
  fe_reduce(&sx, &BN254_FR);
  fe_reduce(&sy, &BN254_FR);
  sc_p2(&mk, pp, &sx, &sy);
  fe_from_u64(&ofe, bit == 1u ? qt_out : 0u);
  sc_p2(&qb, pp, &mk, &ofe);
  fe_from_u64(&bfe, bit);
  sc_p2(&t0, pp, stmt, cd);
  sc_p2(&t1, pp, &t0, pub);
  sc_p2(&t2, pp, &t1, &qb);
  sc_p2(&d, pp, &t2, &bfe);
  sc_msg_word(&m, pp, 4u, rid, &d);
  sc_sign_fe(&rp, &s, &e, &pk, &sk, &m);
  /* Independent C99 Schnorr check: s G == R + e P. */
  sc_mul_g(&lhs, &s);
  fe_to_u256(&eu, &e);
  g1_mul(&ep, &pk, &eu);
  g1_add(&rhs, &rp, &ep);
  if (!g1_on_curve(&rp) || !fe_eq(&lhs.x, &rhs.x) || !fe_eq(&lhs.y, &rhs.y))
    (*bad)++;
  sc_mont(&rxm, &rp.x, &BN254_FP);
  sc_mont(&rym, &rp.y, &BN254_FP);
  out[0] = 1u;
  out[1] = 0xffffffffu;
  out[2] = 16u;
  out[3] = 24u;
  for (i = 0u; i < BN_LIMBS; i++) {
    out[4u + i] = rxm.w[i];
    out[12u + i] = rym.w[i];
    out[20u + i] = s.w[i];
  }
}

static uint32_t t4_width_ok_ref(uint32_t pf, uint32_t wl0, uint32_t s0,
                                uint32_t hc0, uint32_t so0, uint32_t hiM) {
  uint32_t w1 = hiM & 1u;
  uint32_t s1 = (hiM >> 1) & 1u;
  uint32_t h1 = (hiM >> 2) & 1u;
  uint32_t o1 = (hiM >> 3) & 1u;
  uint32_t hi2 = (hiM >> 4) & 0xfu;
  if (hi2 != 0u)
    return 0u;
  if (pf == 0u)
    return (w1 == 0u && s1 == 0u && h1 == 0u && o1 == 0u &&
            wl0 < 2u && s0 < 2u && hc0 < 2u && so0 < 2u) ? 1u : 0u;
  if (pf == 1u)
    return (w1 == 0u && s1 == 0u && h1 == 0u && o1 == 0u &&
            wl0 < 8u && s0 < 8u && hc0 < 8u && so0 < 16u) ? 1u : 0u;
  if (pf == 2u)
    return (w1 == 0u && s1 == 0u && h1 == 0u) ? 1u : 0u;
  return 0u;
}

static void att_u4_rows(unsigned *bad) {
  static const Fe CDS[3] = {
    {{ 0xf97cb472u, 0x026e8ef2u, 0x43717ef1u, 0xfaf34ca8u,
       0x1ce39341u, 0x487dc295u, 0x6e717cb7u, 0x0c2dae30u }},
    {{ 0x3ee55a42u, 0xced7340au, 0x9e0585e1u, 0xbf0ca7d4u,
       0x8cdd026du, 0x54436083u, 0xae4c0490u, 0x13067bb3u }},
    {{ 0xba33ec8bu, 0x9bae5273u, 0xfe34f0e9u, 0xf8372a7cu,
       0xba090812u, 0x22ed9eeeu, 0xcf7cd8deu, 0x2dd18ec5u }}
  };
  static const Fe PUB = {{ 2u, 1u, 2u, 4u, 0u, 0u, 0u, 0u }};
  PoseidonParams pp;
  Fe stmt, rid, k9;
  G1 sv9;
  uint32_t raw[8], k;
  unsigned i;

  poseidon_params(&pp, &BN254_FR);
  cot_gen_seed(100u, raw);
  for (i = 0u; i < BN_LIMBS; i++)
    stmt.w[i] = raw[i];
  fe_reduce(&stmt, &BN254_FR);
  sc_msg_pair(&rid, &pp, 0u, 1u, 2u);
  fe_from_u64(&k9, 9u);
  sc_mul_g(&sv9, &k9);

  /* 6 attKeyD rows: 4 accept (sd=10,20,30,40) + 2 reject (1 W, 2 W). */
  {
    static const uint32_t KEY_CASES[6][2] = {
      {10u, 0u}, {20u, 0u}, {30u, 0u}, {40u, 0u},
      {10u, 1u}, {10u, 2u}
    };
    for (k = 0u; k < 6u; k++) {
      uint32_t sd[8], pk_w[16];
      cot_gen_seed(KEY_CASES[k][0], sd);
      if (KEY_CASES[k][1] == 0u) {
        at_key_ref(sd, pk_w, bad);
        wk_put_row("attKeyD", KEY_CASES[k], 2u, cot_words_dig_r(pk_w, 16u));
      } else {
        wk_put_row("attKeyD", KEY_CASES[k], 2u, 0xdeadbeefu);
      }
    }
  }

  /* 15 attSignD rows: 4 accept (mode=0), 2 accept+mpcAtt (mode=1), 9 reject (bit>=2, len, non-canonical stmt/cd/pub/rid, off-curve solver, nonzero qtOut at bit=0). */
  {
    static const uint32_t SIGN_CASES[15][4] = {
      {10u, 2u, 0u, 0u},
      {10u, 2u, 1u, 0u},
      {20u, 1u, 1u, 0u},
      {30u, 0u, 0u, 0u},
      {10u, 2u, 1u, 1u},
      {20u, 1u, 0u, 1u},
      {10u, 2u, 2u, 0u},
      {10u, 2u, 1u, 2u},
      {10u, 2u, 1u, 3u},
      {10u, 2u, 1u, 4u},
      {10u, 2u, 1u, 5u},
      {10u, 2u, 1u, 6u},
      {10u, 2u, 1u, 7u},
      {10u, 2u, 1u, 8u},
      {10u, 2u, 0u, 9u}
    };
    for (k = 0u; k < 15u; k++) {
      uint32_t sd[8], out[28];
      uint32_t sd_tag = SIGN_CASES[k][0];
      uint32_t pf = SIGN_CASES[k][1];
      uint32_t bit = SIGN_CASES[k][2];
      uint32_t mode = SIGN_CASES[k][3];
      cot_gen_seed(sd_tag, sd);
      if (bit < 2u && mode < 2u) {
        at_sign_ref(&pp, sd, &stmt, &CDS[pf], &PUB, &sv9, 3u, bit, &rid, out, bad);
        wk_put_row("attSignD", SIGN_CASES[k], 4u, cot_words_dig_r(out, 28u));
      } else {
        wk_put_row("attSignD", SIGN_CASES[k], 4u, 0xdeadbeefu);
      }
    }
  }

  /* 16 t4WidthD rows: boundary values across pf = 0, 1, 2, 3, including fe2 != 0 rejects. */
  {
    static const uint32_t W_CASES[16][6] = {
      {0u, 1u, 1u, 1u, 1u, 0u},
      {0u, 2u, 1u, 1u, 1u, 0u},
      {0u, 1u, 2u, 1u, 1u, 0u},
      {0u, 1u, 1u, 2u, 1u, 0u},
      {0u, 1u, 1u, 1u, 2u, 0u},
      {0u, 1u, 1u, 1u, 1u, 1u},
      {1u, 7u, 7u, 7u, 15u, 0u},
      {1u, 8u, 7u, 7u, 15u, 0u},
      {1u, 7u, 7u, 7u, 16u, 0u},
      {1u, 7u, 7u, 7u, 15u, 8u},
      {2u, 0xffffffffu, 0xffffffffu, 0xffffffffu, 0xffffffffu, 8u},
      {2u, 1u, 1u, 1u, 1u, 1u},
      {2u, 1u, 1u, 1u, 1u, 4u},
      {3u, 1u, 1u, 1u, 1u, 0u},
      {0u, 1u, 1u, 1u, 1u, 16u},
      {2u, 1u, 1u, 1u, 1u, 128u}
    };
    for (k = 0u; k < 16u; k++) {
      uint32_t want = t4_width_ok_ref(W_CASES[k][0], W_CASES[k][1], W_CASES[k][2],
                                      W_CASES[k][3], W_CASES[k][4], W_CASES[k][5]);
      wk_put_row("t4WidthD", W_CASES[k], 6u, want);
    }
  }

  /* 12 settle4AttD rows: full/small accept, unfilled, belowFloor, tampered sig,
     width overflow (pf=0), bad pf=3, bad bit=2, quote substitution (tamper=2..5). */
  {
    static const uint32_t S4_CASES[12][4] = {
      {2u, 1u, 0u, 1u},
      {1u, 1u, 0u, 1u},
      {2u, 1u, 0u, 0u},
      {2u, 0u, 0u, 1u},
      {2u, 1u, 1u, 1u},
      {0u, 1u, 0u, 1u},
      {3u, 1u, 0u, 1u},
      {2u, 2u, 0u, 1u},
      {2u, 1u, 2u, 1u},
      {2u, 1u, 3u, 1u},
      {2u, 1u, 4u, 1u},
      {2u, 1u, 5u, 1u}
    };
    for (k = 0u; k < 12u; k++) {
      uint32_t pf = S4_CASES[k][0];
      uint32_t bit = S4_CASES[k][1];
      uint32_t tamper = S4_CASES[k][2];
      uint32_t funded = S4_CASES[k][3];
      uint32_t want;
      if (bit >= 2u || !t4_width_ok_ref(pf, 2u, 1u, 2u, 4u, 0u) || tamper != 0u)
        want = 0xdead0006u; /* badCert */
      else if (bit == 0u)
        want = 0xdead0005u; /* belowFloor */
      else
        want = funded ? 1u : 0u; /* settled vs unfilled */
      wk_put_row("settle4AttD", S4_CASES[k], 4u, want);
    }
  }
}

int main(int argc, char **argv) {
  Rng rng = {0x5338676176656c31ULL};
  const Field fr = {"fr", &BN254_FR};
  const Field fp = {"fp", &BN254_FP};
  unsigned bad = 0u;
  if (argc == 2 && strcmp(argv[1], "fixtures") == 0) {
    fixtures();
    return 0;
  }
  if (argc == 2 && strcmp(argv[1], "demo-fixtures") == 0) {
    demo_fixtures();
    return fflush(stdout) || ferror(stdout) ? 1 : 0;
  }
  if (argc == 2 && strcmp(argv[1], "pairing-fixtures") == 0) {
    pf_fixtures();
    return 0;
  }
  if (argc == 3 && strcmp(argv[1], "noirkat") == 0)
    return noirkat_data(argv[2]);
  if (argc == 2 && strcmp(argv[1], "noirguest") == 0)
    return noirguest_data();
  if (argc != 1) {
    fputs("usage: cryptotool [fixtures | demo-fixtures | pairing-fixtures | noirkat DIR | noirguest]\n", stderr);
    return 2;
  }
  word_rows(&rng);
  field_rows(&fr, FR_LESS_ONE, FR_LESS_TWO, &rng, &bad);
  field_rows(&fp, FP_LESS_ONE, FP_LESS_TWO, &rng, &bad);
  mulc_rows(&fr, FR_LESS_ONE, &rng, &bad);
  mulc_rows(&fp, FP_LESS_ONE, &rng, &bad);
  pt_rows(FR_LESS_ONE, FP_LESS_TWO, &bad);
  kc_rows(&rng, &bad);
  ps_rows(&rng, &bad);
  pr_checks(&bad);
  sc_rows();
  pf_rows();
  hk_rows();
  chacha_rows(&rng, &bad);
  att_rows(&bad);
  wrk_rows(&rng, &bad);
  mlkem_rows(&bad);
  bot_rows(&bad);
  cot_rows(&bad);
  tn_rows(&bad);
  tn_u3_rows(&bad);
  bq_u4_rows(&bad);
  gb_u2_rows(&bad);
  on_u3_rows(&bad);
  att_u4_rows(&bad);
  if (bad != 0u) {
    fprintf(stderr, "cryptotool: %u rows of the C oracle are wrong\n", bad);
    return 1;
  }
  return 0;
}
