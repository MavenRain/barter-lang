/* T4 Bristol Fashion Boolean circuit export for `langc [--kit] bristol PROG`.
   Builds the `cross` circuit with 1-AND full adders and linear shift-and-add
   products. See bristol.h for the wire order and static AND bound. */
#include "front/bristol.h"

#include <stdint.h>

#define BRISTOL_ZERO 0xFFFFFFFFu
#define BRISTOL_MAX_BITS (BRISTOL_AMT_MAX + BRISTOL_HT_MAX + 2u)

typedef enum {
  BRISTOL_XOR,
  BRISTOL_AND,
  BRISTOL_INV
} BristolOp;

typedef struct {
  BristolOp op;
  uint32_t a;
  uint32_t b;
} BristolGate;

typedef struct {
  uint32_t inputs;
  uint32_t count;
  uint32_t ands;
  int over;
  int bad;
  BristolGate *gates;
} BristolBuild;

uint32_t bristol_and_bound(unsigned amt, unsigned ht) {
  uint32_t a = (uint32_t)amt;
  uint32_t h = (uint32_t)ht;
  return 12u * a * h + 5u * h + 4u - a;
}

static uint32_t emit_gate(BristolBuild *b, BristolOp op, uint32_t a, uint32_t bv) {
  uint32_t g;
  if (b->over || b->bad)
    return BRISTOL_ZERO;
  if (a == BRISTOL_ZERO || (op != BRISTOL_INV && bv == BRISTOL_ZERO)) {
    b->bad = 1;
    return BRISTOL_ZERO;
  }
  if (b->count >= BRISTOL_GATE_MAX) {
    b->over = 1;
    return BRISTOL_ZERO;
  }
  g = b->count++;
  if (op == BRISTOL_AND)
    b->ands++;
  b->gates[g].op = op;
  b->gates[g].a = a;
  b->gates[g].b = bv;
  return b->inputs + g;
}

static uint32_t emit_xor(BristolBuild *b, uint32_t a, uint32_t bv) {
  if (a == BRISTOL_ZERO)
    return bv;
  if (bv == BRISTOL_ZERO)
    return a;
  return emit_gate(b, BRISTOL_XOR, a, bv);
}

static uint32_t emit_and(BristolBuild *b, uint32_t a, uint32_t bv) {
  if (a == BRISTOL_ZERO || bv == BRISTOL_ZERO)
    return BRISTOL_ZERO;
  return emit_gate(b, BRISTOL_AND, a, bv);
}

static uint32_t emit_inv(BristolBuild *b, uint32_t a) {
  if (a == BRISTOL_ZERO) {
    b->bad = 1;
    return BRISTOL_ZERO;
  }
  return emit_gate(b, BRISTOL_INV, a, 0u);
}

static void emit_ha(BristolBuild *b, uint32_t a, uint32_t bv,
                    uint32_t *sum, uint32_t *carry) {
  *sum = emit_xor(b, a, bv);
  *carry = emit_and(b, a, bv);
}

/* 1-AND full adder:
   t1 = a XOR c, t2 = b XOR c, n = t1 AND t2, carry = c XOR n, sum = t1 XOR b.
   Folds to a half adder when any input is the ZERO sentinel. */
static void emit_fa(BristolBuild *b, uint32_t a, uint32_t bv, uint32_t c,
                    uint32_t *sum, uint32_t *carry) {
  uint32_t t1;
  uint32_t t2;
  uint32_t n;
  if (a == BRISTOL_ZERO) {
    emit_ha(b, bv, c, sum, carry);
    return;
  }
  if (bv == BRISTOL_ZERO) {
    emit_ha(b, a, c, sum, carry);
    return;
  }
  if (c == BRISTOL_ZERO) {
    emit_ha(b, a, bv, sum, carry);
    return;
  }
  t1 = emit_xor(b, a, c);
  t2 = emit_xor(b, bv, c);
  n = emit_and(b, t1, t2);
  *carry = emit_xor(b, c, n);
  *sum = emit_xor(b, t1, bv);
}

static void emit_add(BristolBuild *b, const uint32_t *a, const uint32_t *bv,
                     uint32_t n, uint32_t *out) {
  uint32_t i;
  uint32_t carry = BRISTOL_ZERO;
  for (i = 0u; i < n; i++) {
    uint32_t sum;
    uint32_t c;
    emit_fa(b, a[i], bv[i], carry, &sum, &c);
    out[i] = sum;
    carry = c;
  }
  out[n] = carry;
}

/* Linear shift-and-add product of H-bit unsigned P and A-bit unsigned X into
   A + H output wires (LSB first). */
static void emit_mul(BristolBuild *b, uint32_t p_base, uint32_t h,
                     uint32_t x_base, uint32_t a, uint32_t *out) {
  uint32_t i;
  uint32_t j;
  uint32_t w = a + h;
  for (i = 0u; i < w; i++)
    out[i] = BRISTOL_ZERO;
  for (j = 0u; j < a; j++)
    out[j] = emit_and(b, p_base, x_base + j);
  for (i = 1u; i < h; i++) {
    uint32_t carry = BRISTOL_ZERO;
    for (j = 0u; j < a; j++) {
      uint32_t pp = emit_and(b, p_base + i, x_base + j);
      uint32_t sum;
      uint32_t c;
      emit_fa(b, out[i + j], pp, carry, &sum, &c);
      out[i + j] = sum;
      carry = c;
    }
    if (carry != BRISTOL_ZERO) {
      uint32_t k = i + a;
      while (k < w && carry != BRISTOL_ZERO) {
        uint32_t sum;
        uint32_t c;
        emit_ha(b, out[k], carry, &sum, &c);
        out[k] = sum;
        carry = c;
        k++;
      }
      if (carry != BRISTOL_ZERO)
        b->bad = 1;
    }
  }
}

/* Unsigned <= comparator over W bits, LSB to MSB.
   Bit 0: le = INV(AND(lhs_0, INV(rhs_0))).
   Bit k >= 1: le = le XOR ((lhs_k XOR rhs_k) AND (le XOR rhs_k)). */
static uint32_t emit_le(BristolBuild *b, const uint32_t *lhs,
                        const uint32_t *rhs, uint32_t w) {
  uint32_t k;
  uint32_t n_rhs0 = emit_inv(b, rhs[0]);
  uint32_t gt0 = emit_and(b, lhs[0], n_rhs0);
  uint32_t le = emit_inv(b, gt0);
  for (k = 1u; k < w; k++) {
    uint32_t diff = emit_xor(b, lhs[k], rhs[k]);
    uint32_t le_xor_rhs = emit_xor(b, le, rhs[k]);
    uint32_t upd = emit_and(b, diff, le_xor_rhs);
    le = emit_xor(b, le, upd);
  }
  return le;
}

static uint32_t build_cross(BristolBuild *b, uint32_t a, uint32_t h) {
  uint32_t o_base = 0u;
  uint32_t m_base = a;
  uint32_t wl_base = 2u * a;
  uint32_t s_base = 2u * a + h;
  uint32_t hc_base = 2u * a + 2u * h;
  uint32_t so_base = 2u * a + 3u * h;
  uint32_t pw = a + h;
  uint32_t w1 = pw + 1u;
  uint32_t w2 = pw + 2u;
  uint32_t p1[BRISTOL_MAX_BITS];
  uint32_t p2[BRISTOL_MAX_BITS];
  uint32_t p3[BRISTOL_MAX_BITS];
  uint32_t sum1[BRISTOL_MAX_BITS];
  uint32_t lhs[BRISTOL_MAX_BITS];
  uint32_t rhs[BRISTOL_MAX_BITS];

  /* lhs = (wl*so + s*so) + hc*m */
  emit_mul(b, wl_base, h, so_base, a, p1);
  emit_mul(b, s_base, h, so_base, a, p2);
  emit_add(b, p1, p2, pw, sum1);
  emit_mul(b, hc_base, h, m_base, a, p3);
  p3[pw] = BRISTOL_ZERO;
  emit_add(b, sum1, p3, w1, lhs);

  /* rhs = (wl*o + s*m) + hc*so */
  emit_mul(b, wl_base, h, o_base, a, p1);
  emit_mul(b, s_base, h, m_base, a, p2);
  emit_add(b, p1, p2, pw, sum1);
  emit_mul(b, hc_base, h, so_base, a, p3);
  p3[pw] = BRISTOL_ZERO;
  emit_add(b, sum1, p3, w1, rhs);

  return emit_le(b, lhs, rhs, w2);
}

static int write_bristol(FILE *out, const BristolBuild *b,
                         unsigned amt, unsigned ht) {
  uint32_t i;
  uint32_t wires = b->inputs + b->count;
  if (fprintf(out, "%u %u\n", (unsigned)b->count, (unsigned)wires) < 0)
    return 0;
  if (fprintf(out, "6 %u %u %u %u %u %u\n", amt, amt, ht, ht, ht, amt) < 0)
    return 0;
  if (fputs("1 1\n\n", out) == EOF)
    return 0;
  for (i = 0u; i < b->count; i++) {
    const BristolGate *g = &b->gates[i];
    uint32_t ow = b->inputs + i;
    int rc = 0;
    switch (g->op) {
      case BRISTOL_XOR:
        rc = fprintf(out, "2 1 %u %u %u XOR\n",
                     (unsigned)g->a, (unsigned)g->b, (unsigned)ow);
        break;
      case BRISTOL_AND:
        rc = fprintf(out, "2 1 %u %u %u AND\n",
                     (unsigned)g->a, (unsigned)g->b, (unsigned)ow);
        break;
      case BRISTOL_INV:
        rc = fprintf(out, "1 1 %u %u INV\n",
                     (unsigned)g->a, (unsigned)ow);
        break;
    }
    if (rc < 0)
      return 0;
  }
  return 1;
}

int report_bristol(Machine *m, unsigned amt, unsigned ht, FILE *out, Diag *diag) {
  BristolBuild b;
  uint32_t out_w;
  uint32_t bound;
  int ok;

  if (amt < BRISTOL_AMT_MIN || amt > BRISTOL_AMT_MAX ||
      ht < BRISTOL_HT_MIN || ht > BRISTOL_HT_MAX)
    return diag_fail(diag, "USAGE", "bristol", "bit width is outside the allowed range");

  b.inputs = 3u * (uint32_t)amt + 3u * (uint32_t)ht;
  b.count = 0u;
  b.ands = 0u;
  b.over = 0;
  b.bad = 0;
  b.gates = arena_alloc(m->arena, (size_t)BRISTOL_GATE_MAX * sizeof *b.gates);
  if (b.gates == NULL)
    return diag_fail(diag, "OOM", "bristol", "out of memory");

  out_w = build_cross(&b, (uint32_t)amt, (uint32_t)ht);
  if (b.over) {
    return diag_fail(diag, "INTERNAL", "cross",
                     "circuit needs more than %u gates", (unsigned)BRISTOL_GATE_MAX);
  }
  if (b.bad) {
    return diag_fail(diag, "INTERNAL", "cross",
                     "circuit emitted an invalid gate wire");
  }
  if (b.count == 0u || out_w != b.inputs + b.count - 1u) {
    return diag_fail(diag, "INTERNAL", "cross",
                     "circuit output wire %u is not the last gate wire", (unsigned)out_w);
  }
  bound = bristol_and_bound(amt, ht);
  if (b.ands > bound) {
    return diag_fail(diag, "INTERNAL", "cross",
                     "circuit AND count %u is above the static bound %u",
                     (unsigned)b.ands, (unsigned)bound);
  }

  ok = write_bristol(out, &b, amt, ht);
  if (!ok || ferror(out) || fflush(out) != 0)
    return diag_fail(diag, "IO", NULL, "cannot write the Bristol circuit");
  return 1;
}
