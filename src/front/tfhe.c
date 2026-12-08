/* T3 TFHE Boolean circuit export for `langc [--kit] tfhe PROG` (see tfhe.h).
   Follows the gavel-lang Boolean gate list precedent. */
#include "front/tfhe.h"

#include <stdint.h>
#include <string.h>

#include "front/json.h"

#define TFHE_K0 0xFFFFFFFEu
#define TFHE_K1 0xFFFFFFFFu
#define TFHE_MAX_BITS (TFHE_AMT_MAX + TFHE_HT_MAX + 2u)

typedef enum {
  TFHE_AND,
  TFHE_OR,
  TFHE_XOR,
  TFHE_NAND,
  TFHE_NOR,
  TFHE_XNOR,
  TFHE_NOT
} TfheOp;

typedef struct {
  TfheOp op;
  uint32_t a;
  uint32_t b;
} TfheGate;

typedef struct {
  uint32_t fam_params;
  uint32_t fam_members;
  uint32_t fam_height;
} TfheIds;

typedef struct {
  const char *name;
  uint64_t n;
  uint64_t t;
  uint64_t q;
} TfheParam;

typedef struct {
  uint32_t inputs;
  uint32_t count;
  uint32_t nots;
  int over;
  TfheGate *gates;
} TfheBuild;

static uint32_t clog2_u32(uint32_t x) {
  uint32_t r = 0u;
  uint32_t v = 1u;
  while (v < x) {
    v <<= 1u;
    r++;
  }
  return r;
}

uint32_t tfhe_depth_bound(unsigned amt, unsigned ht) {
  uint32_t w = (uint32_t)amt + (uint32_t)ht + 2u;
  return 2u * w + 2u * clog2_u32((uint32_t)ht) + 1u;
}

static const char *tfhe_op_name(TfheOp op) {
  switch (op) {
    case TFHE_AND: return "AND";
    case TFHE_OR: return "OR";
    case TFHE_XOR: return "XOR";
    case TFHE_NAND: return "NAND";
    case TFHE_NOR: return "NOR";
    case TFHE_XNOR: return "XNOR";
    case TFHE_NOT: return "NOT";
  }
  return "AND";
}

static int find_family(const Machine *m, const char *name, uint32_t *out) {
  uint32_t i;
  for (i = 0u; i < m->family_count; i++) {
    if (m->families[i].name != NULL && strcmp(m->families[i].name, name) == 0) {
      *out = i;
      return 1;
    }
  }
  return 0;
}

static int find_ids(const Machine *m, TfheIds *ids, Diag *diag) {
  int ok = find_family(m, "Params", &ids->fam_params) &&
           find_family(m, "Members", &ids->fam_members) &&
           find_family(m, "Height", &ids->fam_height);
  return ok ? 1 : diag_fail(diag, "INTERNAL", "tfhe", "missing domain declaration");
}

static int is_family(const Value *t, uint32_t fam, uint32_t argc) {
  return t != NULL && val_is(t, OP_FAMILY) && t->inst == fam && t->argc == argc;
}

static int ctor_at(const Machine *m, const Value *v, uint32_t fam, uint32_t off) {
  const FamilyInfo *f = &m->families[fam];
  return v != NULL && val_is(v, OP_CTOR) && off < f->ctor_count && v->inst == f->first_ctor + off;
}

static int dec_members_len(const Machine *m, uint32_t fam_members, const Value *v, uint64_t *out) {
  uint64_t n = 0u;
  while (ctor_at(m, v, fam_members, 1u) && v->argc == 2u) {
    n++;
    v = v->args[1];
  }
  if (!ctor_at(m, v, fam_members, 0u) || v->argc != 0u)
    return 0;
  *out = n;
  return 1;
}

static int dec_height(const Machine *m, uint32_t fam_height, const Value *v, uint64_t *out) {
  uint64_t n = 0u;
  const Value *rest = NULL;
  if (v == NULL || !word_chain(m, fam_height, v, &n, &rest) || rest != NULL)
    return 0;
  *out = n;
  return 1;
}

static int dec_params(const Machine *m, const TfheIds *ids, const Value *v, TfheParam *out) {
  if (!ctor_at(m, v, ids->fam_params, 0u) || v->argc != 7u)
    return 0;
  return dec_members_len(m, ids->fam_members, v->args[0], &out->n) &&
         dec_height(m, ids->fam_height, v->args[1], &out->t) &&
         dec_height(m, ids->fam_height, v->args[2], &out->q);
}

static void collect_param_def(Machine *m, const TfheIds *ids, uint32_t i,
                              TfheParam *params, uint32_t *count) {
  const DefInfo *d = &m->defs[i];
  const Value *v;
  TfheParam *rec;
  if (d->origin != ORIGIN_PROGRAM || !is_family(d->type, ids->fam_params, 0u))
    return;
  rec = &params[*count];
  m->def = d->name;
  m->fuel = EVAL_FUEL_STEPS;
  v = def_value(m, i);
  rec->name = d->name;
  *count += dec_params(m, ids, v, rec) ? 1u : 0u;
}

static int collect_params(Machine *m, Diag *diag, TfheParam **out, uint32_t *count) {
  TfheIds ids;
  size_t cap = (size_t)m->def_count + 1u;
  TfheParam *params;
  uint32_t i;
  uint32_t n = 0u;
  if (!find_ids(m, &ids, diag))
    return 0;
  params = arena_alloc(m->arena, cap * sizeof *params);
  if (params == NULL)
    return diag_fail(diag, "OOM", "tfhe", "out of memory");
  for (i = 0u; i < m->def_count && !m->diag->set; i++)
    collect_param_def(m, &ids, i, params, &n);
  m->def = "tfhe";
  if (m->diag->set) {
    if (diag != m->diag)
      diag_fail(diag, m->diag->code, m->diag->def, "%s", m->diag->msg);
    return 0;
  }
  *out = params;
  *count = n;
  return 1;
}

static uint32_t emit_gate(TfheBuild *b, TfheOp op, uint32_t a, uint32_t bv) {
  uint32_t g;
  if (b->over)
    return TFHE_K0;
  if (b->count >= FHE_GATE_MAX) {
    b->over = 1;
    return TFHE_K0;
  }
  g = b->count++;
  if (op == TFHE_NOT)
    b->nots++;
  b->gates[g].op = op;
  b->gates[g].a = a;
  b->gates[g].b = bv;
  return b->inputs + g;
}

static uint32_t emit_not(TfheBuild *b, uint32_t a) {
  if (a == TFHE_K0)
    return TFHE_K1;
  if (a == TFHE_K1)
    return TFHE_K0;
  return emit_gate(b, TFHE_NOT, a, a);
}

static uint32_t emit_and(TfheBuild *b, uint32_t a, uint32_t bv) {
  if (a == TFHE_K0 || bv == TFHE_K0)
    return TFHE_K0;
  if (a == TFHE_K1)
    return bv;
  if (bv == TFHE_K1 || a == bv)
    return a;
  return emit_gate(b, TFHE_AND, a, bv);
}

static uint32_t emit_or(TfheBuild *b, uint32_t a, uint32_t bv) {
  if (a == TFHE_K1 || bv == TFHE_K1)
    return TFHE_K1;
  if (a == TFHE_K0)
    return bv;
  if (bv == TFHE_K0 || a == bv)
    return a;
  return emit_gate(b, TFHE_OR, a, bv);
}

static uint32_t emit_xor(TfheBuild *b, uint32_t a, uint32_t bv) {
  if (a == bv)
    return TFHE_K0;
  if (a == TFHE_K0)
    return bv;
  if (bv == TFHE_K0)
    return a;
  if (a == TFHE_K1)
    return emit_not(b, bv);
  if (bv == TFHE_K1)
    return emit_not(b, a);
  return emit_gate(b, TFHE_XOR, a, bv);
}

static uint32_t emit_xnor(TfheBuild *b, uint32_t a, uint32_t bv) {
  if (a == bv)
    return TFHE_K1;
  if (a == TFHE_K1)
    return bv;
  if (bv == TFHE_K1)
    return a;
  if (a == TFHE_K0)
    return emit_not(b, bv);
  if (bv == TFHE_K0)
    return emit_not(b, a);
  return emit_gate(b, TFHE_XNOR, a, bv);
}

static void emit_add(TfheBuild *b, const uint32_t *x, const uint32_t *y,
                     uint32_t w, uint32_t *out) {
  uint32_t c = TFHE_K0;
  uint32_t k;
  for (k = 0u; k < w; k++) {
    uint32_t t = emit_xor(b, x[k], y[k]);
    out[k] = emit_xor(b, t, c);
    if (k + 1u < w) {
      uint32_t u = emit_and(b, x[k], y[k]);
      uint32_t v = emit_and(b, t, c);
      c = emit_or(b, u, v);
    }
  }
}

/* Sums partial product rows lo..hi (inclusive) of p[0..ht-1] * x[0..amt-1]
   into out[0..amt+ht-1], using a balanced binary tree of ripple adders. */
static void emit_mul_tree(TfheBuild *b, const uint32_t *p, uint32_t ht,
                          const uint32_t *x, uint32_t amt,
                          uint32_t lo, uint32_t hi, uint32_t *out) {
  uint32_t i;
  uint32_t w = amt + ht;
  for (i = 0u; i < w; i++)
    out[i] = TFHE_K0;
  if (lo == hi) {
    for (i = 0u; i < amt; i++)
      out[lo + i] = emit_and(b, p[lo], x[i]);
    return;
  }
  {
    uint32_t mid = lo + (hi - lo) / 2u;
    uint32_t left[TFHE_MAX_BITS];
    uint32_t right[TFHE_MAX_BITS];
    uint32_t top = amt + hi + 1u;
    if (top > w)
      top = w;
    emit_mul_tree(b, p, ht, x, amt, lo, mid, left);
    emit_mul_tree(b, p, ht, x, amt, mid + 1u, hi, right);
    emit_add(b, left, right, top, out);
  }
}

static uint32_t emit_le(TfheBuild *b, const uint32_t *lhs, const uint32_t *rhs, uint32_t w) {
  uint32_t le = TFHE_K1;
  uint32_t k;
  for (k = 0u; k < w; k++) {
    uint32_t n_l = emit_not(b, lhs[k]);
    uint32_t lt = emit_and(b, n_l, rhs[k]);
    uint32_t eq = emit_xnor(b, lhs[k], rhs[k]);
    uint32_t eq_le = emit_and(b, eq, le);
    le = emit_or(b, lt, eq_le);
  }
  return le;
}

/* Builds the Boolean gate list for decayTest:
   wl*so + hc*m + s*so <= wl*o + hc*so + s*m. */
static uint32_t build_cross(TfheBuild *b, uint32_t amt, uint32_t ht) {
  uint32_t wo[TFHE_AMT_MAX];
  uint32_t wm[TFHE_AMT_MAX];
  uint32_t wwl[TFHE_HT_MAX];
  uint32_t ws[TFHE_HT_MAX];
  uint32_t whc[TFHE_HT_MAX];
  uint32_t wso[TFHE_AMT_MAX];
  uint32_t p_wl_so[TFHE_MAX_BITS];
  uint32_t p_s_so[TFHE_MAX_BITS];
  uint32_t p_hc_m[TFHE_MAX_BITS];
  uint32_t p_wl_o[TFHE_MAX_BITS];
  uint32_t p_hc_so[TFHE_MAX_BITS];
  uint32_t p_s_m[TFHE_MAX_BITS];
  uint32_t lhs_pub[TFHE_MAX_BITS];
  uint32_t lhs[TFHE_MAX_BITS];
  uint32_t rhs_seal[TFHE_MAX_BITS];
  uint32_t rhs[TFHE_MAX_BITS];
  uint32_t w_prod = amt + ht;
  uint32_t w_sum1 = w_prod + 1u;
  uint32_t w_sum2 = w_prod + 2u;
  uint32_t i;

  for (i = 0u; i < amt; i++) wo[i] = i;
  for (i = 0u; i < amt; i++) wm[i] = amt + i;
  for (i = 0u; i < ht; i++) wwl[i] = 2u * amt + i;
  for (i = 0u; i < ht; i++) ws[i] = 2u * amt + ht + i;
  for (i = 0u; i < ht; i++) whc[i] = 2u * amt + 2u * ht + i;
  for (i = 0u; i < amt; i++) wso[i] = 2u * amt + 3u * ht + i;

  emit_mul_tree(b, wwl, ht, wso, amt, 0u, ht - 1u, p_wl_so);
  emit_mul_tree(b, ws, ht, wso, amt, 0u, ht - 1u, p_s_so);
  emit_mul_tree(b, whc, ht, wm, amt, 0u, ht - 1u, p_hc_m);
  emit_mul_tree(b, wwl, ht, wo, amt, 0u, ht - 1u, p_wl_o);
  emit_mul_tree(b, whc, ht, wso, amt, 0u, ht - 1u, p_hc_so);
  emit_mul_tree(b, ws, ht, wm, amt, 0u, ht - 1u, p_s_m);

  p_wl_so[w_prod] = TFHE_K0;
  p_s_so[w_prod] = TFHE_K0;
  emit_add(b, p_wl_so, p_s_so, w_sum1, lhs_pub);

  lhs_pub[w_sum1] = TFHE_K0;
  p_hc_m[w_prod] = TFHE_K0;
  p_hc_m[w_sum1] = TFHE_K0;
  emit_add(b, lhs_pub, p_hc_m, w_sum2, lhs);

  p_wl_o[w_prod] = TFHE_K0;
  p_s_m[w_prod] = TFHE_K0;
  emit_add(b, p_wl_o, p_s_m, w_sum1, rhs_seal);

  rhs_seal[w_sum1] = TFHE_K0;
  p_hc_so[w_prod] = TFHE_K0;
  p_hc_so[w_sum1] = TFHE_K0;
  emit_add(b, rhs_seal, p_hc_so, w_sum2, rhs);

  return emit_le(b, lhs, rhs, w_sum2);
}

static int measure_depth(Arena *arena, const TfheBuild *b, uint32_t amt,
                         uint32_t out_w, uint32_t *out_depth, Diag *diag) {
  size_t total = (size_t)b->inputs + (size_t)b->count;
  uint8_t *sealed = arena_alloc(arena, total * sizeof *sealed);
  uint32_t *wdepth = arena_alloc(arena, total * sizeof *wdepth);
  uint32_t i;
  if (sealed == NULL || wdepth == NULL)
    return diag_fail(diag, "OOM", "tfhe", "out of memory");
  for (i = 0u; i < b->inputs; i++) {
    sealed[i] = i < 2u * amt ? 1u : 0u;
    wdepth[i] = 0u;
  }
  for (i = 0u; i < b->count; i++) {
    uint32_t w = b->inputs + i;
    TfheGate g = b->gates[i];
    if (g.op == TFHE_NOT) {
      sealed[w] = sealed[g.a];
      wdepth[w] = wdepth[g.a];
    } else {
      uint32_t da = wdepth[g.a];
      uint32_t db = wdepth[g.b];
      uint32_t cost = (sealed[g.a] && sealed[g.b]) ? 1u : 0u;
      sealed[w] = (sealed[g.a] || sealed[g.b]) ? 1u : 0u;
      wdepth[w] = (da > db ? da : db) + cost;
    }
  }
  *out_depth = wdepth[out_w];
  return 1;
}

static int write_program_line(FILE *out, unsigned amt, unsigned ht, uint32_t committees) {
  return fprintf(
             out,
             "{\"amt_bits\":%u,\"barter\":1,\"circuits\":1,\"committees\":%u,"
             "\"gate_max\":%u,\"ht_bits\":%u,\"kind\":\"program\","
             "\"tfhe_params\":{\"glwe_k\":%u,\"keygen\":\"%s\",\"lwe_n\":%u,"
             "\"poly_n\":%u,\"q\":\"%s\",\"set\":\"%s\",\"share_max\":%u,"
             "\"share_noise_bound_bits\":%u}}\n",
             amt, (unsigned)committees, (unsigned)FHE_GATE_MAX, ht,
             (unsigned)TFHE_PARAM_GLWE_K, TFHE_PARAM_KEYGEN,
             (unsigned)TFHE_PARAM_LWE_N, (unsigned)TFHE_PARAM_POLY_N,
             TFHE_PARAM_Q_TEXT, TFHE_PARAM_SET, (unsigned)TFHE_SHARE_MAX,
             (unsigned)TFHE_PARAM_NOISE_BOUND_BITS) >= 0;
}

static int write_circuit_line(FILE *out, const TfheBuild *b, uint32_t depth,
                              uint32_t bound, uint32_t out_w) {
  uint32_t i;
  if (fprintf(out, "{\"bound\":%u,\"depth\":%u,\"gate_count\":%u,\"gates\":[",
              (unsigned)bound, (unsigned)depth, (unsigned)b->count) < 0)
    return 0;
  for (i = 0u; i < b->count; i++) {
    if (fprintf(out, "%s[\"%s\",%u,%u]", i == 0u ? "" : ",",
                tfhe_op_name(b->gates[i].op),
                (unsigned)b->gates[i].a, (unsigned)b->gates[i].b) < 0)
      return 0;
  }
  return fprintf(out,
                 "],\"inputs\":%u,\"kind\":\"circuit\",\"name\":\"cross\","
                 "\"nots\":%u,\"out\":%u,\"public\":[\"wl\",\"s\",\"hc\",\"so\"],"
                 "\"sealed\":[\"o\",\"m\"]}\n",
                 (unsigned)b->inputs, (unsigned)b->nots, (unsigned)out_w) >= 0;
}

static int write_committee_line(FILE *out, const TfheParam *p) {
  if (fprintf(out, "{\"kind\":\"committee\",\"n\":%llu,\"name\":",
              (unsigned long long)p->n) < 0)
    return 0;
  json_string(p->name, out);
  return fprintf(out, ",\"q\":%llu,\"t\":%llu}\n",
                 (unsigned long long)p->q, (unsigned long long)p->t) >= 0;
}

int report_tfhe(Machine *m, unsigned amt, unsigned ht, FILE *out, Diag *diag) {
  TfheParam *params = NULL;
  uint32_t count = 0u;
  uint32_t i;
  TfheBuild b;
  uint32_t out_w;
  uint32_t depth = 0u;
  uint32_t bound;
  int ok;

  if (amt < TFHE_AMT_MIN || amt > TFHE_AMT_MAX || ht < TFHE_HT_MIN || ht > TFHE_HT_MAX)
    return diag_fail(diag, "USAGE", "tfhe", "bit width is outside the allowed range");
  if (!collect_params(m, diag, &params, &count))
    return 0;
  for (i = 0u; i < count; i++) {
    if (params[i].n > TFHE_SHARE_MAX) {
      return diag_fail(diag, "REFUSE_DEPTH", params[i].name,
                       "committee size %llu is above the TFHE share limit %u",
                       (unsigned long long)params[i].n, (unsigned)TFHE_SHARE_MAX);
    }
  }

  b.inputs = 3u * (uint32_t)amt + 3u * (uint32_t)ht;
  b.count = 0u;
  b.nots = 0u;
  b.over = 0;
  b.gates = arena_alloc(m->arena, (size_t)FHE_GATE_MAX * sizeof *b.gates);
  if (b.gates == NULL)
    return diag_fail(diag, "OOM", "tfhe", "out of memory");

  out_w = build_cross(&b, (uint32_t)amt, (uint32_t)ht);
  if (b.over) {
    return diag_fail(diag, "REFUSE_DEPTH", "cross",
                     "circuit needs more than %u gates", (unsigned)FHE_GATE_MAX);
  }
  if (out_w >= b.inputs + b.count) {
    return diag_fail(diag, "INTERNAL", "cross",
                     "circuit output wire %u is out of range", (unsigned)out_w);
  }
  if (!measure_depth(m->arena, &b, (uint32_t)amt, out_w, &depth, diag))
    return 0;
  bound = tfhe_depth_bound(amt, ht);
  if (depth > bound) {
    return diag_fail(diag, "INTERNAL", "cross",
                     "circuit depth %u is above the static bound %u",
                     (unsigned)depth, (unsigned)bound);
  }

  ok = write_program_line(out, amt, ht, count) &&
       write_circuit_line(out, &b, depth, bound, out_w);
  for (i = 0u; ok && i < count; i++)
    ok = write_committee_line(out, &params[i]);
  if (!ok || ferror(out) || fflush(out) != 0)
    return diag_fail(diag, "IO", NULL, "cannot write the TFHE circuit");
  return 1;
}
