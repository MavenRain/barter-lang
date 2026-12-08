/* T2 Noir library export for `langc [--kit] noir PROG` (see noir.h).
   Ported from gavel-lang. */
#include "front/noir.h"

#include <stdint.h>
#include <string.h>

#include "front/poseidon_nr.h"

typedef struct {
  uint32_t fam_params;
  uint32_t fam_members;
  uint32_t fam_height;
} NoirIds;

typedef struct {
  const char *name;
  uint64_t n;
  uint64_t t;
  uint64_t q;
} NoirParam;

static const char NOIR_HEAD[] =
    "// barter-lang T2: the Noir relations over the BN254 scalar field with\n"
    "// circomlib Poseidon. Made by `langc noir`. Do not edit it: the gate\n"
    "// compares it byte for byte.\n"
    "// Message tags: 3 matches guest msIntent; 5 to 14 are the T2 relation tags.\n"
    "pub global TAG_INTENT: Field = 3;\n"
    "pub global TAG_STMT: Field = 5;\n"
    "pub global TAG_CROSS: Field = 6;\n"
    "pub global TAG_ELIG: Field = 7;\n"
    "pub global TAG_SECRET: Field = 8;\n"
    "pub global TAG_LEAF: Field = 9;\n"
    "pub global TAG_NODE: Field = 10;\n"
    "pub global TAG_HANDLE: Field = 11;\n"
    "pub global TAG_SHARE: Field = 12;\n"
    "pub global TAG_KEY: Field = 13;\n"
    "pub global TAG_CT: Field = 14;\n"
    "pub global DEPTH: u32 = 8;\n"
    "\n"
    "// Fixed OI-14 TFHE profile for r_share (LWE_N = 918, LWE_Q = 2^64,\n"
    "// LWE_B = 2^46).\n"
    "pub global LWE_N: u32 = 918;\n"
    "pub global LWE_Q: u128 = 18446744073709551616;\n"
    "pub global LWE_B: u64 = 70368744177664;\n"
    "\n";

static const char NOIR_PARAMS_HDR[] =
    "// For each closed Params def P: committee size N_<P>, threshold T_<P>,\n"
    "// and amend quorum Q_<P>.\n";

static const char *const NOIR_TAIL[] = {
    "\n"
    "fn pow5(x: Field) -> Field {\n"
    "    let x2 = x * x;\n"
    "    x2 * x2 * x\n"
    "}\n"
    "\n"
    "fn mix(s: [Field; 3]) -> [Field; 3] {\n"
    "    [\n"
    "        PS_M[0][0] * s[0] + PS_M[0][1] * s[1] + PS_M[0][2] * s[2],\n"
    "        PS_M[1][0] * s[0] + PS_M[1][1] * s[1] + PS_M[1][2] * s[2],\n"
    "        PS_M[2][0] * s[0] + PS_M[2][1] * s[1] + PS_M[2][2] * s[2],\n"
    "    ]\n"
    "}\n"
    "\n"
    "fn perm(s0: [Field; 3]) -> [Field; 3] {\n"
    "    let mut s = s0;\n"
    "    for i in 0..65 {\n"
    "        let a = [s[0] + PS_C[i][0], s[1] + PS_C[i][1], s[2] + PS_C[i][2]];\n"
    "        let b = if (i < 4) | (i >= 61) {\n"
    "            [pow5(a[0]), pow5(a[1]), pow5(a[2])]\n"
    "        } else {\n"
    "            [pow5(a[0]), a[1], a[2]]\n"
    "        };\n"
    "        s = mix(b);\n"
    "    }\n"
    "    s\n"
    "}\n"
    "\n"
    "// Circomlib Poseidon over BN254 Fr, width 3, 8 full and 57 partial rounds.\n"
    "pub fn hash2(a: Field, b: Field) -> Field {\n"
    "    perm([0, a, b])[0]\n"
    "}\n",
    "\n"
    "// Tagged two-input hash: matches guest msWord.\n"
    "pub fn ms_word(t: Field, x: Field, y: Field) -> Field {\n"
    "    hash2(t, hash2(x, y))\n"
    "}\n"
    "\n"
    "// Intent message hash: matches guest msIntent (tag 3).\n"
    "pub fn ms_intent(nf: Field, tin: Field, tout: Field, so: Field, ws: Field, wlp: Field, dl: Field) -> Field {\n"
    "    ms_word(TAG_INTENT, nf, hash2(tin, hash2(tout, hash2(so, hash2(ws, hash2(wlp, dl))))))\n"
    "}\n"
    "\n"
    "// Blinded commitment of a sealed amount.\n"
    "pub fn cm(v: Field, rho: Field) -> Field {\n"
    "    hash2(v, rho)\n"
    "}\n"
    "\n"
    "// Statement word folding the intent message and the sealed amount commitments.\n"
    "pub fn stmt(msg: Field, cm_a: Field, cm_m: Field) -> Field {\n"
    "    ms_word(TAG_STMT, msg, hash2(cm_a, cm_m))\n"
    "}\n"
    "\n"
    "// bits[i] is the index bit at level i (level 0 is the leaf). Bit 0: the\n"
    "// current node is the left child. Bit 1: the current node is the right child.\n"
    "pub fn merkle_root(leaf: Field, path: [Field; DEPTH], bits: [Field; DEPTH]) -> Field {\n"
    "    let mut cur = leaf;\n"
    "    for i in 0..DEPTH {\n"
    "        let b = bits[i];\n"
    "        assert(b * (1 - b) == 0);\n"
    "        let sib = path[i];\n"
    "        let left = cur + b * (sib - cur);\n"
    "        let right = sib + b * (cur - sib);\n"
    "        cur = ms_word(TAG_NODE, left, right);\n"
    "    }\n"
    "    cur\n"
    "}\n",
    "\n"
    "// Packs 3 words below 2^64 into one field element below 2^192.\n"
    "pub fn pack3(w0: u64, w1: u64, w2: u64) -> Field {\n"
    "    (w0 as Field) + (w1 as Field) * 18446744073709551616 + (w2 as Field) * 340282366920938463463374607431768211456\n"
    "}\n"
    "\n"
    "// Packed hash chain of xs under the tag t. The start value binds t and N.\n"
    "// Each group of 3 words (zero tail) is one pack3 value and one hash2 step.\n"
    "pub fn chain1<let N: u32>(t: Field, xs: [u64; N]) -> Field {\n"
    "    let mut h = hash2(t, N as Field);\n"
    "    let mut x: Field = 0;\n"
    "    let mut m: Field = 1;\n"
    "    for j in 0..N {\n"
    "        x += (xs[j] as Field) * m;\n"
    "        if j % 3 == 2 {\n"
    "            h = hash2(h, x);\n"
    "            x = 0;\n"
    "            m = 1;\n"
    "        } else {\n"
    "            m *= 18446744073709551616;\n"
    "        }\n"
    "    }\n"
    "    if N % 3 != 0 {\n"
    "        h = hash2(h, x);\n"
    "    }\n"
    "    h\n"
    "}\n",
    "\n"
    "// r_intent: the intent is well formed and the prover knows its sealed amounts.\n"
    "pub fn r_intent(d: Field, nf: Field, tin: Field, tout: Field, so: u64, ws: u32, wlp: u32, dl: u32, a: u64, rho_a: Field, m: u64, rho_m: Field) {\n"
    "    assert(a >= 1);\n"
    "    assert(m <= so);\n"
    "    let msg = ms_intent(nf, tin, tout, so as Field, ws as Field, wlp as Field, dl as Field);\n"
    "    assert(stmt(msg, cm(a as Field, rho_a), cm(m as Field, rho_m)) == d);\n"
    "}\n",
    "\n"
    "// r_cross: bit is the guest decayTest at the clamped height.\n"
    "pub fn r_cross(d: Field, nf: Field, tin: Field, tout: Field, so: u64, ws: u32, wlp: u32, dl: u32, cm_a: Field, m: u64, rho_m: Field, o: u64, rho_o: Field, h: u32, bit: Field) {\n"
    "    assert(bit * (1 - bit) == 0);\n"
    "    let wl: u128 = (wlp as u128) + 1;\n"
    "    let s: u128 = ws as u128;\n"
    "    let hh: u128 = h as u128;\n"
    "    let hc: u128 = if hh < s { s } else if hh > s + wl { s + wl } else { hh };\n"
    "    let lhs = wl * (so as u128) + hc * (m as u128) + s * (so as u128);\n"
    "    let rhs = wl * (o as u128) + hc * (so as u128) + s * (m as u128);\n"
    "    assert((lhs <= rhs) == (bit == 1));\n"
    "    let msg = ms_intent(nf, tin, tout, so as Field, ws as Field, wlp as Field, dl as Field);\n"
    "    let st = stmt(msg, cm_a, cm(m as Field, rho_m));\n"
    "    let right = ms_word(TAG_CROSS, cm(o as Field, rho_o), ms_word(TAG_CROSS, h as Field, bit));\n"
    "    assert(ms_word(TAG_CROSS, st, right) == d);\n"
    "}\n",
    "\n"
    "// r_elig: the signer of the statement message sm is a leaf of the member tree.\n"
    "pub fn r_elig(d: Field, root: Field, hu: Field, sm: Field, rho: Field, key_id: Field, path: [Field; DEPTH], bits: [Field; DEPTH]) {\n"
    "    let c_u = ms_word(TAG_SECRET, rho, 0);\n"
    "    let leaf = ms_word(TAG_LEAF, key_id, c_u);\n"
    "    assert(merkle_root(leaf, path, bits) == root);\n"
    "    assert(ms_word(TAG_HANDLE, rho, sm) == hu);\n"
    "    assert(ms_word(TAG_ELIG, root, ms_word(TAG_ELIG, hu, sm)) == d);\n"
    "}\n",
    "\n"
    "// r_share: dsh is the TFHE LWE partial decryption of the ciphertext (a, b)\n"
    "// under the key share s with the centered noise e, |e| <= bnd: dsh = <a, s>\n"
    "// + e mod q, 0 <= dsh < q. k is the wrap count plus 1, so k >= 0 for every\n"
    "// honest e. d folds it, idx, the key commitment chain1(13, s), the\n"
    "// ciphertext commitment (chain1(14, a), then b) and dsh. q, bnd and N are\n"
    "// parameters; LWE_* is the fixed OI-14 profile.\n"
    "pub fn r_share<let N: u32>(q: u128, bnd: u64, it: Field, idx: Field, d: Field, a: [u64; N], b: u64, s: [u64; N], e: Field, k: Field, dsh: u64) {\n"
    "    assert(N <= 65536);\n"
    "    assert(q >= 2);\n"
    "    assert(q <= 18446744073709551616);\n"
    "    assert((bnd as u128) < q);\n"
    "    let mut acc: Field = 0;\n"
    "    for j in 0..N {\n"
    "        assert((a[j] as u128) < q);\n"
    "        assert((s[j] as u128) < q);\n"
    "        acc += (a[j] as Field) * (s[j] as Field);\n"
    "    }\n"
    "    assert((b as u128) < q);\n"
    "    assert((dsh as u128) < q);\n"
    "    let eb = e + (bnd as Field);\n"
    "    eb.assert_max_bit_size::<65>();\n"
    "    assert((eb as u128) <= 2 * (bnd as u128));\n"
    "    k.assert_max_bit_size::<144>();\n"
    "    assert(acc + e + (q as Field) == (dsh as Field) + k * (q as Field));\n"
    "    let key_cm = chain1(TAG_KEY, s);\n"
    "    let ct_cm = ms_word(TAG_CT, chain1(TAG_CT, a), b as Field);\n"
    "    let left = ms_word(TAG_SHARE, it, idx);\n"
    "    let right = ms_word(TAG_SHARE, key_cm, ms_word(TAG_SHARE, ct_cm, dsh as Field));\n"
    "    assert(ms_word(TAG_SHARE, left, right) == d);\n"
    "}\n",
};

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

static int find_ids(const Machine *m, NoirIds *ids, Diag *diag) {
  int ok = find_family(m, "Params", &ids->fam_params) &&
           find_family(m, "Members", &ids->fam_members) &&
           find_family(m, "Height", &ids->fam_height);
  return ok ? 1 : diag_fail(diag, "INTERNAL", "noir", "missing domain declaration");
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

static int dec_params(const Machine *m, const NoirIds *ids, const Value *v, NoirParam *out) {
  if (!ctor_at(m, v, ids->fam_params, 0u) || v->argc != 7u)
    return 0;
  return dec_members_len(m, ids->fam_members, v->args[0], &out->n) &&
         dec_height(m, ids->fam_height, v->args[1], &out->t) &&
         dec_height(m, ids->fam_height, v->args[2], &out->q);
}

static void collect_param_def(Machine *m, const NoirIds *ids, uint32_t i,
                              NoirParam *params, uint32_t *count) {
  const DefInfo *d = &m->defs[i];
  const Value *v;
  NoirParam *rec;
  if (d->origin != ORIGIN_PROGRAM || !is_family(d->type, ids->fam_params, 0u))
    return;
  rec = &params[*count];
  m->def = d->name;
  m->fuel = EVAL_FUEL_STEPS;
  v = def_value(m, i);
  rec->name = d->name;
  *count += dec_params(m, ids, v, rec) ? 1u : 0u;
}

static int collect_params(Machine *m, Diag *diag, NoirParam **out, uint32_t *count) {
  NoirIds ids;
  size_t cap = (size_t)m->def_count + 1u;
  NoirParam *params;
  uint32_t i;
  uint32_t n = 0u;
  if (!find_ids(m, &ids, diag))
    return 0;
  params = arena_alloc(m->arena, cap * sizeof *params);
  if (params == NULL)
    return diag_fail(diag, "OOM", "noir", "out of memory");
  for (i = 0u; i < m->def_count && !m->diag->set; i++)
    collect_param_def(m, &ids, i, params, &n);
  m->def = "noir";
  if (m->diag->set) {
    if (diag != m->diag)
      diag_fail(diag, m->diag->code, m->diag->def, "%s", m->diag->msg);
    return 0;
  }
  *out = params;
  *count = n;
  return 1;
}

static char n_char(char c) {
  if (c >= 'a' && c <= 'z')
    return (char)(c - 'a' + 'A');
  if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_')
    return c;
  return '_';
}

static char *noir_name(Machine *m, const char *name) {
  size_t len = strlen(name);
  size_t i;
  char *buf = arena_alloc(m->arena, len + 1u);
  if (buf == NULL)
    return NULL;
  for (i = 0u; i < len; i++)
    buf[i] = n_char(name[i]);
  buf[len] = '\0';
  return buf;
}

static const char *find_clash(const NoirParam *params, char *const *names,
                              uint32_t i, const char *want) {
  uint32_t j;
  for (j = 0u; j < i; j++) {
    if (strcmp(names[j], want) == 0)
      return params[j].name;
  }
  return NULL;
}

static int check_param(Machine *m, Diag *diag, const NoirParam *params,
                       char **names, uint32_t i) {
  const NoirParam *p = &params[i];
  const char *prev;
  names[i] = noir_name(m, p->name);
  if (names[i] == NULL)
    return diag_fail(diag, "OOM", "noir", "out of memory");
  prev = find_clash(params, names, i, names[i]);
  if (prev != NULL)
    return diag_fail(diag, "REFUSE_NOIR", p->name,
                     "its Noir name is the Noir name of the Params def '%s'", prev);
  if (p->n > (uint64_t)UINT32_MAX)
    return diag_fail(diag, "REFUSE_NOIR", p->name,
                     "its committee size is above the u32 range");
  if (p->t > (uint64_t)UINT32_MAX)
    return diag_fail(diag, "REFUSE_NOIR", p->name,
                     "its threshold is above the u32 range");
  if (p->q > (uint64_t)UINT32_MAX)
    return diag_fail(diag, "REFUSE_NOIR", p->name,
                     "its quorum is above the u32 range");
  return 1;
}

static int write_str(FILE *out, const char *s) {
  return fputs(s, out) != EOF;
}

static int write_hex_fe(FILE *out, const uint32_t w[8]) {
  uint32_t i;
  if (fputs("0x", out) == EOF)
    return 0;
  for (i = 8u; i > 0u; i--) {
    if (fprintf(out, "%08x", (unsigned)w[i - 1u]) < 0)
      return 0;
  }
  return 1;
}

static int write_nr_row(FILE *out, const uint32_t (*row)[8]) {
  uint32_t j;
  if (fputs("    [", out) == EOF)
    return 0;
  for (j = 0u; j < PS_NR_WIDTH; j++) {
    if (!write_hex_fe(out, row[j]))
      return 0;
    if (fputs(j + 1u < PS_NR_WIDTH ? ", " : "],\n", out) == EOF)
      return 0;
  }
  return 1;
}

static int write_psconst(FILE *out) {
  uint32_t i;
  if (fprintf(out, "// @PSCONST@ begin\n"
                   "global PS_M: [[Field; %u]; %u] = [\n",
              (unsigned)PS_NR_WIDTH, (unsigned)PS_NR_WIDTH) < 0)
    return 0;
  for (i = 0u; i < PS_NR_WIDTH; i++) {
    if (!write_nr_row(out, &ps_nr_mds[i * PS_NR_WIDTH]))
      return 0;
  }
  if (fprintf(out, "];\n"
                   "global PS_C: [[Field; %u]; %u] = [\n",
              (unsigned)PS_NR_WIDTH, (unsigned)PS_NR_ROUNDS) < 0)
    return 0;
  for (i = 0u; i < PS_NR_ROUNDS; i++) {
    if (!write_nr_row(out, &ps_nr_rc[i * PS_NR_WIDTH]))
      return 0;
  }
  return fputs("];\n// @PSCONST@ end\n", out) != EOF;
}

static int write_param(FILE *out, const char *name, const NoirParam *p) {
  return fprintf(out,
                 "pub global N_%s: u32 = %llu;\n"
                 "pub global T_%s: u32 = %llu;\n"
                 "pub global Q_%s: u32 = %llu;\n",
                 name, (unsigned long long)p->n,
                 name, (unsigned long long)p->t,
                 name, (unsigned long long)p->q) >= 0;
}

int report_noir(Machine *m, FILE *out, Diag *diag) {
  NoirParam *params = NULL;
  uint32_t count = 0u;
  char **names;
  uint32_t i;
  size_t k;
  int ok;
  if (!collect_params(m, diag, &params, &count))
    return 0;
  names = arena_alloc(m->arena, ((size_t)count + 1u) * sizeof *names);
  if (names == NULL)
    return diag_fail(diag, "OOM", "noir", "out of memory");
  for (i = 0u; i < count; i++) {
    if (!check_param(m, diag, params, names, i))
      return 0;
  }
  ok = write_str(out, NOIR_HEAD) && write_psconst(out) && write_str(out, NOIR_PARAMS_HDR);
  for (i = 0u; ok && i < count; i++)
    ok = write_param(out, names[i], &params[i]);
  for (k = 0u; ok && k < sizeof NOIR_TAIL / sizeof NOIR_TAIL[0]; k++)
    ok = write_str(out, NOIR_TAIL[k]);
  if (!ok || ferror(out) || fflush(out) != 0)
    return diag_fail(diag, "IO", NULL, "cannot write the Noir text");
  return 1;
}
