/* The domain supplies declarations. Only the authoring selection,
   restrictions and named PLAN section 6 obligations live here. */
#include "mcp/tools.h"
#include "front/fmt.h"
#include "front/front.h"
#include "front/json.h"
#include "front/report.h"

#include <stdio.h>
#include <string.h>

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define CATALOG_ARENA ((size_t)128 << 20)

typedef enum {
  NUMERIC, IDENTIFIER, FAMILY, SEALED_FAMILY, ALIAS, OPERATION, LAW_OPERATION
} Role;

typedef struct {
  const char *name;
  int line;
  Role role;
  const char *rules[3];
} Base;

#define READ "Direct elimination, folding or projection has kernel cause REFUSE_READ."
#define CELL "Use Amount, Height, Token or Sum Unit Unit. Other direct type arguments give REFUSE_FORMER (REFUSE_CELL)."
#define GROW "Apply fully in runtime code. A partial application or a result beyond the 128-bit intermediate limit gives REFUSE_BOUND."
#define BOUNDED "Apply fully in runtime code. Arguments and bounded record fields must fit their input widths (REFUSE_BOUND)."

static const Base types[] = {
  {"Amount", 312, NUMERIC, {READ,
    "Use amLe for comparison. Amount inputs are 64-bit with 128-bit intermediates.",
    "Use amSucc only on closed literals, as in amSucc amZero for one. Use amAdd with a variable."}},
  {"Height", 313, NUMERIC, {READ,
    "Use htLe for comparison. Height inputs are 32-bit with 128-bit intermediates.",
    "Use htSucc only on closed literals, as in htSucc htZero for one. Use htAdd with a variable."}},
  {"Window", 465, NUMERIC, {READ,
    "Construct window with a 32-bit start and a 32-bit length predecessor. Length is positive and at most 2^32.",
    "Use wStart and wLen to read a window."}},
  {"Token", 1503, IDENTIFIER, {READ,
    "Use tkEq on Token inputs. The token constructor takes an internal Nat identifier."}},
  {"Nullifier", 1508, IDENTIFIER, {READ,
    "Use nfEq on Nullifier inputs. The nullifier constructor takes an internal Nat identifier."}},
  {"Key", 1518, IDENTIFIER, {READ,
    "Pass a Key input. The key constructor wraps a Pt1 point."}},
  {"Sig", 1519, IDENTIFIER, {READ,
    "Pass a Sig input. The sig constructor takes a Pt1 point and an Fr scalar."}},
  {"Commitment", 1520, IDENTIFIER, {READ,
    "Pass a Commitment input. The commitment constructor takes an internal Nat identifier."}},
  {"Root", 1521, IDENTIFIER, {READ,
    "Pass a Root input. The root constructor takes an internal Nat identifier."}},
  {"Sealed", 285, SEALED_FAMILY, {CELL,
    "The same parameter rule applies to seal. Elimination, folding and projection are law-only."}},
  {"Enc", 286, ALIAS, {"Enc A is an alias for Sealed A.", CELL}},
  {"Intent", 1529, FAMILY, {
    "Keep itAmtIn and itMinOut as Sealed Amount and itDecoy as Sealed Height.",
    "Use 64-bit Amount and 32-bit Height inputs, including sealed fields and both Window components."}},
  {"Quote", 1530, FAMILY, {
    "Supply a Sealed Amount with a 64-bit input and the solver Key. Keep qtOut sealed."}},
  {"Transfer", 1531, FAMILY, {
    "Supply the Token, Amount and both Key values in source then destination order."}},
  {"Fill", 1532, FAMILY, {
    "A Fill carries the Intent, Quote, both Transfer legs and the fill Height."}},
  {"Outcome", 1850, FAMILY, {
    "Handle settled with both transfers and unfilled with no transfers. Rejection belongs to Verdict."}},
  {"Reason", 1536, FAMILY, {
    "Use a declared rejection reason such as badCert or reused. A Reason carries no accepted value."}},
  {"Verdict", 1539, FAMILY, {
    "Supply the result type. Handle accept with a value and reject with a Reason."}},
  {"Statement", 1974, FAMILY, {
    "Match the signed statement and height using smFill, smAmend or smWithdraw."}},
  {"Certificate", 1976, FAMILY, {
    "A Certificate pairs a Statement with Sigs. Construction alone does not verify signatures."}},
  {"Params", 1968, FAMILY, {
    "Supply prFloor for tMin <= prT and prRange for pcIn on Prices. Invalid closed proofs can give REFUSE_FLOOR."}},
  {"Members", 1935, FAMILY, {
    "Use mbNil or mbCons with a Key and the remaining Members. The threshold belongs to Params."}},
  {"Prices", 1942, FAMILY, {
    "Supply the low, build and export prices as Amount values. Params requires the pcIn range proof."}},
  {"Book", 2083, FAMILY, {
    "Supply both Accts and Spent. Settlement checks the nullifier against this Book."}},
  {"Fe", 488, FAMILY, {
    "Pass an Fe input. The eight Word fields use the internal prelude and cannot be written as guest Word literals."}},
  {"Share", 2071, FAMILY, {
    "Pass a Share input. Its Word count and WLL public inputs and proof use the internal Word prelude."}},
  {"Amendment", 2068, FAMILY, {
    "Supply the proposed parameters and Root digest. govAmend checks the proposal and builds its proof fields."}},
  {"Entry", 2075, FAMILY, {
    "Include the height. enFill takes Intent, Quote, Certificate, Height and Share.",
    "Bounded fields are checked at construction in runtime code (REFUSE_BOUND)."}},
  {"Log", 2076, FAMILY, {
    "Use lgNil or lgCons with an Entry and a Log. Preserve order for govReplay."}},
  {"GovState", 2088, FAMILY, {
    "Keep the current and next Params, activation Height and Book distinct. Same-height fills use the current Params."}}
};

static const Base operations[] = {
  {"amLe", 314, OPERATION, {"Compare Amount values. A result of inr unit means the first is at most the second."}},
  {"amSelect", 319, OPERATION, {"Supply the result type. Choose the first branch when the first Amount is at most the second."}},
  {"amMax", 324, OPERATION, {"Return the larger Amount. The bound uses the larger input bound."}},
  {"amMin", 329, OPERATION, {"Return the smaller Amount. The bound still uses the larger input bound."}},
  {"amAdd", 336, OPERATION, {GROW, "Use this for addition to a variable Amount."}},
  {"amScale", 338, OPERATION, {GROW, "Pass the public Height scalar first, then the Amount."}},
  {"htLe", 438, OPERATION, {"Compare Height values. A result of inr unit means the first is at most the second."}},
  {"htSelect", 443, OPERATION, {"Supply the result type. Choose the first branch when the first Height is at most the second."}},
  {"htAdd", 448, OPERATION, {GROW, "Use this for addition to a variable Height."}},
  {"htScale", 450, OPERATION, {GROW, "Pass the Height scalar first, then the Height to scale."}},
  {"wStart", 466, OPERATION, {"Read the start Height of a Window through this operation."}},
  {"wLen", 468, OPERATION, {GROW, "Returns the stored predecessor plus one. A Window input has length at most 2^32."}},
  {"wClamp", 1875, OPERATION, {BOUNDED, "Clamp the height from wStart through wStart plus wLen, inclusive."}},
  {"tkEq", 1504, OPERATION, {"Compare Token inputs. Equal tokens give inr unit."}},
  {"nfEq", 1509, OPERATION, {"Compare Nullifier inputs. Equal nullifiers give inr unit."}},
  {"encBind", 287, OPERATION, {CELL, "Supply both types and a function that returns a Sealed value."}},
  {"encMap", 290, OPERATION, {CELL, "Supply both types. The mapped result stays Sealed."}},
  {"encMap2", 1871, OPERATION, {
    "Supply three types and a binary function. This combines encBind and encMap on two sealed inputs.",
    "The direct type-argument check covers Sealed, seal, Enc, encBind and encMap. It does not inspect encMap2 as a head."}},
  {"open", 293, LAW_OPERATION, {
    "Law-only helper. Use a proof codomain such as Path or Trunc1. Runtime opening gives REFUSE_OPEN (REFUSE_LAW).",
    "Guest declarations use def. Looking up open does not discharge a law."}},
  {"decayTest", 1887, OPERATION, {BOUNDED,
    "Pass length at most 2^32, 32-bit start and clamped height below 2^33, then 64-bit output, startOut and minOut.",
    "The affine comparison uses 128-bit intermediates."}},
  {"decayAt", 1893, OPERATION, {BOUNDED,
    "Pass Intent, Height, then the clear quote output and minOut as two Amount values. Returns Sum Unit Unit."}},
  {"cross", 1898, OPERATION, {BOUNDED,
    "The quote output and minimum stay sealed. The result is Sealed (Sum Unit Unit)."}},
  {"certOpen", 2062, OPERATION, {
    "Pass the type, Params, Certificate, Statement and sealed input. Handle the Verdict, including badCert for a failed threshold check."}},
  {"settle", 3147, OPERATION, {BOUNDED,
    "Pass Params, Book, Intent, Quote, Certificate, Height, Fe and Share. Handle a Verdict of Outcome, including accepted unfilled."}},
  {"govAmend", 2142, OPERATION, {
    "Checks the quorum certificate, tMin floor and Prices range. Handle the Verdict before using the new Params."}},
  {"govReplay", 3394, OPERATION, {
    "Supply initial Params and an ordered Log. Handle rejection before using the resulting GovState."}}
};

typedef enum { DISCHARGED, ASSUMED, AT_TARGET, EXTERNAL } Bucket;
typedef struct {
  const char *name;
  Bucket bucket;
  const char *summary;
  const char *links[8];
} Obligation;

static const char *const buckets[] = {"DISCHARGED", "ASSUMED", "AT TARGET", "EXTERNAL"};

/* These are PLAN classifications. The three other assumptions (Poseidon
   collision resistance, Keccak-256 as a random oracle and Schnorr EUF-CMA
   on BN254 G1) have no ID. Never manufacture a lookup key for them. */
static const Obligation plan[] = {
  {"S1", DISCHARGED,
   "Settlement follows its checks. Success with funds yields both transfers, success without funds yields unfilled, and failed checks give their rejection reasons.",
   {"s1Accept", "s1Unfilled", "s1Expired", "s1BadPair", "s1BadProof",
    "s1BadCert", "s1BadShare", "s1BelowFloor"}},
  {"S2", DISCHARGED,
   "Opening cross agrees with decayAt on the open quote output and minimum at the given height.",
   {"openMap2", "s2Cross"}},
  {"S3", DISCHARGED,
   "Two quotes from the same solver with equal open outputs give the same settlement.",
   {"s3Quote"}},
  {"S5", DISCHARGED, "A fill settles both transfer legs together.", {"s5Fill"}},
  {"G1", DISCHARGED,
   "Replay of the amendment entries agrees with the amendment fold on the next parameters.",
   {"g1Go", "g1Fix"}},
  {"G2", DISCHARGED,
   "A fill at the amendment height uses the parameters in force before that amendment.",
   {"g2Cur", "g2Same"}},
  {"G3", DISCHARGED, "Each Params threshold is at least tMin.", {"g3Floor"}},
  {"N1", DISCHARGED,
   "A spent nullifier gives the reused rejection in settlement and at a replay step.",
   {"n1Reused", "n1Replay"}},
  {"G4", ASSUMED, "Signature unforgeability rests on the Schnorr assumption.", {NULL}},
  {"Z1", ASSUMED, "Soundness of the Noir proofs, including the TFHE share proof.", {NULL}},
  {"M1", ASSUMED, "WRK security against up to n - 1 malicious members allows abort.", {NULL}},
  {"M3", ASSUMED, "The operating system supplies a fresh uniform seed for each run.", {NULL}},
  {"S6", AT_TARGET, "Homomorphism of open at T3 and T4 is a target-level obligation.", {NULL}},
  {"S4", EXTERNAL, "Privacy as indistinguishability is external to the checker.", {NULL}},
  {"M2", EXTERNAL, "Private, authenticated member links rely on each member's TLS proxy.", {NULL}}
};

typedef struct {
  DeclList source;
  const Decl *types[COUNT(types)];
  const Decl *operations[COUNT(operations)];
  const Decl *laws[24];
} Catalog;

/* Distinguish the absence of a row from corrupt inventory. An ordinary
   family such as S1 can share a name with a plan ID, never with a law. */
static const Decl *unique(const DeclList *decls, const char *name) {
  const Decl *found = NULL;
  for (size_t i = 0; i < decls->count; ++i) {
    const Decl *d = &decls->items[i];
    if (strcmp(name, d->name)) continue;
    if (found) return NULL;
    found = d;
  }
  return found;
}

static const Decl *law_named(const Catalog *c, const char *name) {
  for (size_t i = 0; i < COUNT(c->laws); i++)
    if (!strcmp(c->laws[i]->name, name)) return c->laws[i];
  return NULL;
}

static int bind_base(const DeclList *source, const Base *rows, size_t n,
                     int operation, const Decl **out) {
  for (size_t i = 0; i < n; ++i) {
    const Base *r = &rows[i];
    int op = r->role == OPERATION || r->role == LAW_OPERATION;
    if (op != operation || !r->rules[0]) return 0;
    const Decl *d = unique(source, r->name);
    if (!d || d->line != r->line || d->origin != ORIGIN_DOMAIN ||
        d->kind != (op || r->role == ALIAS ? DECL_DEF : DECL_FAMILY) ||
        d->is_law != (r->role == LAW_OPERATION) ||
        d->is_sealed != (r->role == SEALED_FAMILY) || d->is_opaque || d->is_rec) return 0;
    for (size_t j = 0; j < i; ++j)
      if (out[j] == d) return 0;
    out[i] = d;
  }
  return 1;
}

static int valid_plan(const Catalog *c) {
  size_t totals[COUNT(buckets)] = {0};
  for (size_t i = 0; i < COUNT(plan); ++i) {
    const Obligation *o = &plan[i];
    if ((unsigned)o->bucket >= COUNT(buckets) || !o->summary[0] || law_named(c, o->name) ||
        (o->bucket == DISCHARGED) != (o->links[0] != NULL)) return 0;
    for (size_t j = 0; j < i; ++j)
      if (!strcmp(o->name, plan[j].name)) return 0;
    ++totals[o->bucket];
    for (size_t j = 0; j < COUNT(o->links); ++j) {
      const char *name = o->links[j];
      if (!name) continue;
      if ((j && !o->links[j - 1]) || !law_named(c, name)) return 0;
      for (size_t k = 0; k < j; ++k)
        if (!strcmp(name, o->links[k])) return 0;
    }
  }
  return totals[DISCHARGED] == 8 && totals[ASSUMED] == 4 &&
         totals[AT_TARGET] == 1 && totals[EXTERNAL] == 2;
}

static int index_domain(Catalog *c) {
  if (COUNT(types) != 30 || COUNT(operations) != 26 || report_law_count() != COUNT(c->laws))
    return 0;
  if (!bind_base(&c->source, types, COUNT(types), 0, c->types) ||
      !bind_base(&c->source, operations, COUNT(operations), 1, c->operations)) return 0;
  for (size_t i = 0; i < COUNT(c->types); ++i)
    for (size_t j = 0; j < COUNT(c->operations); ++j)
      if (c->types[i] == c->operations[j]) return 0;
  size_t n = 0;
  for (size_t i = 0; i < c->source.count; ++i) {
    const Decl *d = &c->source.items[i];
    if (!d->is_law) continue;
    if (n == COUNT(c->laws) || d->origin != ORIGIN_DOMAIN || d->kind != DECL_DEF ||
        d->line <= 0 || unique(&c->source, d->name) != d || !report_law_group(d->name))
      return 0;
    c->laws[n++] = d;
  }
  return n == COUNT(c->laws) && valid_plan(c);
}

static void strings(McpWriter *w, const char *const *items, size_t n) {
  mcp_put(w, "[");
  for (size_t i = 0; i < n && items[i]; ++i) {
    if (i) mcp_put(w, ",");
    mcp_string(w, items[i]);
  }
  mcp_put(w, "]");
}

static void declaration(McpWriter *w, Arena *arena, const Catalog *c, const Decl *d, int head) {
  FmtText text;
  fmt_text_init(&text, arena);
  size_t i = (size_t)(d - c->source.items);
  if (head) fmt_decl_head(&text, c->source.items, i);
  else fmt_decl(&text, c->source.items, i);
  char line[32];
  int n = snprintf(line, sizeof line, "%d", d->line);
  if (text.oom || !text.len || n < 1 || (size_t)n >= sizeof line) {
    w->failed = 1;
    return;
  }
  mcp_put(w, ",\"line\":");
  mcp_put(w, line);
  mcp_put(w, head ? ",\"signature\":" : ",\"declaration\":");
  mcp_quote(w, (McpSpan){text.data, text.len});
}

static void entries(McpWriter *w, Arena *arena, const Catalog *c,
                    const Base *rows, const Decl *const *decls, size_t count) {
  mcp_put(w, "[");
  for (size_t i = 0; i < count && !w->failed; ++i) {
    const Base *r = &rows[i];
    if (i) mcp_put(w, ",");
    mcp_put(w, "{\"name\":");
    mcp_string(w, r->name);
    declaration(w, arena, c, decls[i], 1);
    mcp_put(w, ",\"restrictions\":");
    strings(w, r->rules, COUNT(r->rules));
    if (r->role == OPERATION || r->role == LAW_OPERATION) {
      mcp_put(w, decls[i]->is_law ? ",\"lawOnly\":true" : ",\"lawOnly\":false");
    } else {
      mcp_put(w, ",\"protectedRead\":");
      if (r->role == NUMERIC) mcp_string(w, "REFUSE_DIV");
      else if (r->role == IDENTIFIER) mcp_string(w, "REFUSE_UNSEAL");
      else mcp_put(w, "null");
    }
    mcp_put(w, "}");
  }
  mcp_put(w, "]");
}

static McpOutcome show_law(McpWriter *w, Arena *arena, const Catalog *c, const char *name) {
  const Decl *d = law_named(c, name);
  if (d) {
    mcp_put(w, "{\"kind\":\"definition\",\"name\":");
    mcp_string(w, d->name);
    mcp_put(w, ",\"group\":");
    mcp_string(w, report_law_group(d->name));
    declaration(w, arena, c, d, 0);
    mcp_put(w, "}");
    return MCP_SUCCESS;
  }
  for (size_t i = 0; i < COUNT(plan); ++i) {
    const Obligation *o = &plan[i];
    if (strcmp(name, o->name)) continue;
    mcp_put(w, "{\"kind\":\"obligation\",\"name\":");
    mcp_string(w, o->name);
    mcp_put(w, ",\"bucket\":");
    mcp_string(w, buckets[o->bucket]);
    mcp_put(w, ",\"summary\":");
    mcp_string(w, o->summary);
    mcp_put(w, ",\"definitions\":");
    strings(w, o->links, COUNT(o->links));
    mcp_put(w, "}");
    return MCP_SUCCESS;
  }
  mcp_put(w, "{\"error\":{\"kind\":\"unknown_name\",\"message\":"
             "\"No embedded law definition or named plan obligation has this name.\"}}");
  return MCP_TOOL_ERROR;
}

static McpOutcome explain(McpWriter *w, const char *code) {
  const char *hint = code_hint(code);
  if (!hint) {
    mcp_put(w, "{\"error\":{\"kind\":\"no_hint\",\"message\":"
               "\"No public hint for this code. Read the diagnostic and consult list-base.\"}}");
    return MCP_TOOL_ERROR;
  }
  mcp_put(w, "{\"code\":");
  mcp_string(w, code);
  mcp_put(w, ",\"hint\":");
  mcp_string(w, hint);
  mcp_put(w, "}");
  return MCP_SUCCESS;
}

McpOutcome mcp_reference(const McpCall *call, McpWriter *out) {
  char key[129];
  if (call->tool != MCP_LIST_BASE) {
    if (!call->input.data || !call->input.len || call->input.len >= sizeof key ||
        memchr(call->input.data, 0, call->input.len)) return MCP_INTERNAL;
    memcpy(key, call->input.data, call->input.len);
    key[call->input.len] = 0;
    if (call->tool == MCP_EXPLAIN) {
      McpOutcome result = explain(out, key);
      return out->failed ? MCP_INTERNAL : result;
    }
    if (call->tool != MCP_SHOW_LAW) return MCP_INTERNAL;
  }

  /* Parse only the compiled bytes. No guest text, filesystem or checking. */
  Arena arena;
  Diag diag;
  TokenList tokens;
  Catalog c = {0};
  arena_init(&arena, CATALOG_ARENA);
  diag_init(&diag);
  McpOutcome result = MCP_INTERNAL;
  if (lex_source(&arena, "domain/domain.lang", (const char *)domain_source,
                 domain_source_len, &tokens, &diag) &&
      parse_source(&arena, "domain/domain.lang", ORIGIN_DOMAIN, &tokens, &c.source, &diag) &&
      !diag.set && index_domain(&c)) {
    if (call->tool == MCP_LIST_BASE) {
      mcp_put(out, "{\"types\":");
      entries(out, &arena, &c, types, c.types, COUNT(types));
      mcp_put(out, ",\"operations\":");
      entries(out, &arena, &c, operations, c.operations, COUNT(operations));
      mcp_put(out, "}");
      result = MCP_SUCCESS;
    } else {
      result = show_law(out, &arena, &c, key);
    }
  }
  arena_release(&arena);
  return out->failed ? MCP_INTERNAL : result;
}
