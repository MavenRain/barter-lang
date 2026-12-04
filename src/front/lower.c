/* The lowering from checked values to the first-order IR. SHARED by the tcc
   kits.

   Each entry is evaluated on variables for its parameters. The normal form
   is the residual program, and this file writes it as IR statements. Each
   value becomes an Operand: one word (see src/ir.h). An eliminator on a heap
   value loads the tag and the fields of the block. A fold over a list or a
   linear family walks the spine into a reversed chain, then folds the chain
   from its last node. The chain is a list: a block [1, word, rest]. */
#include "front/lower.h"

#include <string.h>

#include "front/check.h"

#define IR_PRINT_DEPTH_MAX 4000u

/* A value at run time: its word, a constant or a local. */
typedef struct {
  const IrExpr *w;
} Operand;

/* The local of a result. */
typedef struct {
  uint32_t w;
} Slot;

typedef struct Buf Buf;

/* The operand of a value lowered earlier: one lowering per Value pointer
   (flag 51). A block finds the entries of its own memo and of the blocks it
   is placed in (flag 52), so a local set in a sibling arm is never read. */
typedef struct {
  const Value *key;
  Operand op;
} Memo;

struct Buf {
  const IrStmt **items;
  size_t count;
  size_t cap;
  const Buf *parent; /* the block this one is placed in, or NULL */
  Memo *memo;        /* open addressing on the Value pointer */
  size_t memo_count;
  size_t memo_cap; /* 0 or a power of two */
};

/* S9a: the largest depth of run-time elims that test their `ih` variable at
   one time. */
#define LOW_WATCH_MAX 8u

typedef struct {
  Machine *m;
  uint32_t local_count;
  Operand *levels; /* the operand of each de Bruijn level */
  uint32_t level_count;
  uint32_t level_cap;
  uint32_t watch[LOW_WATCH_MAX]; /* the levels of the `ih` variables under test */
  uint32_t watch_count;
  uint32_t watch_hit; /* bit I: the lowering read the level watch[I] */
  uint32_t host; /* S9a: 1 in a host-form entry */
  struct Helpers *helpers; /* S9b: the helper table of the module */
  int in_helper;           /* S9b: 1 while the lowering of a helper runs */
} Low;

/* S9b (Q-S9b-3 (a)): the helper table of one module. A sealed def of
   HELPER_DEFS on an open argument lowers to a CALL of a helper: the def
   applied to the closed arguments and to one parameter for each open
   argument. The key is the def, the mask of the open arguments, the host
   flag and each closed argument by its value (closed_same, so two equal
   values at two addresses give one helper). The key keeps the first
   address; the arena is not freed between entries. */
#define HELPERS_MAX 64u
#define HELPER_ARGS_MAX 8u
#define HELPER_SAME_DEPTH 256u
/* The flag of a key. HELPER_TAG: the helper gives the tag of a Sum Unit
   Unit, and the caller makes the block again (flag_block). */
#define HELPER_TAG 1u

typedef struct {
  Op op;
  uint32_t def;  /* the def index of the sealed def */
  uint32_t mask; /* bit I: argument I is open */
  const Value *closed[HELPER_ARGS_MAX];
  uint32_t host;     /* the host flag of the entry that made the helper */
  uint32_t building; /* 1 while the lowering of the helper runs */
  uint32_t flag;     /* 0 or HELPER_TAG */
} HelperKey;

typedef struct Helpers {
  HelperKey keys[HELPERS_MAX];
  IrFunc fns[HELPERS_MAX];
  uint32_t count;
} Helpers;

/* 1 when bit I of MASK is set, else 0. */
static uint32_t open_at(uint32_t mask, uint32_t i) {
  return (mask >> i) & 1u;
}

static int oom(Low *l) {
  return diag_fail(l->m->diag, "OOM", l->m->def, "out of memory");
}

static int internal(Low *l, const char *what) {
  return diag_fail(l->m->diag, "INTERNAL", l->m->def, "the lowering found %s", what);
}

/* An operation that the Wasm host does not lower (S3). */
static int refuse(Low *l, const char *what) {
  return diag_fail(l->m->diag, "REFUSE_LOWER", l->m->def, "the Wasm host does not lower %s", what);
}

static IrExpr *expr_alloc(Low *l, IrExprKind kind) {
  IrExpr *e = arena_alloc(l->m->arena, sizeof *e);
  if (e == NULL)
    oom(l);
  else
    e->kind = kind;
  return e;
}

static const IrExpr *ex_const(Low *l, uint64_t value) {
  IrExpr *e = expr_alloc(l, IR_EXPR_CONST);
  if (e != NULL)
    e->value = value;
  return e;
}

static const IrExpr *ex_local(Low *l, uint32_t local) {
  IrExpr *e = expr_alloc(l, IR_EXPR_LOCAL);
  if (e != NULL)
    e->local = local;
  return e;
}

static const IrExpr *ex_bin(Low *l, IrOp op, const IrExpr *a, const IrExpr *b) {
  IrExpr *e = a == NULL || b == NULL ? NULL : expr_alloc(l, IR_EXPR_BINARY);
  if (e == NULL)
    return NULL;
  e->op = op;
  e->left = a;
  e->right = b;
  return e;
}

/* Word WORD of the block at ADDR. */
static const IrExpr *ex_load(Low *l, const IrExpr *base, uint32_t word) {
  IrExpr *e = base == NULL ? NULL : expr_alloc(l, IR_EXPR_LOAD);
  if (e == NULL)
    return NULL;
  e->left = base;
  e->field = word;
  return e;
}

static int is_const(const IrExpr *e, uint64_t value) {
  return e != NULL && e->kind == IR_EXPR_CONST && e->value == value;
}

static Operand operand(const IrExpr *w) {
  Operand o;
  o.w = w;
  return o;
}

static int give(Low *l, Operand *out, uint64_t w) {
  *out = operand(ex_const(l, w));
  return out->w != NULL;
}

static uint32_t local_new(Low *l) {
  return l->local_count++;
}

static Slot slot_new(Low *l) {
  Slot s;
  s.w = local_new(l);
  return s;
}

static Operand slot_get(Low *l, Slot s) {
  return operand(ex_local(l, s.w));
}

/* A new block, placed in PARENT (NULL for the body of an entry). */
static Buf buf_under(const Buf *parent) {
  Buf b;
  memset(&b, 0, sizeof b);
  b.parent = parent;
  return b;
}

/* The slot of KEY in MEMO (CAP entries): its entry, or the free slot
   where it goes. */
static size_t memo_slot(const Memo *memo, size_t cap, const Value *key) {
  size_t i = (((size_t)(uintptr_t)key) >> 4) * 2654435761u & (cap - 1u);
  while (memo[i].key != NULL && memo[i].key != key)
    i = (i + 1u) & (cap - 1u);
  return i;
}

/* 1 and OUT when V was lowered into B or into a block B is placed in. */
static int memo_find(const Buf *b, const Value *v, Operand *out) {
  size_t i;
  for (; b != NULL; b = b->parent) {
    if (b->memo_cap == 0)
      continue;
    i = memo_slot(b->memo, b->memo_cap, v);
    if (b->memo[i].key == v) {
      *out = b->memo[i].op;
      return 1;
    }
  }
  return 0;
}

static int memo_grow(Low *l, Buf *b) {
  size_t cap = b->memo_cap == 0 ? 16u : b->memo_cap * 2u;
  Memo *grown = arena_alloc(l->m->arena, cap * sizeof *grown);
  size_t i;
  if (grown == NULL)
    return oom(l);
  memset(grown, 0, cap * sizeof *grown);
  for (i = 0; i < b->memo_cap; i++)
    if (b->memo[i].key != NULL)
      grown[memo_slot(grown, cap, b->memo[i].key)] = b->memo[i];
  b->memo = grown;
  b->memo_cap = cap;
  return 1;
}

/* Records V as O in the memo of B. The table stays at most half full. */
static int memo_put(Low *l, Buf *b, const Value *v, Operand o) {
  size_t i;
  if (2u * (b->memo_count + 1u) > b->memo_cap && !memo_grow(l, b))
    return 0;
  i = memo_slot(b->memo, b->memo_cap, v);
  if (b->memo[i].key == NULL)
    b->memo_count++;
  b->memo[i].key = v;
  b->memo[i].op = o;
  return 1;
}

/* A value with a lowering worth one memo entry: an operation, a stuck
   operation, or (S9a) an application when no level is under test. A memo hit
   does not read the levels of the value, so an application is a key only when
   watch_count is 0. A number, a type, a variable and a closure are constants,
   a level or a diagnostic. */
static int memo_kind(const Low *l, const Value *v) {
  return v->kind == VAL_OP || v->kind == VAL_STUCK || (v->kind == VAL_APP && l->watch_count == 0u);
}

static int buf_grow(Low *l, Buf *b) {
  size_t cap = b->cap == 0 ? 8u : b->cap * 2u;
  const IrStmt **grown = arena_alloc(l->m->arena, cap * sizeof *grown);
  size_t i;
  if (grown == NULL)
    return oom(l);
  for (i = 0; i < b->count; i++)
    grown[i] = b->items[i];
  b->items = grown;
  b->cap = cap;
  return 1;
}

static int emit(Low *l, Buf *b, const IrStmt *s) {
  if (s == NULL || (b->count == b->cap && !buf_grow(l, b)))
    return 0;
  b->items[b->count++] = s;
  return 1;
}

static int splice(Low *l, Buf *b, const Buf *in) {
  size_t i;
  for (i = 0; i < in->count; i++)
    if (!emit(l, b, in->items[i]))
      return 0;
  return 1;
}

static IrBlock block_of(const Buf *b) {
  IrBlock out;
  out.items = b->items;
  out.count = b->count;
  return out;
}

static IrStmt *stmt_new(Low *l, IrStmtKind kind) {
  IrStmt *s = arena_alloc(l->m->arena, sizeof *s);
  if (s == NULL)
    oom(l);
  else
    s->kind = kind;
  return s;
}

/* A statement that reads the expression E. */
static IrStmt *stmt_expr(Low *l, IrStmtKind kind, const IrExpr *e) {
  IrStmt *s = e == NULL ? NULL : stmt_new(l, kind);
  if (s != NULL)
    s->expr = e;
  return s;
}

static int set(Low *l, Buf *b, uint32_t local, const IrExpr *e) {
  IrStmt *s = stmt_expr(l, IR_STMT_SET, e);
  if (s != NULL)
    s->local = local;
  return emit(l, b, s);
}

/* DST := SRC. */
static int store(Low *l, Buf *b, Slot dst, Operand src) {
  return src.w != NULL && set(l, b, dst.w, src.w);
}

/* E as a constant or a local. */
static const IrExpr *atom(Low *l, Buf *b, const IrExpr *e) {
  uint32_t t;
  if (e == NULL || e->kind == IR_EXPR_CONST || e->kind == IR_EXPR_LOCAL)
    return e;
  t = local_new(l);
  return set(l, b, t, e) ? ex_local(l, t) : NULL;
}

static int st_if(Low *l, Buf *b, const IrExpr *c, const Buf *yes, const Buf *no) {
  IrStmt *s = stmt_expr(l, IR_STMT_IF, c);
  if (s == NULL)
    return 0;
  s->body = block_of(yes);
  s->otherwise = block_of(no);
  return emit(l, b, s);
}

/* The host ABI carries Amount and Height in one word. */
static int word_bound(Low *l, Buf *b, const IrExpr *overflow) {
  Buf stop = buf_under(b);
  Buf go = buf_under(b);
  if (!l->host)
    return refuse(l, "a potentially overflowing Amount or Height in a scalar entry");
  /* S9b (Q-S9b-3 (a)): a helper cannot return status 1, because the
     caller reads the result of a helper as a value. */
  if (l->in_helper != 0)
    return refuse(l, "a potentially overflowing Amount or Height in a helper");
  return emit(l, &stop, stmt_expr(l, IR_STMT_RETURN, ex_const(l, 1))) &&
         st_if(l, b, overflow, &stop, &go);
}

/* IF F {YES} ELSE {NO}. A constant F keeps one block. */
static int if_flag(Low *l, Buf *b, const IrExpr *f, const Buf *yes, const Buf *no) {
  if (f == NULL)
    return 0;
  if (is_const(f, 0) || is_const(f, 1))
    return splice(l, b, is_const(f, 1) ? yes : no);
  return st_if(l, b, f, yes, no);
}

static int st_switch(Low *l, Buf *b, const IrExpr *e, const IrBlock *arms, size_t n) {
  IrStmt *s = stmt_expr(l, IR_STMT_SWITCH, e);
  if (s == NULL)
    return 0;
  s->arms = arms;
  s->arm_count = n;
  return emit(l, b, s);
}

/* A REPEAT or a WHILE, with a new counter local. S9a: RESET != 0 gives the
   loop a second new local that keeps the heap top; each step sets the heap
   top back to it, so the blocks of a step are free at the next step. Only for
   a walk with a one-word accumulator. */
static int st_loop(Low *l, Buf *b, IrStmtKind kind, const IrExpr *count, uint32_t local, const Buf *body,
                   int reset) {
  IrStmt *s = stmt_expr(l, kind, count);
  if (s == NULL)
    return 0;
  s->counter = local_new(l);
  s->local = local;
  s->body = block_of(body);
  s->reset = reset;
  s->top = reset != 0 ? local_new(l) : 0u;
  return emit(l, b, s);
}

/* REPEAT COUNT {BODY}, with a new counter local. */
static int st_repeat(Low *l, Buf *b, const IrExpr *count, const Buf *body) {
  return st_loop(l, b, IR_STMT_REPEAT, count, 0u, body, 0);
}

/* WHILE COUNT, LOCAL {BODY}, with a new counter local. */
static int st_while(Low *l, Buf *b, const IrExpr *count, uint32_t local, const Buf *body) {
  return st_loop(l, b, IR_STMT_WHILE, count, local, body, 0);
}

/* A new block [TAG, the word of each of the N operands]. */
static int block_ops(Low *l, Buf *b, uint64_t tag, const Operand *ops, uint32_t n, Operand *out) {
  const IrExpr **fields = arena_alloc(l->m->arena, ((size_t)n + 1u) * sizeof *fields);
  IrStmt *s = stmt_new(l, IR_STMT_ALLOC);
  uint32_t i;
  if (fields == NULL || s == NULL)
    return fields == NULL ? oom(l) : 0;
  fields[0] = ex_const(l, tag);
  for (i = 0; i < n; i++)
    fields[1u + i] = ops[i].w;
  s->local = local_new(l);
  s->fields = fields;
  s->field_count = (size_t)n + 1u;
  *out = operand(ex_local(l, s->local));
  return fields[0] != NULL && emit(l, b, s);
}

/* The operand of field K of the block at ADDR. */
static Operand field_op(Low *l, const IrExpr *base, uint32_t k) {
  return operand(ex_load(l, base, 1u + k));
}

/* Field K of the block at ADDR, copied into a new local. */
static int field_at(Low *l, Buf *b, const IrExpr *base, uint32_t k, Operand *out) {
  Slot s = slot_new(l);
  *out = slot_get(l, s);
  return store(l, b, s, field_op(l, base, k));
}

static int levels_grow(Low *l) {
  uint32_t cap = l->level_cap == 0 ? 64u : l->level_cap * 2u;
  Operand *grown = arena_alloc(l->m->arena, (size_t)cap * sizeof *grown);
  uint32_t i;
  if (grown == NULL)
    return oom(l);
  for (i = 0; i < l->level_count; i++)
    grown[i] = l->levels[i];
  l->levels = grown;
  l->level_cap = cap;
  return 1;
}

/* A new variable that stands for the operand O. Levels never repeat. */
static const Value *fresh(Low *l, Operand o) {
  if (o.w == NULL || (l->level_count == l->level_cap && !levels_grow(l)))
    return NULL;
  l->levels[l->level_count] = o;
  return val_var(l->m, l->level_count++);
}

static const char *op_word(IrOp op) {
  switch (op) {
  case IR_OP_ADD:
    return "add";
  case IR_OP_SUB:
    return "sub";
  case IR_OP_MUL:
    return "mul";
  case IR_OP_EQ:
    return "eq";
  case IR_OP_LE:
    return "le";
  case IR_OP_ADD_CARRY:
    return "add_carry";
  case IR_OP_DIV:
    return "div";
  case IR_OP_MOD:
    return "mod";
  case IR_OP_LT:
    return "lt";
  case IR_OP_W_ADD:
    return "w_add";
  case IR_OP_W_SUB:
    return "w_sub";
  case IR_OP_W_MUL:
    return "w_mul";
  case IR_OP_W_MULHI:
    return "w_mulhi";
  case IR_OP_W_AND:
    return "w_and";
  case IR_OP_W_OR:
    return "w_or";
  case IR_OP_W_XOR:
    return "w_xor";
  case IR_OP_W_SHL:
    return "w_shl";
  case IR_OP_W_SHR:
    return "w_shr";
  case IR_OP_W_ROTL:
    return "w_rotl";
  case IR_OP_W_ROTR:
    return "w_rotr";
  }
  return "?";
}

static void expr_print(const IrExpr *e, FILE *out, unsigned depth) {
  if (depth > IR_PRINT_DEPTH_MAX) {
    fputs("...", out);
    return;
  }
  switch (e->kind) {
  case IR_EXPR_CONST:
    fprintf(out, "%llu", (unsigned long long)e->value);
    return;
  case IR_EXPR_LOCAL:
    fprintf(out, "l%u", (unsigned)e->local);
    return;
  case IR_EXPR_BINARY:
    fprintf(out, "%s(", op_word(e->op));
    expr_print(e->left, out, depth + 1u);
    fputs(", ", out);
    expr_print(e->right, out, depth + 1u);
    fputs(")", out);
    return;
  case IR_EXPR_LOAD:
    fputs("load(", out);
    expr_print(e->left, out, depth + 1u);
    fprintf(out, ", %u)", (unsigned)e->field);
    return;
  }
}

static void block_print(const IrBlock *b, FILE *out, unsigned depth);

static void indent(FILE *out, unsigned depth) {
  fprintf(out, "%*s", (int)(2u * depth), "");
}

static void close_print(FILE *out, unsigned depth) {
  indent(out, depth);
  fputs("}\n", out);
}

static void stmt_print(const IrStmt *s, FILE *out, unsigned depth) {
  size_t i;
  indent(out, depth);
  switch (s->kind) {
  case IR_STMT_SET:
    fprintf(out, "l%u := ", (unsigned)s->local);
    expr_print(s->expr, out, 0);
    fputs("\n", out);
    return;
  case IR_STMT_ALLOC:
    fprintf(out, "l%u := alloc [", (unsigned)s->local);
    for (i = 0; i < s->field_count; i++) {
      fputs(i == 0 ? "" : ", ", out);
      expr_print(s->fields[i], out, 0);
    }
    fputs("]\n", out);
    return;
  case IR_STMT_IF:
    fputs("if ", out);
    expr_print(s->expr, out, 0);
    fputs(" {\n", out);
    block_print(&s->body, out, depth + 1u);
    indent(out, depth);
    fputs("} else {\n", out);
    block_print(&s->otherwise, out, depth + 1u);
    close_print(out, depth);
    return;
  case IR_STMT_SWITCH:
    fputs("switch ", out);
    expr_print(s->expr, out, 0);
    fputs(" {\n", out);
    for (i = 0; i < s->arm_count; i++) {
      indent(out, depth);
      fprintf(out, "arm %zu:\n", i);
      block_print(&s->arms[i], out, depth + 1u);
    }
    close_print(out, depth);
    return;
  case IR_STMT_REPEAT:
    fprintf(out, "repeat l%u := ", (unsigned)s->counter);
    expr_print(s->expr, out, 0);
    if (s->reset != 0)
      fprintf(out, ", reset l%u", (unsigned)s->top);
    fputs(" {\n", out);
    block_print(&s->body, out, depth + 1u);
    close_print(out, depth);
    return;
  case IR_STMT_WHILE:
    fprintf(out, "while l%u := ", (unsigned)s->counter);
    expr_print(s->expr, out, 0);
    fprintf(out, ", l%u", (unsigned)s->local);
    if (s->reset != 0)
      fprintf(out, ", reset l%u", (unsigned)s->top);
    fputs(" {\n", out);
    block_print(&s->body, out, depth + 1u);
    close_print(out, depth);
    return;
  case IR_STMT_STORE:
    fprintf(out, "out %u := ", (unsigned)s->local);
    expr_print(s->expr, out, 0);
    fputs("\n", out);
    return;
  case IR_STMT_KERNEL:
    fprintf(out, "l%u := kernel %u (", (unsigned)s->local, (unsigned)s->counter);
    expr_print(s->expr, out, 0);
    for (i = 0; i < s->field_count; i++) {
      fputs(", ", out);
      expr_print(s->fields[i], out, 0);
    }
    fputs(")\n", out);
    return;
  case IR_STMT_CALL:
    fprintf(out, "l%u := call %u (", (unsigned)s->local, (unsigned)s->callee);
    for (i = 0; i < s->field_count; i++) {
      fputs(i == 0 ? "" : ", ", out);
      expr_print(s->fields[i], out, 0);
    }
    fputs(")", out);
    if (s->callee_flag != 0u)
      fprintf(out, " [mark l%u]", (unsigned)s->mark);
    fputs("\n", out);
    return;
  case IR_STMT_RETURN:
    fputs("return ", out);
    expr_print(s->expr, out, 0);
    fputs("\n", out);
    return;
  }
}

static void block_print(const IrBlock *b, FILE *out, unsigned depth) {
  size_t i;
  if (depth > IR_PRINT_DEPTH_MAX) {
    fputs("...\n", out);
    return;
  }
  for (i = 0; i < b->count; i++)
    stmt_print(b->items[i], out, depth);
}

static const char *scalar_word(IrScalar s) {
  switch (s) {
  case IR_SCALAR_NAT:
    return "nat";
  case IR_SCALAR_FLAG:
    return "flag";
  case IR_SCALAR_WORD:
    return "word";
  }
  return "?";
}

void ir_print(const IrProgram *prog, FILE *out) {
  size_t i;
  size_t k;
  for (i = 0; i < prog->func_count; i++) {
    const IrFunc *fn = &prog->funcs[i];
    fprintf(out, "func %s (", fn->name);
    for (k = 0; k < fn->param_count; k++)
      fprintf(out, "%s%s", k == 0 ? "" : ", ", scalar_word(fn->params[k]));
    fputs(") -> ", out);
    if (fn->out_words != 0u)
      fprintf(out, "out %u", (unsigned)fn->out_words);
    else
      fputs(scalar_word(fn->result), out);
    if (fn->out_words != 0u && fn->param_count == 0u)
      fprintf(out, ", %u slot bytes", (unsigned)((uint64_t)8 * fn->slot_words));
    fprintf(out, ", %u locals, %u heap words\n", (unsigned)fn->local_count, (unsigned)fn->heap_words);
    block_print(&fn->body, out, 1u);
  }
  /* S9b (Q-S9b-3 (a)): the helpers come after the entries. */
  for (i = 0; i < prog->helper_count; i++) {
    const IrFunc *fn = &prog->helpers[i];
    fprintf(out, "helper %u %s (", (unsigned)i, fn->name);
    for (k = 0; k < fn->param_count; k++)
      fprintf(out, "%s%s", k == 0 ? "" : ", ", scalar_word(fn->params[k]));
    fprintf(out, ") -> nat, %u locals, %u heap words\n", (unsigned)fn->local_count, (unsigned)fn->heap_words);
    block_print(&fn->body, out, 1u);
  }
}

static int lower(Low *l, Buf *b, const Value *v, Operand *out);

static int closure(Low *l) {
  return diag_fail(l->m->diag, "REFUSE_RUNTIME_CLOSURE", l->m->def, "a function value must exist at run time (HOST-LIMIT)");
}

/* 1 when the evaluator gave a value, else 0 after a diagnostic. */
static int got(Low *l, const Value *v) {
  return v != NULL ? 1 : (l->m->diag->set ? 0 : internal(l, "a missing value"));
}

/* RES := the lowering of V. */
static int lower_into(Low *l, Buf *b, const Value *v, Slot res) {
  Operand o;
  return lower(l, b, v, &o) && store(l, b, res, o);
}

/* RES := FN applied to N new variables, one for each operand of ARGS, then
   to the M values of MORE (S9a: the extra arguments of an applied elim). */
static int apply_more(Low *l, Buf *b, const Value *fn, const Operand *args, uint32_t n, const Value *const *more, uint32_t m,
                      Slot res) {
  const Value *v = fn;
  const Value *x;
  uint32_t i;
  for (i = 0; i < n && v != NULL; i++) {
    x = fresh(l, args[i]);
    v = x == NULL ? NULL : apply_value(l->m, v, x);
  }
  for (i = 0; i < m && v != NULL; i++)
    v = apply_value(l->m, v, more[i]);
  return got(l, v) && lower_into(l, b, v, res);
}

/* RES := FN applied to N new variables, one for each operand of ARGS. */
static int apply_into(Low *l, Buf *b, const Value *fn, const Operand *args, uint32_t n, Slot res) {
  return apply_more(l, b, fn, args, n, NULL, 0u, res);
}

static int heap_block(const IrBlock *b, uint64_t *out);

/* S9b: 1 when the closed values A and B are equal, else 0. A closure or an
   interval is equal only at one address. The test uses no Machine and no
   fuel, and it gives no diagnostic. After DEPTH steps only the address test
   is done. A 0 for two equal values only makes one more helper. */
static int closed_same(const Value *a, const Value *b, uint32_t depth) {
  uint32_t i;
  for (; depth > 0u && a != b; depth--) {
    if (a == NULL || b == NULL || a->kind != b->kind)
      return 0;
    switch (a->kind) {
    case VAL_NAT:
    case VAL_WORD:
    case VAL_UNIV:
    case VAL_VAR:
      return a->nat == b->nat;
    case VAL_LAM:
    case VAL_PI:
    case VAL_SIGMA:
    case VAL_PLAM:
    case VAL_PATHP:
    case VAL_IVAL:
      return 0;
    case VAL_APP:
    case VAL_PAPP:
      if (!closed_same(a->dom, b->dom, depth - 1u))
        return 0;
      a = a->arg;
      b = b->arg;
      break;
    case VAL_OP:
    case VAL_STUCK:
      if (a->op != b->op || a->inst != b->inst || a->field != b->field || a->argc != b->argc)
        return 0;
      if (a->argc == 0u)
        return 1;
      for (i = 0u; i + 1u < a->argc; i++)
        if (!closed_same(a->args[i], b->args[i], depth - 1u))
          return 0;
      a = a->args[a->argc - 1u];
      b = b->args[b->argc - 1u];
      break;
    }
  }
  return a == b;
}

/* S9b: the number of the helper for the sealed def application V with the
   open mask MASK in an entry with the host flag HOST, or HELPERS_MAX when
   the table has no such helper. */
static uint32_t helper_find(const Helpers *h, const Value *v, uint32_t mask, uint32_t host) {
  uint32_t k;
  uint32_t i;
  int same;
  for (k = 0u; k < h->count; k++) {
    same = h->keys[k].op == v->op && h->keys[k].def == v->inst && h->keys[k].mask == mask && h->keys[k].host == host;
    for (i = 0u; i < v->argc && same; i++)
      same = open_at(mask, i) != 0u || closed_same(h->keys[k].closed[i], v->args[i], HELPER_SAME_DEPTH);
    if (same)
      return k;
  }
  return HELPERS_MAX;
}

/* S9b: lowers helper K one time: the sealed def of V applied to the closed
   arguments of V and to one new parameter for each open argument. The
   helper has its own locals and its own depth count. NAME is the def name
   for the diagnostics. */
static int helper_build(Low *l, uint32_t k, const char *name, const Value *v) {
  Helpers *h = l->helpers;
  HelperKey *key = &h->keys[k];
  IrFunc *fn = &h->fns[k];
  Machine *m = l->m;
  Low c;
  Buf body = buf_under(NULL);
  IrScalar *params = arena_alloc(m->arena, (size_t)v->argc * sizeof *params);
  const Value **args = arena_alloc(m->arena, (size_t)v->argc * sizeof *args);
  unsigned depth = m->depth;
  const char *def = m->def;
  const Value *f = NULL;
  Operand r;
  uint32_t n = 0u;
  uint32_t i;
  int ok = 1;
  memset(&c, 0, sizeof c);
  c.m = m;
  c.helpers = h;
  c.host = l->host;
  c.in_helper = 1;
  if (params == NULL || args == NULL)
    return oom(l);
  for (i = 0u; i < v->argc; i++) {
    params[i] = IR_SCALAR_NAT;
    c.local_count += open_at(key->mask, i);
  }
  for (i = 0u; i < v->argc; i++) {
    args[i] = open_at(key->mask, i) != 0u ? fresh(&c, operand(ex_local(&c, n++))) : v->args[i];
    ok = ok && args[i] != NULL;
  }
  m->depth = 0u;
  m->def = name;
  /* A sealed def on a parameter stays sealed. Unfold it here, else the
     helper calls itself. */
  f = ok ? val_op(m, VAL_STUCK, v->op, v->inst, 0u, args, v->argc) : NULL;
  f = f != NULL ? seal_unfold(m, f) : NULL;
  /* A flag helper gives word 0 (the tag) of its Sum Unit Unit block, thus
     no heap address goes out of the helper. */
  ok = got(&c, f) && lower(&c, &body, f, &r) &&
       emit(&c, &body, stmt_expr(&c, IR_STMT_RETURN, key->flag != 0u ? ex_load(&c, r.w, 0u) : r.w));
  m->depth = depth;
  m->def = def;
  if (!ok)
    return 0;
  fn->name = name;
  fn->params = params;
  fn->param_count = n;
  fn->result = IR_SCALAR_NAT;
  fn->local_count = c.local_count;
  fn->body = block_of(&body);
  fn->heap_words = 0;
  fn->out_words = 0u;
  fn->slot_words = 0u;
  fn->err_words = 0u;
  fn->heap_base = 0u;
  key->building = 0u;
  if (!heap_block(&fn->body, &fn->heap_words) || fn->heap_words > IR_HEAP_WORDS_MAX)
    return diag_fail(m->diag, "REFUSE_LOWER", name, "heap use has no static bound");
  return 1;
}

/* S9b: the helper defs with a Sum Unit Unit result. A helper of one of
   these defs gives the tag word, not the block (a flag helper). */
static const char *const FLAG_DEFS[] = {"keyEq", "smEq", "pcIn"};

/* S9b: adds the row for V with the open mask MASK, then lowers the helper.
   *K gets the row number. The table has a free row. */
static int helper_new(Low *l, const Value *v, uint32_t mask, const char *name, uint32_t *k) {
  Helpers *h = l->helpers;
  HelperKey *key = &h->keys[h->count];
  uint32_t i;
  key->op = v->op;
  key->def = v->inst;
  key->mask = mask;
  key->host = l->host;
  key->building = 1u;
  key->flag = 0u;
  for (i = 0u; i < HELPER_ARGS_MAX; i++)
    key->closed[i] = i < v->argc && open_at(mask, i) == 0u ? v->args[i] : NULL;
  for (i = 0u; i < sizeof FLAG_DEFS / sizeof FLAG_DEFS[0]; i++)
    key->flag = strcmp(name, FLAG_DEFS[i]) == 0 ? HELPER_TAG : key->flag;
  *k = h->count++;
  return helper_build(l, *k, name, v);
}

/* S9b: after the call of a flag helper, OUT := a new block [tag, 0], the
   Sum Unit Unit value (the form of block_ops). TAG is the local with the
   result of the call. */
static int flag_block(Low *l, Buf *b, uint32_t tag, Operand *out) {
  const IrExpr **fields = arena_alloc(l->m->arena, 2u * sizeof *fields);
  IrStmt *s = stmt_new(l, IR_STMT_ALLOC);
  if (fields == NULL || s == NULL)
    return fields == NULL ? oom(l) : 0;
  fields[0] = ex_local(l, tag);
  fields[1] = ex_const(l, 0u);
  s->local = local_new(l);
  s->fields = fields;
  s->field_count = 2u;
  *out = operand(ex_local(l, s->local));
  return fields[0] != NULL && fields[1] != NULL && emit(l, b, s);
}

/* S9b (Q-S9b-3 (a)): OUT := a call of the helper for the sealed def
   application V. MASK gives the open arguments, and the call gives their
   words. The first call makes the helper. A helper that calls itself and a
   full table are refused. */
static int helper_call(Low *l, Buf *b, const Value *v, const char *name, uint32_t mask, Operand *out) {
  Helpers *h = l->helpers;
  const IrExpr **fields = arena_alloc(l->m->arena, (size_t)v->argc * sizeof *fields);
  IrStmt *s = stmt_new(l, IR_STMT_CALL);
  uint32_t k = h == NULL ? HELPERS_MAX : helper_find(h, v, mask, l->host);
  uint32_t n = 0u;
  uint32_t i;
  Operand o;
  if (fields == NULL || s == NULL)
    return fields == NULL ? oom(l) : 0;
  if (h == NULL)
    return internal(l, "a call with no helper table");
  if (k < HELPERS_MAX && h->keys[k].building != 0u)
    return refuse(l, "a helper that calls itself");
  if (k == HELPERS_MAX && h->count == HELPERS_MAX)
    return refuse(l, "more than 64 helpers in one module");
  if (k == HELPERS_MAX && !helper_new(l, v, mask, name, &k))
    return 0;
  for (i = 0u; i < v->argc; i++) {
    o.w = NULL;
    if (open_at(mask, i) != 0u && !lower(l, b, v->args[i], &o))
      return 0;
    fields[n] = o.w;
    n += open_at(mask, i);
  }
  s->local = local_new(l);
  s->fields = fields;
  s->field_count = n;
  s->callee = k;
  s->callee_heap = h->fns[k].heap_words;
  s->callee_flag = h->keys[k].flag;
  s->mark = s->callee_flag != 0u ? local_new(l) : 0u;
  *out = operand(ex_local(l, s->local));
  return emit(l, b, s) && (s->callee_flag != HELPER_TAG || flag_block(l, b, s->local, out));
}

/* S9b (Q-S9b-3 (a)): the sealed defs that lower to a helper call when an
   argument is open. */
static const char *const HELPER_DEFS[] = {"keyEq", "smEq", "smMsg", "pcIn", "feAdd", "feSub"};

/* S9a: a sealed def on open arguments. Unfold the def when no direct word
   lowering applies. S9b: a def of HELPER_DEFS lowers to a helper call. */
static int sealed_spec(Low *l, Buf *b, const Value *v, Operand *out) {
  const char *name = l->m->defs[v->inst].name != NULL ? l->m->defs[v->inst].name : "";
  const Value *f;
  uint32_t mask = 0u;
  uint32_t nodes;
  uint32_t i;
  int helper = 0;
  for (i = 0u; i < v->argc && i < HELPER_ARGS_MAX; i++) {
    nodes = 0u;
    mask |= val_closed(v->args[i], &nodes) != 0 ? 0u : 1u << i;
  }
  for (i = 0u; i < sizeof HELPER_DEFS / sizeof HELPER_DEFS[0]; i++)
    helper = helper || strcmp(name, HELPER_DEFS[i]) == 0;
  /* The pontoon 385a233 pattern: keep the closed modulus in the key and pass
     both data arguments as parameters so one helper serves all calls. */
  if (mask != 0u && v->argc == 3u && (mask & 1u) == 0u && (strcmp(name, "feAdd") == 0 || strcmp(name, "feSub") == 0))
    mask = 6u;
  if (helper && mask != 0u && v->argc <= HELPER_ARGS_MAX)
    return helper_call(l, b, v, name, mask, out);
  f = seal_unfold(l->m, v);
  return got(l, f) && lower(l, b, f, out);
}
/* A new block [TAG, the lowering of each of the N values of ARGS]. */
static int ctor_block(Low *l, Buf *b, uint64_t tag, const Value *const *args, uint32_t n, Operand *out) {
  Operand *ops = arena_alloc(l->m->arena, ((size_t)n + 1u) * sizeof *ops);
  uint32_t i;
  if (ops == NULL)
    return oom(l);
  for (i = 0; i < n; i++)
    if (!lower(l, b, args[i], &ops[i]))
      return 0;
  return block_ops(l, b, tag, ops, n, out);
}

/* A constructor with fewer arguments than its arity is a function. */
static int ctor_full(Low *l, Buf *b, const Value *v, uint32_t skip, uint32_t n, uint64_t tag, Operand *out) {
  return v->argc < skip + n ? closure(l) : ctor_block(l, b, tag, v->args + skip, n, out);
}

/* S9a: a constructor of a word family. A closed chain is its number. A Height
   chain that ends in a run-time value adds its length to that word. An Amount
   chain does not: the sum can wrap at 2^64, and the unary Amount has no wrap. */
static int word_ctor(Low *l, Buf *b, const Value *v, uint32_t family, Operand *out) {
  uint64_t n;
  const Value *rest;
  Operand x;
  if (!word_chain(l->m, family, v, &n, &rest))
    return closure(l);
  if (rest == NULL)
    return give(l, out, n);
  if (word_family(l->m, family) == WORD_FAMILY_AMOUNT)
    return refuse(l, "amSucc on a run-time Amount (an i64 word wraps at 2^64)");
  if (!lower(l, b, rest, &x))
    return 0;
  *out = operand(atom(l, b, ex_bin(l, IR_OP_ADD, x.w, ex_const(l, n))));
  return out->w != NULL && word_bound(l, b, ex_bin(l, IR_OP_LT, out->w, x.w));
}

static int lower_ctor(Low *l, Buf *b, const Value *v, Operand *out) {
  const CtorInfo *c = &l->m->ctors[v->inst];
  const FamilyInfo *fam = &l->m->families[c->family];
  if (word_family(l->m, c->family) != WORD_FAMILY_NONE)
    return word_ctor(l, b, v, c->family, out);
  return ctor_full(l, b, v, fam->param_count, c->field_count, v->inst - fam->first_ctor, out);
}

/* S9b (USER rulings Q-S9-1 (a), Q-S9b-4 (a)): each of the 5 native crypto
   builtins lowers to one IR_STMT_KERNEL. The kernel computes the C builtin
   in Wasm, so the guest specification does not unfold. This replaces the
   S8b2 guest feMul unfold and the 4 HOST-LIMIT refusals of ptMulC,
   poseidon2C, schnorrCheckC and pairingCheckC (Q-S8b2-10, Q-S8b2-30,
   Q-S8b2-36). The arguments are expr, then the fields, in the builtin
   order. */
static int lower_kernel(Low *l, Buf *b, const Value *v, uint32_t kernel, uint32_t n, Operand *out) {
  Operand *ops = arena_alloc(l->m->arena, (size_t)n * sizeof *ops);
  const IrExpr **fields = arena_alloc(l->m->arena, (size_t)n * sizeof *fields);
  IrStmt *s;
  uint32_t i;
  if (v->argc != n)
    return internal(l, "a crypto builtin with the wrong argument count");
  if (ops == NULL || fields == NULL)
    return oom(l);
  for (i = 0; i < n; i++)
    if (!lower(l, b, v->args[i], &ops[i]))
      return 0;
  s = stmt_new(l, IR_STMT_KERNEL);
  if (s == NULL)
    return 0;
  for (i = 1u; i < n; i++)
    fields[i - 1u] = ops[i].w;
  s->local = local_new(l);
  s->counter = kernel;
  s->expr = ops[0].w;
  s->fields = fields;
  s->field_count = (size_t)n - 1u;
  *out = operand(ex_local(l, s->local));
  return emit(l, b, s);
}

/* A canonical value. An eliminator here has too few arguments, so it is a
   function. */
static int lower_canon(Low *l, Buf *b, const Value *v, Operand *out) {
  switch (v->op) {
  case OP_NAT:
  case OP_WORD:
  case OP_FLAG:
  case OP_UNIT:
  case OP_PROD:
  case OP_SUM:
  case OP_OPTION:
  case OP_LIST:
  case OP_FAMILY:
  case OP_UNIT_VAL:
  case OP_FLAG_NO:
  case OP_INTERVAL:
  case OP_SYSTEM:
    return give(l, out, 0);
  case OP_TRANSP:
  case OP_HCOMP:
    return internal(l, "a stuck cubical operation");
  case OP_FLAG_YES:
    return give(l, out, 1);
  case OP_PAIR:
  case OP_PACK:
    return ctor_full(l, b, v, 0, 2, 0, out);
  case OP_INL:
    return ctor_full(l, b, v, 0, 1, 0, out);
  case OP_INR:
  case OP_SOME:
    return ctor_full(l, b, v, 0, 1, 1, out);
  case OP_NONE:
  case OP_NIL:
    return ctor_full(l, b, v, 0, 0, 0, out);
  case OP_CONS:
    return ctor_full(l, b, v, 0, 2, 1, out);
  case OP_CTOR:
    return lower_ctor(l, b, v, out);
  case OP_FIRST:
  case OP_SECOND:
  case OP_EITHER:
  case OP_OPTION_ELIM:
  case OP_PURE:
  case OP_MAP:
  case OP_BIND:
  case OP_FOLD_NAT:
  case OP_FOLD_LIST:
  case OP_FOLD_FAMILY:
  case OP_UNFOLD:
  case OP_FILTER:
  case OP_WITNESS:
  case OP_PAYLOAD:
  case OP_NAT_ADD:
  case OP_W_ADD:
  case OP_W_SUB:
  case OP_W_MUL:
  case OP_W_MULHI:
  case OP_W_AND:
  case OP_W_OR:
  case OP_W_XOR:
  case OP_W_NOT:
  case OP_W_SHL:
  case OP_W_SHR:
  case OP_W_ROTL:
  case OP_W_ROTR:
  case OP_W_LT:
  case OP_FE_MULC:
  case OP_PT_MULC:
  case OP_POSEIDON2C:
  case OP_SCHNORRCHECKC:
  case OP_PAIRINGCHECKC:
  case OP_W_EQ:
  case OP_NAT_SUB:
  case OP_NAT_EQ:
  case OP_NAT_LE:
  case OP_FLAG_IF:
  case OP_PROJ:
  case OP_NAT_DIV:
  case OP_NAT_MOD:
  case OP_NONZERO_OF:
  case OP_NONZERO_VALUE:
    return closure(l);
  case OP_OPAQUE:
  case OP_DEF_APP:
    return internal(l, "an opaque or sealed head in the run path");
  case OP_NONZERO:
    return give(l, out, 0);
  case OP_FM_LEN:
    return refuse(l, "len (the op count of a FreeMon trace at run time)");
  case OP_ELIM:
  case OP_KMAP:
  case OP_KMAP_OF:
  case OP_KMAP_GET:
  case OP_KMAP_SET:
  case OP_FIN:
  case OP_FIN_ADD:
  case OP_FIN_NEG:
  case OP_FIN_CASE:
  case OP_GLUE:
  case OP_GLUE_ELEM:
  case OP_UNGLUE:
    return refuse(l, "an elim, KMap, Fin or Glue operation");
  }
  return internal(l, "an unknown operation");
}

/* A Nat or Word operation on the two arguments of V. Each op is total. */
static int nat_bin(Low *l, Buf *b, const Value *v, IrOp op, Operand *out) {
  Operand x;
  Operand y;
  if (!lower(l, b, v->args[0], &x) || !lower(l, b, v->args[1], &y))
    return 0;
  *out = operand(atom(l, b, ex_bin(l, op, x.w, y.w)));
  return out->w != NULL;
}

/* wNot X: X xor 0xffffffff (S8b). */
static int word_not(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand x;
  if (!lower(l, b, v->args[0], &x))
    return 0;
  *out = operand(atom(l, b, ex_bin(l, IR_OP_W_XOR, x.w, ex_const(l, 0xffffffffu))));
  return out->w != NULL;
}

/* wLt X Y and wEq X Y: a Sum Unit Unit block. The test OP selects the tag:
   inr unit when the test holds, else inl unit (S8b). */
static int word_cmp(Low *l, Buf *b, const Value *v, IrOp op, Operand *out) {
  Operand x;
  Operand y;
  Operand unit = operand(ex_const(l, 0));
  Operand yes;
  Operand no;
  Slot res = slot_new(l);
  Buf holds = buf_under(b);
  Buf fails = buf_under(b);
  *out = slot_get(l, res);
  if (!lower(l, b, v->args[0], &x) || !lower(l, b, v->args[1], &y))
    return 0;
  return unit.w != NULL && block_ops(l, &holds, 1, &unit, 1, &yes) && store(l, &holds, res, yes) &&
         block_ops(l, &fails, 0, &unit, 1, &no) && store(l, &fails, res, no) &&
         if_flag(l, b, ex_bin(l, op, x.w, y.w), &holds, &fails);
}

/* natAdd X Y: an Option block. ADD_CARRY selects the tag: none when the sum
   is larger than 2^64 - 1, else some (X + Y). */
static int nat_add(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand x;
  Operand y;
  Operand sum;
  Operand some;
  Operand none;
  Slot res = slot_new(l);
  Buf carry = buf_under(b);
  Buf fits = buf_under(b);
  *out = slot_get(l, res);
  if (!lower(l, b, v->args[0], &x) || !lower(l, b, v->args[1], &y))
    return 0;
  sum = operand(ex_bin(l, IR_OP_ADD, x.w, y.w));
  return sum.w != NULL && block_ops(l, &carry, 0, NULL, 0, &none) && store(l, &carry, res, none) &&
         block_ops(l, &fits, 1, &sum, 1, &some) && store(l, &fits, res, some) &&
         if_flag(l, b, ex_bin(l, IR_OP_ADD_CARRY, x.w, y.w), &carry, &fits);
}

/* nonZero X: none when X is 0, else some X. */
static int nonzero_of(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand x;
  Operand some;
  Operand none;
  Slot res = slot_new(l);
  Buf zero = buf_under(b);
  Buf other = buf_under(b);
  *out = slot_get(l, res);
  return lower(l, b, v->args[0], &x) && block_ops(l, &zero, 0, NULL, 0, &none) && store(l, &zero, res, none) &&
         block_ops(l, &other, 1, &x, 1, &some) && store(l, &other, res, some) &&
         if_flag(l, b, ex_bin(l, IR_OP_EQ, x.w, ex_const(l, 0)), &zero, &other);
}

/* Field K of the block X. */
static int field_of(Low *l, Buf *b, const Value *xv, uint32_t k, Operand *out) {
  Operand x;
  Slot res = slot_new(l);
  *out = slot_get(l, res);
  return lower(l, b, xv, &x) && store(l, b, res, field_op(l, x.w, k));
}

static int flag_if(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand c;
  Slot res = slot_new(l);
  Buf yes = buf_under(b);
  Buf no = buf_under(b);
  *out = slot_get(l, res);
  return lower(l, b, v->args[0], &c) && lower_into(l, &yes, v->args[1], res) && lower_into(l, &no, v->args[2], res) &&
         if_flag(l, b, c.w, &yes, &no);
}

/* SWITCH on the tag of X, N arms. Arm I applies CASES[I] to the FIELDS[I]
   fields of the block (with 0 fields, the arm lowers CASES[I]), then to the
   M values of MORE. */
static int cases_more(Low *l, Buf *b, const Value *xv, const Value *const *cases, const uint32_t *fields, uint32_t n,
                      const Value *const *more, uint32_t m, Operand *out) {
  IrBlock *arms = arena_alloc(l->m->arena, ((size_t)n + 1u) * sizeof *arms);
  Operand *args;
  Operand x;
  Slot res = slot_new(l);
  Buf arm;
  uint32_t i;
  uint32_t k;
  *out = slot_get(l, res);
  if (arms == NULL)
    return oom(l);
  if (!lower(l, b, xv, &x))
    return 0;
  for (i = 0; i < n; i++) {
    arm = buf_under(b);
    args = arena_alloc(l->m->arena, ((size_t)fields[i] + 1u) * sizeof *args);
    if (args == NULL)
      return oom(l);
    for (k = 0; k < fields[i]; k++)
      if (!field_at(l, &arm, x.w, k, &args[k]))
        return 0;
    if (!apply_more(l, &arm, cases[i], args, fields[i], more, m, res))
      return 0;
    arms[i] = block_of(&arm);
  }
  return st_switch(l, b, ex_load(l, x.w, 0), arms, n);
}

static int cases_of(Low *l, Buf *b, const Value *xv, const Value *const *cases, const uint32_t *fields, uint32_t n, Operand *out) {
  return cases_more(l, b, xv, cases, fields, n, NULL, 0u, out);
}

static int two_cases(Low *l, Buf *b, const Value *v, uint32_t none_fields, Operand *out) {
  uint32_t fields[2];
  fields[0] = none_fields;
  fields[1] = 1;
  return cases_of(l, b, v->args[2], v->args, fields, 2, out);
}

/* The fuel of a walk over a heap spine. */
#define SPINE_FUEL ((uint64_t)1 << 63)

/* A constructor without a recursive field. */
#define NO_REC UINT32_MAX

/* The recursive field of each list tag: nil has none, cons has the tail. */
static const uint32_t LIST_REC[2] = {NO_REC, 1u};

/* The locals of a walk: the reversed chain, its length, the node where the
   walk stopped, and the WHILE condition. */
typedef struct {
  uint32_t rev;
  uint32_t count;
  uint32_t cur;
  uint32_t cont;
} Walk;

static Walk walk_new(Low *l) {
  Walk w;
  w.rev = local_new(l);
  w.count = local_new(l);
  w.cur = local_new(l);
  w.cont = local_new(l);
  return w;
}

/* REV := a new chain cell [1, the word of OP, REV], and COUNT increases by
   1. */
static int chain_push(Low *l, Buf *b, const Walk *w, Operand op) {
  Operand ops[2];
  Operand c;
  ops[0] = op;
  ops[1] = operand(ex_local(l, w->rev));
  return block_ops(l, b, 1, ops, 2u, &c) && set(l, b, w->rev, c.w) &&
         set(l, b, w->count, ex_bin(l, IR_OP_ADD, ex_local(l, w->count), ex_const(l, 1)));
}

/* A walk step at a node whose recursive field is K: push the node, then go
   to field K. */
static int walk_step(Low *l, Buf *b, const Walk *w, uint32_t k) {
  const IrExpr *cur = ex_local(l, w->cur);
  return chain_push(l, b, w, operand(cur)) && set(l, b, w->cur, field_op(l, cur, k).w);
}

/* The spine walk of X. A node with tag I has the recursive field REC[I] (or
   NO_REC). A node with a recursive field goes on the chain. The walk stops
   at a node without one (CUR). The cell of the last node comes first. The
   WHILE has the count FUEL (S9a). */
static int walk_fuel(Low *l, Buf *b, Operand x, const uint32_t *rec, uint32_t n, uint64_t fuel, Walk *w) {
  IrBlock *arms = arena_alloc(l->m->arena, ((size_t)n + 1u) * sizeof *arms);
  Buf body = buf_under(b);
  Buf arm;
  uint32_t i;
  *w = walk_new(l);
  if (arms == NULL)
    return oom(l);
  for (i = 0; i < n; i++) {
    arm = buf_under(&body);
    if (!(rec[i] == NO_REC ? set(l, &arm, w->cont, ex_const(l, 0)) : walk_step(l, &arm, w, rec[i])))
      return 0;
    arms[i] = block_of(&arm);
  }
  return set(l, b, w->rev, ex_const(l, 0)) && set(l, b, w->count, ex_const(l, 0)) && set(l, b, w->cur, x.w) &&
         set(l, b, w->cont, ex_const(l, 1)) &&
         st_switch(l, &body, ex_load(l, ex_local(l, w->cur), 0), arms, n) &&
         st_while(l, b, ex_const(l, fuel), w->cont, &body);
}

/* The spine walk of X with the fuel SPINE_FUEL. */
static int walk(Low *l, Buf *b, Operand x, const uint32_t *rec, uint32_t n, Walk *w) {
  return walk_fuel(l, b, x, rec, n, SPINE_FUEL, w);
}

/* The start of a pass over the chain of W: NODE := field 0 of the cell. */
static int chain_node(Low *l, Buf *body, const Walk *w, const IrExpr **node) {
  uint32_t t = local_new(l);
  *node = ex_local(l, t);
  return set(l, body, t, field_op(l, ex_local(l, w->rev), 0).w);
}

/* The start of a pass over a chain of list nodes: H := the head. */
static int chain_head(Low *l, Buf *body, const Walk *w, Operand *h) {
  const IrExpr *node;
  return chain_node(l, body, w, &node) && field_at(l, body, node, 0, h);
}

/* The end of a pass: REV := the next cell, and REPEAT COUNT {BODY}. */
static int chain_end_reset(Low *l, Buf *b, const Walk *w, Buf *body, int reset);

static int chain_end(Low *l, Buf *b, const Walk *w, Buf *body) {
  return chain_end_reset(l, b, w, body, 0);
}

/* S9a: chain_end, with the heap reset flag of st_loop. */
static int chain_end_reset(Low *l, Buf *b, const Walk *w, Buf *body, int reset) {
  return set(l, body, w->rev, field_op(l, ex_local(l, w->rev), 1).w) &&
         st_loop(l, b, IR_STMT_REPEAT, ex_local(l, w->count), 0u, body, reset);
}

/* OUT := nil. */
static int tail_init(Low *l, Buf *b, Slot out) {
  Operand nil;
  return block_ops(l, b, 0, NULL, 0, &nil) && store(l, b, out, nil);
}

/* OUT := a new cons cell [1, H, OUT]. */
static int prepend(Low *l, Buf *b, Operand h, Slot out) {
  Operand ops[2];
  Operand c;
  ops[0] = h;
  ops[1] = slot_get(l, out);
  return block_ops(l, b, 1, ops, 2u, &c) && store(l, b, out, c);
}

/* A right fold over a list. F takes the head, then the acc. */
static int fold_list(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand x;
  Operand args[2];
  Walk w;
  Slot acc = slot_new(l);
  Buf in = buf_under(b);
  Buf body = buf_under(b);
  *out = slot_get(l, acc);
  args[1] = slot_get(l, acc);
  return lower(l, b, v->args[2], &x) && walk(l, b, x, LIST_REC, 2u, &w) && lower_into(l, &in, v->args[1], acc) &&
         splice(l, b, &in) && chain_head(l, &body, &w, &args[0]) &&
         apply_into(l, &body, v->args[0], args, 2u, acc) && chain_end(l, b, &w, &body);
}

/* MAP on a list. */
static int list_map(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand x;
  Operand h;
  Walk w;
  Slot res = slot_new(l);
  Slot ys = slot_new(l);
  Buf body = buf_under(b);
  *out = slot_get(l, res);
  return lower(l, b, v->args[1], &x) && walk(l, b, x, LIST_REC, 2u, &w) && tail_init(l, b, res) &&
         chain_head(l, &body, &w, &h) && apply_into(l, &body, v->args[0], &h, 1u, ys) &&
         prepend(l, &body, slot_get(l, ys), res) && chain_end(l, b, &w, &body);
}

/* BIND on a list. The pass starts at the last node and puts the items of
   each result of F in front. */
static int list_bind(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand x;
  Operand h;
  Operand y;
  Walk w;
  Walk u;
  Slot res = slot_new(l);
  Slot rs = slot_new(l);
  Buf body = buf_under(b);
  Buf inner = buf_under(&body);
  *out = slot_get(l, res);
  return lower(l, b, v->args[0], &x) && walk(l, b, x, LIST_REC, 2u, &w) && tail_init(l, b, res) &&
         chain_head(l, &body, &w, &h) && apply_into(l, &body, v->args[1], &h, 1u, rs) &&
         walk(l, &body, slot_get(l, rs), LIST_REC, 2u, &u) &&
         chain_head(l, &inner, &u, &y) && prepend(l, &inner, y, res) && chain_end(l, &body, &u, &inner) &&
         chain_end(l, b, &w, &body);
}

/* FILTER on a list. The pass starts at the last node and keeps each item
   whose test is 1. */
static int list_filter(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand x;
  Operand h;
  Walk w;
  Slot res = slot_new(l);
  Slot ts = slot_new(l);
  Buf body = buf_under(b);
  Buf keep = buf_under(&body);
  Buf drop = buf_under(&body);
  *out = slot_get(l, res);
  return lower(l, b, v->args[1], &x) && walk(l, b, x, LIST_REC, 2u, &w) && tail_init(l, b, res) &&
         chain_head(l, &body, &w, &h) && apply_into(l, &body, v->args[0], &h, 1u, ts) && prepend(l, &keep, h, res) &&
         if_flag(l, &body, ex_local(l, ts.w), &keep, &drop) &&
         chain_end(l, b, &w, &body);
}

/* Push the item of the pair at P, then SEED := the next seed. */
static int unfold_push(Low *l, Buf *b, const Walk *w, const IrExpr *p, Slot seed) {
  Operand a;
  Operand s;
  return field_at(l, b, p, 0, &a) && field_at(l, b, p, 1, &s) && chain_push(l, b, w, a) && store(l, b, seed, s);
}

/* The WHILE body of an unfold: R := G SEED. None stops; some(pair) pushes
   the item. */
static int unfold_step(Low *l, Buf *b, const Walk *w, const Value *g, Slot seed) {
  Operand s = slot_get(l, seed);
  Operand p;
  Slot rs = slot_new(l);
  Operand r = slot_get(l, rs);
  Buf some = buf_under(b);
  Buf none = buf_under(b);
  return apply_into(l, b, g, &s, 1u, rs) && field_at(l, &some, r.w, 0, &p) && unfold_push(l, &some, w, p.w, seed) &&
         set(l, &none, w->cont, ex_const(l, 0)) && if_flag(l, b, ex_load(l, r.w, 0), &some, &none);
}

/* UNFOLD G LIMIT SEED. The WHILE pushes the items on a chain, then a pass
   from the last item builds the list. */
static int unfold(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand lim;
  Operand h;
  Walk w = walk_new(l);
  Slot res = slot_new(l);
  Slot seed = slot_new(l);
  Buf in = buf_under(b);
  Buf step = buf_under(&in);
  Buf body = buf_under(&in);
  *out = slot_get(l, res);
  return lower(l, b, v->args[1], &lim) && set(l, &in, w.rev, ex_const(l, 0)) && set(l, &in, w.count, ex_const(l, 0)) &&
         set(l, &in, w.cont, ex_const(l, 1)) && lower_into(l, &in, v->args[2], seed) &&
         unfold_step(l, &step, &w, v->args[0], seed) && st_while(l, &in, lim.w, w.cont, &step) && tail_init(l, &in, res) &&
         field_at(l, &body, ex_local(l, w.rev), 0, &h) && prepend(l, &body, h, res) && chain_end(l, &in, &w, &body) &&
         splice(l, b, &in);
}

/* A fold step at the node ADDR of the constructor C: ACC := FN applied to
   the fields, with ACC for the recursive field R. */
static int fam_case(Low *l, Buf *b, const IrExpr *base, const Value *fn, const CtorInfo *c, uint32_t r, Slot acc) {
  Operand *args = arena_alloc(l->m->arena, ((size_t)c->field_count + 1u) * sizeof *args);
  uint32_t k;
  if (args == NULL)
    return oom(l);
  for (k = 0; k < c->field_count; k++)
    if (k != r && !field_at(l, b, base, k, &args[k]))
      return 0;
  if (r < c->field_count)
    args[r] = slot_get(l, acc);
  return apply_into(l, b, fn, args, c->field_count, acc);
}

/* SWITCH on the tag of the node at ADDR into ACC. When REC_ARMS is 1, the
   arms of the constructors with a recursive field apply their case (else
   the arms of the ones without). The other arms are not reached; they are
   empty. */
static int fam_switch(Low *l, Buf *b, const IrExpr *base, const Value *v, const uint32_t *rec, int rec_arms, Slot acc) {
  const FamilyInfo *fam = &l->m->families[v->inst];
  IrBlock *arms = arena_alloc(l->m->arena, ((size_t)fam->ctor_count + 1u) * sizeof *arms);
  Buf arm;
  uint32_t i;
  if (arms == NULL)
    return oom(l);
  for (i = 0; i < fam->ctor_count; i++) {
    arm = buf_under(b);
    if ((rec[i] != NO_REC) == rec_arms && !fam_case(l, &arm, base, v->args[i], &l->m->ctors[fam->first_ctor + i], rec[i], acc))
      return 0;
    arms[i] = block_of(&arm);
  }
  return st_switch(l, b, ex_load(l, base, 0), arms, fam->ctor_count);
}

/* A fold over a linear family: the walk, the base node into ACC, then a
   pass from the last recursive node with ACC for its recursive field. */
static int family_spine(Low *l, Buf *b, const Value *v, const uint32_t *rec, Operand *out) {
  const FamilyInfo *fam = &l->m->families[v->inst];
  const IrExpr *node;
  Operand x;
  Walk w;
  Slot acc = slot_new(l);
  Buf in = buf_under(b);
  Buf body = buf_under(b);
  *out = slot_get(l, acc);
  return lower(l, b, v->args[v->argc - 1u], &x) && walk(l, b, x, rec, fam->ctor_count, &w) &&
         fam_switch(l, &in, ex_local(l, w.cur), v, rec, 0, acc) && splice(l, b, &in) &&
         chain_node(l, &body, &w, &node) && fam_switch(l, &body, node, v, rec, 1, acc) && chain_end(l, b, &w, &body);
}

/* A fold over a family without a recursive field is a case split. With at
   most one recursive field in each constructor, it is a spine walk. The
   arguments are the cases of each constructor of the block, the target of
   each family of the block, then the value (stuck_fold). A family outside a
   block is a block of one. The cases of this family start at off. A
   recursive fold over a block of families refuses (S3). */
static int family_fold(Low *l, Buf *b, const Value *v, Operand *out) {
  const FamilyInfo *fam = &l->m->families[v->inst];
  uint32_t off = fam->first_ctor - l->m->families[fam->block_first].first_ctor;
  uint32_t *fields = arena_alloc(l->m->arena, ((size_t)fam->ctor_count + 1u) * sizeof *fields);
  uint32_t *recs = arena_alloc(l->m->arena, ((size_t)fam->ctor_count + 1u) * sizeof *recs);
  const CtorInfo *c;
  uint32_t rec = 0;
  uint32_t here;
  uint32_t i;
  uint32_t k;
  if (fields == NULL || recs == NULL)
    return oom(l);
  for (i = 0; i < fam->ctor_count; i++) {
    c = &l->m->ctors[fam->first_ctor + i];
    here = 0;
    recs[i] = NO_REC;
    for (k = 0; k < c->field_count; k++) {
      here += c->fields[k].recursive ? 1u : 0u;
      recs[i] = c->fields[k].recursive ? k : recs[i];
    }
    if (here > 1u)
      return diag_fail(l->m->diag, "REFUSE_RUNTIME_TREE", l->m->def, "a fold over a tree of %s must exist at run time (HOST-LIMIT)", fam->name);
    rec += here;
    fields[i] = c->field_count;
  }
  if (rec != 0 && fam->block_count > 1u)
    return diag_fail(l->m->diag, "REFUSE_LOWER", l->m->def, "a recursive fold over a block of families");
  return rec != 0 ? family_spine(l, b, v, recs, out) : cases_of(l, b, v->args[v->argc - 1u], v->args + off, fields, fam->ctor_count, out);
}

/* The two arms of an option or a sum: a SWITCH on the tag of X. */
static int two_arms(Low *l, Buf *b, Operand x, const Buf *a0, const Buf *a1) {
  IrBlock *arms = arena_alloc(l->m->arena, 2u * sizeof *arms);
  if (arms == NULL)
    return oom(l);
  arms[0] = block_of(a0);
  arms[1] = block_of(a1);
  return st_switch(l, b, ex_load(l, x.w, 0), arms, 2u);
}

/* Lowers the option or sum XV into X. Arm 0 gets RES := X; arm 1 gets P :=
   the payload. */
static int carrier_begin(Low *l, Buf *b, const Value *xv, Slot res, Operand *x, Buf *a0, Buf *a1, Operand *p) {
  return lower(l, b, xv, x) && store(l, a0, res, *x) && field_at(l, a1, x->w, 0, p);
}

static int carrier_map(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand x;
  Operand p;
  Operand y;
  Operand t;
  Slot res = slot_new(l);
  Slot ts = slot_new(l);
  Buf a0 = buf_under(b);
  Buf a1 = buf_under(b);
  *out = slot_get(l, res);
  t = slot_get(l, ts);
  return carrier_begin(l, b, v->args[1], res, &x, &a0, &a1, &p) && apply_into(l, &a1, v->args[0], &p, 1, ts) &&
         block_ops(l, &a1, 1, &t, 1, &y) && store(l, &a1, res, y) && two_arms(l, b, x, &a0, &a1);
}

static int carrier_bind(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand x;
  Operand p;
  Slot res = slot_new(l);
  Buf a0 = buf_under(b);
  Buf a1 = buf_under(b);
  *out = slot_get(l, res);
  return carrier_begin(l, b, v->args[0], res, &x, &a0, &a1, &p) && apply_into(l, &a1, v->args[1], &p, 1, res) &&
         two_arms(l, b, x, &a0, &a1);
}

static int carrier_filter(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand x;
  Operand p;
  Operand y;
  Slot res = slot_new(l);
  Slot ts = slot_new(l);
  Buf a0 = buf_under(b);
  Buf a1 = buf_under(b);
  Buf keep = buf_under(&a1);
  Buf drop = buf_under(&a1);
  *out = slot_get(l, res);
  return carrier_begin(l, b, v->args[1], res, &x, &a0, &a1, &p) && apply_into(l, &a1, v->args[0], &p, 1, ts) &&
         store(l, &keep, res, x) && block_ops(l, &drop, 0, NULL, 0, &y) && store(l, &drop, res, y) &&
         if_flag(l, &a1, ex_local(l, ts.w), &keep, &drop) &&
         two_arms(l, b, x, &a0, &a1);
}

/* FILTER on a list, or on a sum. */
static int not_option(Low *l, Buf *b, const Value *v, Operand *out) {
  return v->inst == CARRIER_LIST ? list_filter(l, b, v, out) : internal(l, "a filter over a sum");
}

/* ACC := Z, then ACC := STEP ACC, N times. */
static int fold_nat(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand n;
  Operand a;
  Slot acc = slot_new(l);
  Buf in = buf_under(b);
  Buf body = buf_under(&in);
  *out = slot_get(l, acc);
  a = slot_get(l, acc);
  return lower(l, b, v->args[2], &n) && lower_into(l, &in, v->args[1], acc) && apply_into(l, &body, v->args[0], &a, 1, acc) &&
         st_repeat(l, &in, n.w, &body) && splice(l, b, &in);
}

/* An eliminator on a variable. */
/* S9a: amMax (MAX is 1) or amMin of two Amount words. */
static int amount_pick(Low *l, Buf *b, const Value *v, int max, Operand *out) {
  Operand x;
  Operand y;
  Slot res = slot_new(l);
  Buf le = buf_under(b);
  Buf gt = buf_under(b);
  *out = slot_get(l, res);
  if (!lower(l, b, v->args[0], &x) || !lower(l, b, v->args[1], &y))
    return 0;
  return store(l, &le, res, max ? y : x) && store(l, &gt, res, max ? x : y) &&
         if_flag(l, b, ex_bin(l, IR_OP_LE, x.w, y.w), &le, &gt);
}

/* S9a: amSelect or htSelect A x y p q is p when x <= y, else q. Only the arm
   that the test selects runs. */
static int amount_select(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand x;
  Operand y;
  Slot res = slot_new(l);
  Buf le = buf_under(b);
  Buf gt = buf_under(b);
  *out = slot_get(l, res);
  if (!lower(l, b, v->args[1], &x) || !lower(l, b, v->args[2], &y))
    return 0;
  return lower_into(l, &le, v->args[3], res) && lower_into(l, &gt, v->args[4], res) &&
         if_flag(l, b, ex_bin(l, IR_OP_LE, x.w, y.w), &le, &gt);
}

/* S9a: binary i64 word op for sealed Amount/Height ops (amAdd, htAdd, htScale). */
static int word_bin(Low *l, Buf *b, const Value *v, IrOp op, Operand *out) {
  Operand x;
  Operand y;
  const IrExpr *limit;
  if (!lower(l, b, v->args[0], &x) || !lower(l, b, v->args[1], &y))
    return 0;
  *out = operand(atom(l, b, ex_bin(l, op, x.w, y.w)));
  if (out->w == NULL)
    return 0;
  if (op == IR_OP_ADD)
    return word_bound(l, b, ex_bin(l, IR_OP_LT, out->w, x.w));
  /* Division uses a divisor of one when Y is zero, so the bound is then
     UINT64_MAX and the zero product is accepted. */
  limit = ex_bin(l, IR_OP_DIV, ex_const(l, UINT64_MAX), y.w);
  return word_bound(l, b, ex_bin(l, IR_OP_LT, limit, x.w));
}

/* S9a: exact unsigned 64 x 64 -> 128-bit product (HI * 2^64 + LO) using
   32-bit word multiplies (IR_OP_W_MUL, IR_OP_W_MULHI) and exact 64-bit
   carries. Avoids IR_OP_W_SHR/SHL by 32 (shift counts wrap modulo 32). */
static int mul128(Low *l, Buf *b, const IrExpr *x, const IrExpr *y, const IrExpr **hi, const IrExpr **lo) {
  const IrExpr *mask = ex_const(l, 0xffffffffu);
  const IrExpr *shift = ex_const(l, (uint64_t)1 << 32);
  const IrExpr *x0 = atom(l, b, ex_bin(l, IR_OP_W_AND, x, mask));
  const IrExpr *x1 = atom(l, b, ex_bin(l, IR_OP_DIV, x, shift));
  const IrExpr *y0 = atom(l, b, ex_bin(l, IR_OP_W_AND, y, mask));
  const IrExpr *y1 = atom(l, b, ex_bin(l, IR_OP_DIV, y, shift));
  const IrExpr *p00l = atom(l, b, ex_bin(l, IR_OP_W_MUL, x0, y0));
  const IrExpr *p00h = atom(l, b, ex_bin(l, IR_OP_W_MULHI, x0, y0));
  const IrExpr *p01l = atom(l, b, ex_bin(l, IR_OP_W_MUL, x0, y1));
  const IrExpr *p01h = atom(l, b, ex_bin(l, IR_OP_W_MULHI, x0, y1));
  const IrExpr *p10l = atom(l, b, ex_bin(l, IR_OP_W_MUL, x1, y0));
  const IrExpr *p10h = atom(l, b, ex_bin(l, IR_OP_W_MULHI, x1, y0));
  const IrExpr *p11 = atom(l, b, ex_bin(l, IR_OP_MUL, x1, y1));
  const IrExpr *mid = atom(l, b, ex_bin(l, IR_OP_ADD, p00h, ex_bin(l, IR_OP_ADD, p01l, p10l)));
  const IrExpr *midl = ex_bin(l, IR_OP_W_AND, mid, mask);
  const IrExpr *midh = ex_bin(l, IR_OP_DIV, mid, shift);
  *lo = atom(l, b, ex_bin(l, IR_OP_ADD, p00l, ex_bin(l, IR_OP_MUL, midl, shift)));
  *hi = atom(l, b, ex_bin(l, IR_OP_ADD, ex_bin(l, IR_OP_ADD, p11, ex_bin(l, IR_OP_ADD, p01h, p10h)), midh));
  return *lo != NULL && *hi != NULL;
}

/* S9a: exact unsigned 128-bit sum (SH, SL) = (AH, AL) + (BH, BL) modulo
   2^128, carrying the 64-bit low overflow via IR_OP_ADD_CARRY. */
static int add128(Low *l, Buf *b, const IrExpr *ah, const IrExpr *al, const IrExpr *bh, const IrExpr *bl,
                  const IrExpr **sh, const IrExpr **sl) {
  const IrExpr *c = ex_bin(l, IR_OP_ADD_CARRY, al, bl);
  *sl = atom(l, b, ex_bin(l, IR_OP_ADD, al, bl));
  *sh = atom(l, b, ex_bin(l, IR_OP_ADD, ex_bin(l, IR_OP_ADD, ah, bh), c));
  return *sl != NULL && *sh != NULL;
}

/* S9a: decayTest wl s hc o so m checks
   wl*so + hc*m + s*so <= wl*o + hc*so + s*m in exact 128-bit unsigned
   arithmetic, returning Sum Unit Unit (inr unit when it holds, else inl unit). */
static int decay_test(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand ops[6];
  const IrExpr *a[6];
  const IrExpr *l0h, *l0l, *l1h, *l1l, *l2h, *l2l, *lsh, *lsl, *lh, *ll;
  const IrExpr *r0h, *r0l, *r1h, *r1l, *r2h, *r2l, *rsh, *rsl, *rh, *rl;
  const IrExpr *cond;
  Operand unit = operand(ex_const(l, 0));
  Operand yes;
  Operand no;
  Slot res = slot_new(l);
  Buf holds = buf_under(b);
  Buf fails = buf_under(b);
  uint32_t i;
  *out = slot_get(l, res);
  for (i = 0; i < 6u; i++) {
    if (!lower(l, b, v->args[i], &ops[i]))
      return 0;
    a[i] = atom(l, b, ops[i].w);
    if (a[i] == NULL)
      return 0;
  }
  if (!mul128(l, b, a[0], a[4], &l0h, &l0l) || !mul128(l, b, a[2], a[5], &l1h, &l1l) ||
      !mul128(l, b, a[1], a[4], &l2h, &l2l) || !add128(l, b, l0h, l0l, l1h, l1l, &lsh, &lsl) ||
      !add128(l, b, lsh, lsl, l2h, l2l, &lh, &ll) || !mul128(l, b, a[0], a[3], &r0h, &r0l) ||
      !mul128(l, b, a[2], a[4], &r1h, &r1l) || !mul128(l, b, a[1], a[5], &r2h, &r2l) ||
      !add128(l, b, r0h, r0l, r1h, r1l, &rsh, &rsl) || !add128(l, b, rsh, rsl, r2h, r2l, &rh, &rl))
    return 0;
  cond = ex_bin(l, IR_OP_W_OR, ex_bin(l, IR_OP_LT, lh, rh),
                ex_bin(l, IR_OP_W_AND, ex_bin(l, IR_OP_EQ, lh, rh), ex_bin(l, IR_OP_LE, ll, rl)));
  return unit.w != NULL && block_ops(l, &holds, 1, &unit, 1, &yes) && store(l, &holds, res, yes) &&
         block_ops(l, &fails, 0, &unit, 1, &no) && store(l, &fails, res, no) && if_flag(l, b, cond, &holds, &fails);
}

/* S9b (Q-S9b-3 (a)): amToFr, htToFr and natToFr give the canonical Fr of a
   word x. Each x < 2^64 < r, so the Fe is [x mod 2^32, x / 2^32, 0, 0, 0,
   0, 0, 0]. No elim over Amount or Height runs. */
static int word_to_fr(Low *l, Buf *b, const Value *v, Operand *out) {
  Operand ops[8];
  Operand x;
  const IrExpr *w;
  uint32_t i;
  if (!lower(l, b, v->args[0], &x))
    return 0;
  w = atom(l, b, x.w);
  if (w == NULL)
    return 0;
  ops[0] = operand(ex_bin(l, IR_OP_W_AND, w, ex_const(l, 0xffffffffu)));
  ops[1] = operand(ex_bin(l, IR_OP_DIV, w, ex_const(l, (uint64_t)1 << 32)));
  for (i = 2u; i < 8u; i++) {
    ops[i] = operand(ex_const(l, 0));
    if (ops[i].w == NULL)
      return 0;
  }
  return ops[0].w != NULL && ops[1].w != NULL && block_ops(l, b, 0, ops, 8u, out);
}

/* S9a: a sealed application (seal_lowering in eval.c). Word-family ops lower
   directly to word operations; any other sealed def unfolds via sealed_spec. */
static int amount_op(Low *l, Buf *b, const Value *v, Operand *out) {
  const DefInfo *d = &l->m->defs[v->inst];
  const char *name = d->origin != ORIGIN_PROGRAM && d->name != NULL ? d->name : "";
  if (v->argc == 2u && (strcmp(name, "amLe") == 0 || strcmp(name, "amLeLin") == 0 || strcmp(name, "htLe") == 0))
    return word_cmp(l, b, v, IR_OP_LE, out);
  if (v->argc == 2u && strcmp(name, "amMax") == 0)
    return amount_pick(l, b, v, 1, out);
  if (v->argc == 2u && strcmp(name, "amMin") == 0)
    return amount_pick(l, b, v, 0, out);
  if (v->argc == 5u && (strcmp(name, "amSelect") == 0 || strcmp(name, "htSelect") == 0))
    return amount_select(l, b, v, out);
  if (v->argc == 2u && (strcmp(name, "amAdd") == 0 || strcmp(name, "htAdd") == 0))
    return word_bin(l, b, v, IR_OP_ADD, out);
  if (v->argc == 2u && strcmp(name, "htScale") == 0)
    return word_bin(l, b, v, IR_OP_MUL, out);
  if (v->argc == 6u && strcmp(name, "decayTest") == 0)
    return decay_test(l, b, v, out);
  if (v->argc == 1u && (strcmp(name, "amToFr") == 0 || strcmp(name, "htToFr") == 0 || strcmp(name, "natToFr") == 0))
    return word_to_fr(l, b, v, out);
  return sealed_spec(l, b, v, out);
}

/* S9a: the refusal of a stuck elim. An elim of a family has the family
   index + 1 in its field. */
static int elim_refuse(Low *l, const Value *v) {
  return refuse(l, v->field != 0u && word_family(l->m, v->field - 1u) != WORD_FAMILY_NONE
                     ? "an elim over a run-time Amount or Height (the value is one i64 word)"
                     : "an elim, KMap, Fin or Glue operation");
}

static const uint32_t SUM_FIELDS[2] = {1u, 1u};

/* S9a: an elim at Sum of a run-time value is the either of its two cases
   (the arguments are P, c1, c2, x). An elim at Unit and an elim of a formal
   hcomp stay refused. */
static int sum_elim(Low *l, Buf *b, const Value *v, Operand *out) {
  if (v->inst != 2u || v->argc != 4u || val_is(v->args[3], OP_HCOMP))
    return elim_refuse(l, v);
  return cases_of(l, b, v->args[3], v->args + 1, SUM_FIELDS, 2, out);
}

/* S9a: the lowering reads the operand of LEVEL. */
static void watch_read(Low *l, uint32_t level) {
  uint32_t i;
  for (i = 0; i < l->watch_count; i++)
    l->watch_hit |= l->watch[i] == level ? (uint32_t)1 << i : 0u;
}

/* S9a: a step of a run-time elim at the node BASE of the constructor C:
   ACC := FN applied to each field, with ACC after the recursive field R
   (the induction hypothesis). */
static int elim_case(Low *l, Buf *b, const IrExpr *base, const Value *fn, const CtorInfo *c, uint32_t r, Slot acc) {
  Operand *args = arena_alloc(l->m->arena, ((size_t)c->field_count + 2u) * sizeof *args);
  uint32_t k;
  uint32_t n = 0;
  if (args == NULL)
    return oom(l);
  for (k = 0; k < c->field_count; k++) {
    if (!field_at(l, b, base, k, &args[n++]))
      return 0;
    if (k == r)
      args[n++] = slot_get(l, acc);
  }
  return apply_into(l, b, fn, args, n, acc);
}

/* S9a: SWITCH on the tag of the node at BASE into ACC. When REC_ARMS is 1,
   the arms of the constructors with a recursive field apply their case (else
   the arms of the ones without). The other arms are empty. */
static int elim_switch(Low *l, Buf *b, const IrExpr *base, const Value *v, const uint32_t *rec, int rec_arms, Slot acc) {
  const FamilyInfo *fam = &l->m->families[v->field - 1u];
  IrBlock *arms = arena_alloc(l->m->arena, ((size_t)fam->ctor_count + 1u) * sizeof *arms);
  Buf arm;
  uint32_t i;
  if (arms == NULL)
    return oom(l);
  for (i = 0; i < fam->ctor_count; i++) {
    arm = buf_under(b);
    if ((rec[i] != NO_REC) == rec_arms &&
        !elim_case(l, &arm, base, v->args[1u + i], &l->m->ctors[fam->first_ctor + i], rec[i], acc))
      return 0;
    arms[i] = block_of(&arm);
  }
  return st_switch(l, b, ex_load(l, base, 0), arms, fam->ctor_count);
}

/* S9a: a type of one i64 word with no heap pointer (Nat, Flag, Word, Amount,
   or Height). Loops returning such a type reset the heap top each step. */
static int word_type(const Low *l, const Value *t) {
  return val_is(t, OP_NAT) || val_is(t, OP_FLAG) || val_is(t, OP_WORD) ||
         (val_is(t, OP_FAMILY) && word_family(l->m, t->inst) != WORD_FAMILY_NONE);
}

/* S9a: a run-time elim with a case that reads `ih`. Walk the spine of X, run
   the stop-node case into ACC, then fold back from the last recursive node to
   the first. In a host-form entry, a walk over a bounded family stops after
   B + 1 nodes (a longer spine returns status 1) and runs a WHILE with a
   count-down local. When RESET != 0 (ACC is one word), each step resets the
   heap top back to the saved local, so the heap bound is one step. */
static int elim_walk(Low *l, Buf *b, const Value *v, Operand x, const uint32_t *rec, Slot acc, int reset) {
  const FamilyInfo *fam = &l->m->families[v->field - 1u];
  uint64_t bound = l->host != 0u ? family_bound(l->m, v->field - 1u) : 0u;
  uint64_t fuel = bound != 0u ? bound + 1u : SPINE_FUEL;
  const IrExpr *node;
  Walk w;
  Buf stop = buf_under(b);
  Buf go = buf_under(b);
  Buf in = buf_under(b);
  Buf body = buf_under(b);
  uint32_t left;
  /* S9b (Q-S9b-3 (a)): no status 1 in a helper (as in word_bound). */
  if (bound != 0u && l->in_helper != 0)
    return refuse(l, "a walk over a bounded family in a helper");
  if (!walk_fuel(l, b, x, rec, fam->ctor_count, fuel, &w))
    return 0;
  if (bound != 0u && !(emit(l, &stop, stmt_expr(l, IR_STMT_RETURN, ex_const(l, 1))) &&
                       st_if(l, b, ex_local(l, w.cont), &stop, &go)))
    return 0;
  if (!elim_switch(l, &in, ex_local(l, w.cur), v, rec, 0, acc) || !splice(l, b, &in) ||
      !chain_node(l, &body, &w, &node) || !elim_switch(l, &body, node, v, rec, 1, acc))
    return 0;
  if (bound == 0u)
    return chain_end_reset(l, b, &w, &body, reset);
  left = local_new(l);
  return set(l, b, left, ex_local(l, w.count)) &&
         set(l, &body, w.rev, field_op(l, ex_local(l, w.rev), 1).w) &&
         set(l, &body, left, ex_bin(l, IR_OP_SUB, ex_local(l, left), ex_const(l, 1))) &&
         st_loop(l, b, IR_STMT_WHILE, ex_const(l, fuel), left, &body, reset);
}

/* S9a: a stuck elim of a family at run time. Arm I applies case I to each
   point field, with a watched variable for the induction hypothesis after a
   recursive field. When no case reads it, the elim is a SWITCH on the tag of
   the scrutinee. When a case reads it, the elim is the walk of elim_walk.
   Refusals: a function motive, a word family, a block of families, an indexed
   family, a path constructor, a formal hcomp, or two recursive fields. */
static int family_elim(Low *l, Buf *b, const Value *v, Operand *out) {
  const FamilyInfo *fam = &l->m->families[v->field - 1u];
  IrBlock *arms = arena_alloc(l->m->arena, ((size_t)fam->ctor_count + 1u) * sizeof *arms);
  uint32_t *rec = arena_alloc(l->m->arena, ((size_t)fam->ctor_count + 1u) * sizeof *rec);
  const CtorInfo *c;
  const Value *var;
  const Value *type;
  Operand *args;
  Operand x;
  Slot res;
  Buf arm;
  uint32_t i;
  uint32_t k;
  uint32_t n;
  uint32_t ih;
  uint32_t slot;
  uint32_t hit = 0;
  int ok;
  if (arms == NULL || rec == NULL)
    return oom(l);
  if (word_family(l->m, v->field - 1u) != WORD_FAMILY_NONE || fam->block_count > 1u || fam->index_count != 0u ||
      v->argc != fam->ctor_count + 2u || val_is(v->args[v->argc - 1u], OP_HCOMP))
    return elim_refuse(l, v);
  for (i = 0; i < fam->ctor_count; i++) {
    c = &l->m->ctors[fam->first_ctor + i];
    rec[i] = NO_REC;
    if (c->interval_count != 0u)
      return elim_refuse(l, v);
    for (k = 0; k < c->field_count; k++) {
      if (c->fields[k].recursive && rec[i] != NO_REC)
        return elim_refuse(l, v);
      if (c->fields[k].recursive)
        rec[i] = k;
    }
  }
  var = fresh(l, operand(ex_const(l, 0)));
  type = var == NULL ? NULL : apply_value(l->m, v->args[0], var);
  if (!got(l, type))
    return 0;
  if (type->kind == VAL_PI)
    return elim_refuse(l, v);
  res = slot_new(l);
  *out = slot_get(l, res);
  if (!lower(l, b, v->args[v->argc - 1u], &x))
    return 0;
  for (i = 0; i < fam->ctor_count && hit == 0u; i++) {
    c = &l->m->ctors[fam->first_ctor + i];
    arm = buf_under(b);
    args = arena_alloc(l->m->arena, ((size_t)c->field_count + 2u) * sizeof *args);
    if (args == NULL)
      return oom(l);
    if (rec[i] != NO_REC && l->watch_count == LOW_WATCH_MAX)
      return elim_refuse(l, v);
    n = 0;
    ih = NO_REC;
    for (k = 0; k < c->field_count; k++) {
      if (!field_at(l, &arm, x.w, k, &args[n++]))
        return 0;
      if (k == rec[i]) {
        ih = n;
        args[n++] = operand(ex_const(l, 0));
      }
    }
    slot = l->watch_count;
    if (ih != NO_REC) {
      l->watch[slot] = l->level_count + ih;
      l->watch_hit &= ~((uint32_t)1 << slot);
      l->watch_count++;
    }
    ok = apply_into(l, &arm, v->args[1u + i], args, n, res);
    if (ih != NO_REC) {
      l->watch_count--;
      hit = (l->watch_hit >> slot) & 1u;
    }
    if (!ok)
      return 0;
    arms[i] = block_of(&arm);
  }
  if (hit != 0u)
    return elim_walk(l, b, v, x, rec, res, word_type(l, type));
  return st_switch(l, b, ex_load(l, x.w, 0), arms, fam->ctor_count);
}

static int lower_stuck(Low *l, Buf *b, const Value *v, Operand *out) {
  switch (v->op) {
  case OP_NAT:
  case OP_WORD:
  case OP_FLAG:
  case OP_UNIT:
  case OP_PROD:
  case OP_SUM:
  case OP_OPTION:
  case OP_LIST:
  case OP_FAMILY:
  case OP_UNIT_VAL:
  case OP_FLAG_YES:
  case OP_FLAG_NO:
  case OP_PAIR:
  case OP_INL:
  case OP_INR:
  case OP_NONE:
  case OP_SOME:
  case OP_NIL:
  case OP_CONS:
  case OP_PACK:
  case OP_CTOR:
  case OP_PURE:
  case OP_INTERVAL:
  case OP_SYSTEM:
    return internal(l, "a stuck canonical value");
  case OP_TRANSP:
  case OP_HCOMP:
    return internal(l, "a stuck cubical operation");
  case OP_FIRST:
  case OP_WITNESS:
    return field_of(l, b, v->args[0], 0, out);
  case OP_SECOND:
  case OP_PAYLOAD:
    return field_of(l, b, v->args[0], 1, out);
  case OP_PROJ:
    return field_of(l, b, v->args[0], v->field, out);
  case OP_EITHER:
    return two_cases(l, b, v, 1, out);
  case OP_OPTION_ELIM:
    return two_cases(l, b, v, 0, out);
  case OP_MAP:
    return v->inst == CARRIER_LIST ? list_map(l, b, v, out) : carrier_map(l, b, v, out);
  case OP_BIND:
    return v->inst == CARRIER_LIST ? list_bind(l, b, v, out) : carrier_bind(l, b, v, out);
  case OP_FILTER:
    return v->inst == CARRIER_OPTION ? carrier_filter(l, b, v, out) : not_option(l, b, v, out);
  case OP_FOLD_NAT:
    return fold_nat(l, b, v, out);
  case OP_FOLD_LIST:
    return fold_list(l, b, v, out);
  case OP_UNFOLD:
    return unfold(l, b, v, out);
  case OP_FOLD_FAMILY:
    return word_family(l->m, v->inst) != WORD_FAMILY_NONE
             ? refuse(l, "a fold over a run-time Amount or Height (the value is one i64 word)")
             : family_fold(l, b, v, out);
  case OP_NAT_SUB:
    return nat_bin(l, b, v, IR_OP_SUB, out);
  case OP_NAT_EQ:
    return nat_bin(l, b, v, IR_OP_EQ, out);
  case OP_NAT_LE:
    return nat_bin(l, b, v, IR_OP_LE, out);
  case OP_FLAG_IF:
    return flag_if(l, b, v, out);
  case OP_NAT_ADD:
    return nat_add(l, b, v, out);
  case OP_NAT_DIV:
    return nat_bin(l, b, v, IR_OP_DIV, out);
  case OP_NAT_MOD:
    return nat_bin(l, b, v, IR_OP_MOD, out);
  case OP_W_ADD:
    return nat_bin(l, b, v, IR_OP_W_ADD, out);
  case OP_W_SUB:
    return nat_bin(l, b, v, IR_OP_W_SUB, out);
  case OP_W_MUL:
    return nat_bin(l, b, v, IR_OP_W_MUL, out);
  case OP_W_MULHI:
    return nat_bin(l, b, v, IR_OP_W_MULHI, out);
  case OP_W_AND:
    return nat_bin(l, b, v, IR_OP_W_AND, out);
  case OP_W_OR:
    return nat_bin(l, b, v, IR_OP_W_OR, out);
  case OP_W_XOR:
    return nat_bin(l, b, v, IR_OP_W_XOR, out);
  case OP_W_SHL:
    return nat_bin(l, b, v, IR_OP_W_SHL, out);
  case OP_W_SHR:
    return nat_bin(l, b, v, IR_OP_W_SHR, out);
  case OP_W_ROTL:
    return nat_bin(l, b, v, IR_OP_W_ROTL, out);
  case OP_W_ROTR:
    return nat_bin(l, b, v, IR_OP_W_ROTR, out);
  case OP_W_NOT:
    return word_not(l, b, v, out);
  case OP_W_LT:
    return word_cmp(l, b, v, IR_OP_LT, out);
  case OP_FE_MULC:
    return lower_kernel(l, b, v, IR_KERNEL_FE_MUL, 3u, out);
  case OP_PT_MULC:
    return lower_kernel(l, b, v, IR_KERNEL_PT_MUL, 3u, out);
  case OP_POSEIDON2C:
    return lower_kernel(l, b, v, IR_KERNEL_POSEIDON2, 2u, out);
  case OP_SCHNORRCHECKC:
    return lower_kernel(l, b, v, IR_KERNEL_SCHNORR_CHECK, 4u, out);
  case OP_PAIRINGCHECKC:
    return lower_kernel(l, b, v, IR_KERNEL_PAIRING_CHECK, 1u, out);
  case OP_OPAQUE:
    return internal(l, "an opaque head in the run path");
  case OP_W_EQ:
    return word_cmp(l, b, v, IR_OP_EQ, out);
  case OP_DEF_APP:
    return amount_op(l, b, v, out);
  case OP_NONZERO_OF:
    return nonzero_of(l, b, v, out);
  case OP_NONZERO_VALUE:
    return lower(l, b, v->args[0], out);
  case OP_NONZERO:
    return internal(l, "a stuck canonical value");
  case OP_FM_LEN:
    return refuse(l, "len (the op count of a FreeMon trace at run time)");
  case OP_ELIM:
    return v->field != 0u ? family_elim(l, b, v, out) : sum_elim(l, b, v, out);
  case OP_KMAP:
  case OP_KMAP_OF:
  case OP_KMAP_GET:
  case OP_KMAP_SET:
  case OP_FIN:
  case OP_FIN_ADD:
  case OP_FIN_NEG:
  case OP_FIN_CASE:
  case OP_GLUE:
  case OP_GLUE_ELEM:
  case OP_UNGLUE:
    return refuse(l, "an elim, KMap, Fin or Glue operation");
  }
  return internal(l, "an unknown operation");
}

/* S9a: a neutral application whose head is a stuck elim at Sum, either,
   option (the extra arguments applied in each arm), or an elim at Unit
   (case applied to the arguments, no SWITCH). Each other head is a function
   value at run time. */
static int lower_app(Low *l, Buf *b, const Value *v, Operand *out) {
  static const uint32_t OPTION_FIELDS[2] = {0u, 1u};
  const Value **more;
  const Value *h = v;
  const Value *c;
  uint32_t m = 0;
  uint32_t i;
  for (; h->kind == VAL_APP; h = h->dom)
    m++;
  if (h->kind != VAL_STUCK)
    return closure(l);
  more = arena_alloc(l->m->arena, ((size_t)m + 1u) * sizeof *more);
  if (more == NULL)
    return oom(l);
  for (i = m, h = v; i > 0u; i--, h = h->dom)
    more[i - 1u] = h->arg;
  if (h->op == OP_ELIM && h->field == 0u && h->inst == 2u && h->argc == 4u && !val_is(h->args[3], OP_HCOMP))
    return cases_more(l, b, h->args[3], h->args + 1, SUM_FIELDS, 2, more, m, out);
  if (h->op == OP_EITHER && h->argc == 3u)
    return cases_more(l, b, h->args[2], h->args, SUM_FIELDS, 2, more, m, out);
  if (h->op == OP_OPTION_ELIM && h->argc == 3u)
    return cases_more(l, b, h->args[2], h->args, OPTION_FIELDS, 2, more, m, out);
  if (h->op != OP_ELIM || h->field != 0u || h->inst != 1u || h->argc != 3u || val_is(h->args[2], OP_HCOMP))
    return closure(l);
  for (c = h->args[1], i = 0; i < m && c != NULL; i++)
    c = apply_value(l->m, c, more[i]);
  return lower(l, b, c, out);
}

static int lower_value(Low *l, Buf *b, const Value *v, Operand *out) {
  switch (v->kind) {
  case VAL_NAT:
  case VAL_WORD:
    return give(l, out, v->nat);
  case VAL_UNIV:
  case VAL_PI:
  case VAL_SIGMA:
  case VAL_PLAM:
  case VAL_PATHP:
  case VAL_IVAL:
    return give(l, out, 0);
  case VAL_PAPP:
    return internal(l, "a stuck cubical operation");
  case VAL_LAM:
    return closure(l);
  case VAL_APP:
    return lower_app(l, b, v, out);
  case VAL_VAR:
    if (v->nat >= l->level_count)
      return internal(l, "a variable without an operand");
    watch_read(l, v->nat);
    *out = l->levels[v->nat];
    return 1;
  case VAL_OP:
    return lower_canon(l, b, v, out);
  case VAL_STUCK:
    return lower_stuck(l, b, v, out);
  }
  return internal(l, "an unknown value");
}

static int lower(Low *l, Buf *b, const Value *v, Operand *out) {
  int ok;
  if (v == NULL)
    return got(l, v);
  if (memo_kind(l, v) && memo_find(b, v, out))
    return 1;
  if (l->m->depth >= EVAL_DEPTH_LIMIT)
    return diag_fail(l->m->diag, "EVAL_DEPTH", l->m->def, "the lowering nests deeper than %u levels", EVAL_DEPTH_LIMIT);
  l->m->depth++;
  ok = lower_value(l, b, v, out);
  l->m->depth--;
  return ok && (!memo_kind(l, v) || memo_put(l, b, v, *out));
}

/* The heap bound (S3, upgraded to kept/peak in S9a): each statement and
   block gives a pair (KEPT, PEAK). KEPT is the words that stay allocated
   after it; PEAK is the maximum words allocated while it runs. A block gives
   kept = sum of kept, peak = max(kept_before + peak_i). A REPEAT or WHILE
   with reset != 0 restores the heap pointer after each step, so kept = 0 and
   peak = one step (0 when const count is 0). Without reset, a loop of const
   count N on (K, P) gives kept N*K and peak (N-1)*K + P; a run-time count is
   permitted only when P is 0. */
static uint64_t heap_add(uint64_t a, uint64_t b) {
  return a + b > IR_HEAP_WORDS_MAX ? IR_HEAP_WORDS_MAX + 1u : a + b;
}

static uint64_t heap_times(uint64_t count, uint64_t words) {
  return words != 0 && count > IR_HEAP_WORDS_MAX / words ? IR_HEAP_WORDS_MAX + 1u : count * words;
}

static int heap_seq(const IrBlock *b, uint64_t *kept, uint64_t *peak);

static int heap_stmt(const IrStmt *s, uint64_t *kept, uint64_t *peak) {
  uint64_t kx = 0;
  uint64_t px = 0;
  uint64_t ky = 0;
  uint64_t py = 0;
  uint64_t n = 0;
  size_t k;
  int ok = 1;
  *kept = 0;
  *peak = 0;
  switch (s->kind) {
    case IR_STMT_SET:
    case IR_STMT_STORE:
    case IR_STMT_RETURN:
      return 1;
    case IR_STMT_ALLOC:
      *kept = heap_add(0, s->field_count);
      *peak = *kept;
      return 1;
    case IR_STMT_KERNEL:
      *kept = IR_KERNEL_WORDS(s->counter);
      *peak = *kept;
      return 1;
    case IR_STMT_CALL:
      *peak = s->callee_heap;
      *kept = s->callee_flag != 0u ? 0u : *peak;
      return 1;
    case IR_STMT_IF:
      ok = heap_seq(&s->body, &kx, &px) && heap_seq(&s->otherwise, &ky, &py);
      *kept = kx > ky ? kx : ky;
      *peak = px > py ? px : py;
      return ok;
    case IR_STMT_SWITCH:
      for (k = 0; k < s->arm_count && ok; k++) {
        ok = heap_seq(&s->arms[k], &ky, &py);
        kx = ky > kx ? ky : kx;
        px = py > px ? py : px;
      }
      *kept = kx;
      *peak = px;
      return ok;
    case IR_STMT_REPEAT:
    case IR_STMT_WHILE:
      ok = heap_seq(&s->body, &kx, &px) && (px == 0 || s->reset != 0 || s->expr->kind == IR_EXPR_CONST);
      if (s->reset != 0) {
        *kept = 0;
        *peak = s->expr->kind == IR_EXPR_CONST && s->expr->value == 0 ? 0 : px;
      } else {
        n = s->expr->kind == IR_EXPR_CONST ? s->expr->value : 0;
        *kept = heap_times(n, kx);
        *peak = n == 0 ? 0 : heap_add(heap_times(n - 1u, kx), px);
      }
      return ok;
  }
  return 0;
}

static int heap_seq(const IrBlock *b, uint64_t *kept, uint64_t *peak) {
  uint64_t k = 0;
  uint64_t p = 0;
  uint64_t at = 0;
  size_t i;
  int ok = 1;
  *kept = 0;
  *peak = 0;
  for (i = 0; i < b->count && ok; i++) {
    ok = heap_stmt(b->items[i], &k, &p);
    at = heap_add(*kept, p);
    *peak = at > *peak ? at : *peak;
    *kept = heap_add(*kept, k);
  }
  return ok;
}

static int heap_block(const IrBlock *b, uint64_t *out) {
  uint64_t kept = 0;
  return heap_seq(b, &kept, out);
}

typedef char entry_out_words_fit[ENTRY_OUT_WORDS_MAX <= IR_OUT_WORDS_MAX ? 1 : -1];

static int is_sealed_fam(const Machine *m, uint32_t family) {
  const FamilyInfo *fam;
  if (family >= m->family_count)
    return 0;
  fam = &m->families[family];
  return fam->origin != ORIGIN_PROGRAM && fam->name != NULL &&
         strcmp(fam->name, "Sealed") == 0 && fam->param_count == 1u && fam->ctor_count == 1u;
}

/* S9a: out word WORD := E. */
static int out_store(Low *l, Buf *b, uint32_t word, const IrExpr *e) {
  IrStmt *s = stmt_expr(l, IR_STMT_STORE, e);
  if (s != NULL)
    s->local = word;
  return emit(l, b, s);
}

static const Core *unfold_core(const Machine *m, const Core *t) {
  uint32_t steps = 0u;
  while (t != NULL && t->kind == CORE_GLOBAL && t->index < m->def_count && steps < SLOT_DEPTH_MAX) {
    t = m->defs[t->index].body;
    steps++;
  }
  return t;
}

static uint32_t out_family_width(const Machine *m, uint32_t family, uint32_t depth);

static int out_core_width(const Machine *m, const Core *t, uint32_t depth, uint32_t *out) {
  t = unfold_core(m, t);
  if (t != NULL && t->kind == CORE_PATHP) {
    *out = 0u;
    return 1;
  }
  if (t == NULL || t->kind != CORE_OP || depth > SLOT_DEPTH_MAX)
    return 0;
  if (t->op == OP_NAT || t->op == OP_FLAG || t->op == OP_WORD || t->op == OP_SUM) {
    *out = 1u;
    return 1;
  }
  if (t->op != OP_FAMILY)
    return 0;
  if (is_sealed_fam(m, t->inst))
    return t->argc == 1u && out_core_width(m, t->args[0], depth + 1u, out);
  *out = out_family_width(m, t->inst, depth + 1u);
  return *out != 0u;
}

static uint32_t out_family_width(const Machine *m, uint32_t family, uint32_t depth) {
  const FamilyInfo *fam;
  const CtorInfo *c;
  uint32_t fields = 0u;
  uint32_t widest = 0u;
  uint32_t i;
  uint32_t k;
  if (depth > SLOT_DEPTH_MAX || family >= m->family_count)
    return 0u;
  if (word_family(m, family) != WORD_FAMILY_NONE)
    return 1u;
  fam = &m->families[family];
  c = &m->ctors[fam->first_ctor];
  for (i = 0; i < fam->ctor_count; i++)
    fields += c[i].field_count;
  if (fields == 0u)
    return 1u;
  if (fam->ctor_count == 1u) {
    uint32_t sum = 0u;
    for (k = 0; k < c->field_count; k++) {
      uint32_t fw = 0u;
      if (!out_core_width(m, c->fields[k].type, depth, &fw))
        return 0u;
      sum += fw;
    }
    return sum;
  }
  for (i = 0; i < fam->ctor_count; i++) {
    uint32_t sum = 0u;
    for (k = 0; k < c[i].field_count; k++) {
      uint32_t fw = 0u;
      if (!out_core_width(m, c[i].fields[k].type, depth, &fw))
        return 0u;
      sum += fw;
    }
    if (sum > widest)
      widest = sum;
  }
  return widest + 1u;
}

static int host_out_family(Low *l, Buf *b, uint32_t family, const IrExpr *val, uint32_t *w);

/* S9a (Q-S9a-4 (a)): emit out words for a core field type matching
   check.c slot_out_put_core. */
static int host_out_core(Low *l, Buf *b, const Core *t, const IrExpr *val, uint32_t *w) {
  t = unfold_core(l->m, t);
  if (t != NULL && t->kind == CORE_PATHP)
    return 1;
  if (t == NULL || t->kind != CORE_OP || val == NULL)
    return internal(l, "a host output field with no out form");
  if (t->op == OP_NAT || t->op == OP_FLAG || t->op == OP_WORD) {
    if (*w >= ENTRY_OUT_WORDS_MAX)
      return internal(l, "host output exceeds out word limit");
    return out_store(l, b, (*w)++, val);
  }
  if (t->op == OP_SUM) {
    if (*w >= ENTRY_OUT_WORDS_MAX)
      return internal(l, "host output exceeds out word limit");
    return out_store(l, b, (*w)++, ex_load(l, val, 0));
  }
  if (t->op != OP_FAMILY)
    return internal(l, "a host output field with no out form");
  if (is_sealed_fam(l->m, t->inst))
    return t->argc == 1u && host_out_core(l, b, t->args[0], ex_load(l, val, 1), w);
  return host_out_family(l, b, t->inst, val, w);
}

/* S9a (Q-S9a-4 (a)): emit out words for a domain family value. Word families
   store 1 word, enums store 1 tag word, 1-ctor records omit the 0 tag word
   and store fields recursively, multi-ctor sums store tag + fields + 0 pad. */
static int host_out_family(Low *l, Buf *b, uint32_t family, const IrExpr *val, uint32_t *w) {
  const FamilyInfo *fam = &l->m->families[family];
  const CtorInfo *c = &l->m->ctors[fam->first_ctor];
  const IrExpr *blk;
  IrBlock *arms;
  Buf arm;
  uint32_t fields = 0u;
  uint32_t width;
  uint32_t start;
  uint32_t aw;
  uint32_t i;
  uint32_t k;
  if (val == NULL)
    return 0;
  if (word_family(l->m, family) != WORD_FAMILY_NONE) {
    if (*w >= ENTRY_OUT_WORDS_MAX)
      return internal(l, "host output exceeds out word limit");
    return out_store(l, b, (*w)++, val);
  }
  for (i = 0; i < fam->ctor_count; i++)
    fields += c[i].field_count;
  if (fields == 0u) {
    if (*w >= ENTRY_OUT_WORDS_MAX)
      return internal(l, "host output exceeds out word limit");
    return out_store(l, b, (*w)++, ex_load(l, val, 0));
  }
  blk = atom(l, b, val);
  if (blk == NULL)
    return 0;
  if (fam->ctor_count == 1u) {
    for (k = 0; k < c->field_count; k++)
      if (!host_out_core(l, b, c->fields[k].type, ex_load(l, blk, 1u + k), w))
        return 0;
    return 1;
  }
  width = out_family_width(l->m, family, 0u);
  start = *w;
  if (width == 0u || start + width > ENTRY_OUT_WORDS_MAX)
    return internal(l, "a host output sum exceeds out word limit");
  arms = arena_alloc(l->m->arena, ((size_t)fam->ctor_count + 1u) * sizeof *arms);
  if (arms == NULL)
    return oom(l);
  for (i = 0; i < fam->ctor_count; i++) {
    arm = buf_under(b);
    aw = start;
    if (!out_store(l, &arm, aw++, ex_const(l, i)))
      return 0;
    for (k = 0; k < c[i].field_count; k++)
      if (!host_out_core(l, &arm, c[i].fields[k].type, ex_load(l, blk, 1u + k), &aw))
        return 0;
    while (aw < start + width)
      if (!out_store(l, &arm, aw++, ex_const(l, 0)))
        return 0;
    arms[i] = block_of(&arm);
  }
  *w = start + width;
  return st_switch(l, b, ex_load(l, blk, 0), arms, fam->ctor_count);
}

static int host_out_value(Low *l, Buf *b, const Entry *e, const IrExpr *val) {
  const Value *t = e->result_type;
  uint32_t w = 0u;
  int ok = 0;
  if (val == NULL || t == NULL)
    return 0;
  if (val_is(t, OP_NAT) || val_is(t, OP_FLAG) || val_is(t, OP_WORD))
    ok = out_store(l, b, w++, val);
  else if (val_is(t, OP_SUM))
    ok = out_store(l, b, w++, ex_load(l, val, 0));
  else if (val_is(t, OP_FAMILY) && t->argc == 0u)
    ok = host_out_family(l, b, t->inst, val, &w);
  else
    return internal(l, "a host output with no out form");
  if (!ok)
    return 0;
  if (w != e->out_words)
    return internal(l, "host output words that differ from the entry");
  return 1;
}

/* S9a (Q-S9a-1 (a)): host-form return. Verdict A returns status 0 + A on
   accept, or status 2 + out 0 = Reason tag (rest 0) on reject. Sum Unit R
   returns status 2 with 0 out words on inl, or status 0 + R on inr. Plain
   host results write out words and return status 0. */
static int host_result(Low *l, Buf *b, const Entry *e, Operand r) {
  const IrExpr *base = atom(l, b, r.w);
  IrBlock *arms;
  Buf a0;
  Buf a1;
  uint32_t k;
  if (base == NULL)
    return 0;
  if (e->result_verdict) {
    arms = arena_alloc(l->m->arena, 2u * sizeof *arms);
    if (arms == NULL)
      return oom(l);
    a0 = buf_under(b);
    a1 = buf_under(b);
    if (!host_out_value(l, &a0, e, ex_load(l, base, 1)))
      return 0;
    if (!out_store(l, &a1, 0u, ex_load(l, ex_load(l, base, 1), 0)))
      return 0;
    for (k = 1u; k < e->out_words; k++)
      if (!out_store(l, &a1, k, ex_const(l, 0)))
        return 0;
    if (!emit(l, &a1, stmt_expr(l, IR_STMT_RETURN, ex_const(l, 2))))
      return 0;
    arms[0] = block_of(&a0);
    arms[1] = block_of(&a1);
    return st_switch(l, b, ex_load(l, base, 0), arms, 2u) &&
           emit(l, b, stmt_expr(l, IR_STMT_RETURN, ex_const(l, 0)));
  }
  if (e->result_status2) {
    arms = arena_alloc(l->m->arena, 2u * sizeof *arms);
    if (arms == NULL)
      return oom(l);
    a0 = buf_under(b);
    a1 = buf_under(b);
    if (!emit(l, &a0, stmt_expr(l, IR_STMT_RETURN, ex_const(l, 2))) ||
        !host_out_value(l, &a1, e, ex_load(l, base, 1)))
      return 0;
    arms[0] = block_of(&a0);
    arms[1] = block_of(&a1);
    return st_switch(l, b, ex_load(l, base, 0), arms, 2u) &&
           emit(l, b, stmt_expr(l, IR_STMT_RETURN, ex_const(l, 0)));
  }
  return host_out_value(l, b, e, base) && emit(l, b, stmt_expr(l, IR_STMT_RETURN, ex_const(l, 0)));
}

/* S9a (Q-S9-3 (a)): the place of a slot load. BASE NULL is the top-level
   slots of the entry (byte IR_HOST_HEAP_BASE + 8 * SLOT); list counts go to
   COUNTS and top-level guards go to TESTS (or B when inside a sum arm).
   Non-NULL BASE is the byte of a list cell (guards stay in B). */
typedef struct {
  Buf *counts;
  Buf *tests;
  const IrExpr *base;
  uint64_t slot;
} SlotAt;

static const IrExpr *slot_word(Low *l, SlotAt *at) {
  const IrExpr *e;
  if (at->base == NULL)
    e = ex_load(l, ex_const(l, IR_HOST_HEAP_BASE + (uint64_t)8 * at->slot), 0);
  else
    e = ex_load(l, at->base, (uint32_t)at->slot);
  at->slot += 1u;
  return e;
}

/* S9a: load a Word slot and keep the low 32 bits. */
static int slot_word32(Low *l, Buf *b, SlotAt *at, Operand *out) {
  const IrExpr *w = slot_word(l, at);
  if (w == NULL)
    return 0;
  *out = operand(atom(l, b, ex_bin(l, IR_OP_W_AND, w, ex_const(l, 0xffffffffu))));
  return out->w != NULL;
}

/* S9a: a block whose tag is TAG, with PAD words of 0 after it (enum: PAD 0,
   Sum Unit Unit: PAD 1). */
static int slot_tagged(Low *l, Buf *b, const IrExpr *tag, uint32_t pad, Operand *out) {
  const IrExpr **fields = arena_alloc(l->m->arena, ((size_t)pad + 1u) * sizeof *fields);
  IrStmt *s = stmt_new(l, IR_STMT_ALLOC);
  int ok = tag != NULL;
  uint32_t i;
  if (fields == NULL || s == NULL)
    return fields == NULL ? oom(l) : 0;
  fields[0] = tag;
  for (i = 0; i < pad; i++) {
    fields[1u + i] = ex_const(l, 0);
    ok = ok && fields[1u + i] != NULL;
  }
  s->local = local_new(l);
  s->fields = fields;
  s->field_count = (size_t)pad + 1u;
  *out = operand(ex_local(l, s->local));
  return ok && out->w != NULL && emit(l, b, s);
}

static int slot_core_load(Low *l, Buf *b, const Core *t, SlotAt *at, Operand *out);

/* S9a: bound test of list count in local K. Count above BOUND gives status 1. */
static int slot_over(Low *l, Buf *b, uint32_t k, uint32_t bound) {
  Buf stop = buf_under(b);
  Buf go = buf_under(b);
  return emit(l, &stop, stmt_expr(l, IR_STMT_RETURN, ex_const(l, 1))) &&
         st_if(l, b, ex_bin(l, IR_OP_LT, ex_const(l, bound), ex_local(l, k)), &stop, &go);
}

/* S9a: guard the next slot word to be strictly below LIMIT (unsigned). Used
   for Flag (2), Sum Unit Unit (2), enum/sum tags (ctor_count), and Height
   (2^32, Q-S9a-4 (a)). Does not advance AT->slot. */
static int slot_test(Low *l, Buf *b, const SlotAt *at, uint64_t limit) {
  SlotAt again = *at;
  Buf *t = at->tests != NULL ? at->tests : b;
  Buf stop = buf_under(t);
  Buf go = buf_under(t);
  const IrExpr *w = slot_word(l, &again);
  return w != NULL && emit(l, &stop, stmt_expr(l, IR_STMT_RETURN, ex_const(l, 1))) &&
         st_if(l, t, ex_bin(l, IR_OP_LE, ex_const(l, limit), w), &stop, &go);
}

static int slot_flag(Low *l, Buf *b, SlotAt *at, Operand *out) {
  if (!slot_test(l, b, at, 2u))
    return 0;
  *out = operand(slot_word(l, at));
  return out->w != NULL;
}

/* S9a: load a bounded list family (nil | cons fields tail) from slots at AT.
   Count goes to AT->counts (or B), bound test to AT->tests (or B), and cells
   are loaded from bound - 1 down to 0 inside if (idx < k). */
static int slot_list_load(Low *l, Buf *b, uint32_t family, SlotAt *at, Operand *out) {
  const FamilyInfo *fam = &l->m->families[family];
  const CtorInfo *c = &l->m->ctors[fam->first_ctor];
  uint32_t bound = family_bound(l->m, family);
  Buf *counts = at->counts != NULL ? at->counts : b;
  Buf *tests = at->tests != NULL ? at->tests : b;
  Buf body = buf_under(b);
  Buf yes = buf_under(b);
  Buf no = buf_under(b);
  SlotAt cell;
  Operand nil;
  Operand block;
  Operand *ops;
  uint32_t k;
  uint32_t cur;
  uint32_t idx;
  uint32_t byte;
  uint32_t n;
  uint32_t i;
  if (bound == 0u || at->base != NULL || fam->ctor_count != 2u || c[0].field_count != 0u || c[1].field_count < 2u)
    return internal(l, "a slot family with no slot form");
  n = c[1].field_count - 1u;
  ops = arena_alloc(l->m->arena, ((size_t)n + 1u) * sizeof *ops);
  if (ops == NULL)
    return oom(l);
  k = local_new(l);
  cur = local_new(l);
  idx = local_new(l);
  byte = local_new(l);
  if (!set(l, counts, k, slot_word(l, at)) || !slot_over(l, tests, k, bound))
    return 0;
  cell.counts = NULL;
  cell.tests = NULL;
  cell.base = ex_local(l, byte);
  cell.slot = 0;
  if (cell.base == NULL)
    return 0;
  for (i = 0; i < n; i++)
    if (!slot_core_load(l, &yes, c[1].fields[i].type, &cell, &ops[i]))
      return 0;
  ops[n] = operand(ex_local(l, cur));
  *out = operand(ex_local(l, cur));
  at->slot += (uint64_t)bound * cell.slot;
  return ops[n].w != NULL && out->w != NULL && block_ops(l, b, 0, ops, 0, &nil) && set(l, b, cur, nil.w) &&
         set(l, b, idx, ex_const(l, bound)) &&
         set(l, b, byte, ex_const(l, IR_HOST_HEAP_BASE + (uint64_t)8 * at->slot)) &&
         block_ops(l, &yes, 1, ops, n + 1u, &block) && set(l, &yes, cur, block.w) &&
         set(l, &body, idx, ex_bin(l, IR_OP_SUB, ex_local(l, idx), ex_const(l, 1))) &&
         set(l, &body, byte, ex_bin(l, IR_OP_SUB, ex_local(l, byte), ex_const(l, (uint64_t)8 * cell.slot))) &&
         st_if(l, &body, ex_bin(l, IR_OP_LT, ex_local(l, idx), ex_local(l, k)), &yes, &no) &&
         st_repeat(l, b, ex_const(l, bound), &body);
}

/* S9a (Q-S9a-4 (a)): load a multi-ctor non-recursive tagged sum (e.g.
   Statement). Tag guard runs in AT->tests (or B); per-arm field guards and
   block allocations run inside the SWITCH arm only. Advances AT->slot by
   1 + widest arm width. */
static int slot_sum_load(Low *l, Buf *b, uint32_t family, SlotAt *at, Operand *out) {
  const FamilyInfo *fam = &l->m->families[family];
  const CtorInfo *c = &l->m->ctors[fam->first_ctor];
  IrBlock *arms = arena_alloc(l->m->arena, ((size_t)fam->ctor_count + 1u) * sizeof *arms);
  const IrExpr *tag;
  Slot res;
  uint64_t body_slot;
  uint64_t widest = 0u;
  uint32_t i;
  uint32_t k;
  if (arms == NULL)
    return oom(l);
  if (!slot_test(l, b, at, fam->ctor_count))
    return 0;
  tag = slot_word(l, at);
  if (tag == NULL)
    return 0;
  body_slot = at->slot;
  res = slot_new(l);
  *out = slot_get(l, res);
  for (i = 0; i < fam->ctor_count; i++) {
    Buf arm = buf_under(b);
    SlotAt sub = *at;
    Operand *ops = arena_alloc(l->m->arena, ((size_t)c[i].field_count + 1u) * sizeof *ops);
    Operand blk;
    uint64_t used;
    if (ops == NULL)
      return oom(l);
    sub.counts = NULL;
    sub.tests = NULL;
    sub.slot = body_slot;
    for (k = 0; k < c[i].field_count; k++)
      if (!slot_core_load(l, &arm, c[i].fields[k].type, &sub, &ops[k]))
        return 0;
    if (!block_ops(l, &arm, i, ops, c[i].field_count, &blk) || !store(l, &arm, res, blk))
      return 0;
    arms[i] = block_of(&arm);
    used = sub.slot - body_slot;
    if (used > widest)
      widest = used;
  }
  at->slot = body_slot + widest;
  return st_switch(l, b, tag, arms, fam->ctor_count);
}

/* S9a: load a domain family from slots at AT, matching check.c slot_family. */
static int slot_family_load(Low *l, Buf *b, uint32_t family, SlotAt *at, Operand *out) {
  const FamilyInfo *fam = &l->m->families[family];
  const CtorInfo *c = &l->m->ctors[fam->first_ctor];
  WordFamily wf = word_family(l->m, family);
  Operand *ops;
  uint32_t fields = 0;
  uint32_t i;
  if (wf != WORD_FAMILY_NONE) {
    if (wf == WORD_FAMILY_HEIGHT && !slot_test(l, b, at, (uint64_t)1 << 32))
      return 0;
    *out = operand(slot_word(l, at));
    return out->w != NULL;
  }
  for (i = 0; i < fam->ctor_count; i++)
    fields += c[i].field_count;
  if (fields == 0u)
    return slot_test(l, b, at, fam->ctor_count) && slot_tagged(l, b, slot_word(l, at), 0, out);
  if (fam->ctor_count == 1u) {
    ops = arena_alloc(l->m->arena, ((size_t)c->field_count + 1u) * sizeof *ops);
    if (ops == NULL)
      return oom(l);
    for (i = 0; i < c->field_count; i++)
      if (!slot_core_load(l, b, c->fields[i].type, at, &ops[i]))
        return 0;
    return block_ops(l, b, 0, ops, c->field_count, out);
  }
  if (family_bound(l->m, family) != 0u && fam->ctor_count == 2u && c[0].field_count == 0u &&
      c[1].field_count >= 2u && c[1].fields[c[1].field_count - 1u].recursive)
    return slot_list_load(l, b, family, at, out);
  return slot_sum_load(l, b, family, at, out);
}

/* S9a: load a field of type T from slots at AT, matching check.c slot_core. */
static int slot_core_load(Low *l, Buf *b, const Core *t, SlotAt *at, Operand *out) {
  Operand in;
  t = unfold_core(l->m, t);
  if (t != NULL && t->kind == CORE_PATHP)
    return give(l, out, 0);
  if (t == NULL || t->kind != CORE_OP)
    return internal(l, "a slot field with no slot form");
  if (t->op == OP_NAT) {
    *out = operand(slot_word(l, at));
    return out->w != NULL;
  }
  if (t->op == OP_WORD)
    return slot_word32(l, b, at, out);
  if (t->op == OP_FLAG)
    return slot_flag(l, b, at, out);
  if (t->op == OP_SUM)
    return slot_test(l, b, at, 2u) && slot_tagged(l, b, slot_word(l, at), 1, out);
  if (t->op != OP_FAMILY)
    return internal(l, "a slot field with no slot form");
  if (is_sealed_fam(l->m, t->inst))
    return t->argc == 1u && slot_core_load(l, b, t->args[0], at, &in) && block_ops(l, b, 0, &in, 1, out);
  return slot_family_load(l, b, t->inst, at, out);
}

/* S9a: load a parameter of type T from slots at AT, matching check.c slot_value. */
static int slot_value_load(Low *l, Buf *b, const Value *t, SlotAt *at, Operand *out) {
  Operand in;
  if (val_is(t, OP_NAT)) {
    *out = operand(slot_word(l, at));
    return out->w != NULL;
  }
  if (val_is(t, OP_WORD))
    return slot_word32(l, b, at, out);
  if (val_is(t, OP_FLAG))
    return slot_flag(l, b, at, out);
  if (val_is(t, OP_SUM))
    return slot_test(l, b, at, 2u) && slot_tagged(l, b, slot_word(l, at), 1, out);
  if (!val_is(t, OP_FAMILY))
    return internal(l, "a slot parameter with no slot form");
  if (is_sealed_fam(l->m, t->inst))
    return t->argc == 1u && slot_value_load(l, b, t->args[0], at, &in) && block_ops(l, b, 0, &in, 1, out);
  return slot_family_load(l, b, t->inst, at, out);
}

/* S9a (Q-S9-3 (a)): 3-phase prologue of a fixed-slot entry in binder order:
   1. counts (list counts), 2. tests (list bounds, Height < 2^32, Flag/Sum/enum/sum
   tags), 3. blocks (allocations and masked Word loads). */
static int slot_params(Low *l, Buf *b, uint32_t index, const Entry *e, const Value **v) {
  const Value *t = l->m->defs[index].type;
  const Value *x;
  Buf counts = buf_under(b);
  Buf tests = buf_under(b);
  Buf blocks = buf_under(b);
  SlotAt at;
  Operand o;
  uint32_t k;
  at.counts = &counts;
  at.tests = &tests;
  at.base = NULL;
  at.slot = 0;
  for (k = 0; k < e->param_count && *v != NULL; k++) {
    if (t == NULL || t->kind != VAL_PI)
      return internal(l, "a slot entry with no Pi type");
    if (!slot_value_load(l, &blocks, t->dom, &at, &o))
      return 0;
    x = fresh(l, o);
    *v = x == NULL ? NULL : apply_value(l->m, *v, x);
    t = x == NULL ? NULL : closure_apply(l->m, t, x);
  }
  if (*v != NULL && at.slot != e->slot_words)
    return internal(l, "slot words that differ from the entry");
  return splice(l, b, &counts) && splice(l, b, &tests) && splice(l, b, &blocks);
}

static int lower_entry(Machine *m, uint32_t index, const Entry *e, IrFunc *fn, Helpers *h) {
  Low l;
  Buf body = buf_under(NULL);
  IrScalar *params = arena_alloc(m->arena, ((size_t)e->param_count + 1u) * sizeof *params);
  const Value *v;
  const Value *x;
  Operand r;
  uint32_t k;
  memset(&l, 0, sizeof l);
  l.m = m;
  l.watch_count = 0;
  l.watch_hit = 0;
  l.host = e->out_words != 0u ? 1u : 0u;
  l.helpers = h;
  l.local_count = e->slot ? 0u : e->param_count;
  m->def = m->defs[index].name;
  m->fuel = EVAL_FUEL_STEPS;
  if (params == NULL)
    return oom(&l);
  v = def_value(m, index);
  if (e->slot) {
    if (!slot_params(&l, &body, index, e, &v))
      return 0;
  } else {
    for (k = 0; k < e->param_count && v != NULL; k++) {
      params[k] = e->param_flag[k] ? IR_SCALAR_FLAG : e->param_word[k] ? IR_SCALAR_WORD : IR_SCALAR_NAT;
      x = fresh(&l, operand(ex_local(&l, k)));
      v = x == NULL ? NULL : apply_value(m, v, x);
    }
  }
  if (!got(&l, v) || !lower(&l, &body, v, &r))
    return 0;
  if (e->out_words != 0u ? !host_result(&l, &body, e, r) : !emit(&l, &body, stmt_expr(&l, IR_STMT_RETURN, r.w)))
    return 0;
  fn->name = m->defs[index].name;
  fn->params = params;
  fn->param_count = e->slot ? 0u : e->param_count;
  fn->result = e->result_flag ? IR_SCALAR_FLAG : IR_SCALAR_NAT;
  fn->local_count = l.local_count;
  fn->body = block_of(&body);
  fn->heap_words = 0;
  fn->out_words = e->out_words;
  fn->slot_words = e->slot_words;
  fn->err_words = e->err_words;
  fn->heap_base = e->out_words != 0u ? IR_HOST_HEAP_BASE + (uint64_t)8 * e->slot_words : 0u;
  if (!heap_block(&fn->body, &fn->heap_words) || fn->heap_words > IR_HEAP_WORDS_MAX)
    return diag_fail(m->diag, "REFUSE_LOWER", m->def, "heap use has no static bound");
  return 1;
}

/* S9a: the host form exports linear memory as "memory". A module with a
   host-form entry cannot also export an entry named "memory". */
static int memory_clash(const IrProgram *prog) {
  size_t i;
  int host = 0;
  int named = 0;
  for (i = 0; i < prog->func_count; i++) {
    host = host || prog->funcs[i].out_words != 0u;
    named = named || strcmp(prog->funcs[i].name, "memory") == 0;
  }
  return host && named;
}

int lower_program(Machine *m, IrProgram *prog) {
  IrFunc *funcs = arena_alloc(m->arena, ((size_t)m->def_count + 1u) * sizeof *funcs);
  Helpers *h = arena_alloc(m->arena, sizeof *h);
  Entry e;
  size_t n = 0;
  uint32_t i;
  int entry;
  int er;
  prog->funcs = funcs;
  prog->func_count = 0;
  prog->helpers = NULL;
  prog->helper_count = 0;
  if (funcs == NULL || h == NULL)
    return diag_fail(m->diag, "OOM", m->def, "out of memory");
  memset(h, 0, sizeof *h);
  seal_lowering(m);
  for (i = 0; i < m->def_count; i++) {
    m->def = m->defs[i].name;
    m->fuel = EVAL_FUEL_STEPS;
    if (m->defs[i].origin != ORIGIN_PROGRAM)
      continue;
    er = entry_of(m, m->defs[i].type, &e);
    if (er < 0)
      return diag_fail(m->diag, "ENTRY_PARAMS", m->def, "an entry takes at most %u parameters", ENTRY_PARAMS_MAX);
    entry = er == 1 && !e.result_option;
    if (entry && !lower_entry(m, i, &e, &funcs[n], h))
      return 0;
    n += entry ? 1u : 0u;
  }
  prog->func_count = n;
  /* S9b: zero helpers keep helpers NULL, thus the IR and the Wasm of a
     module with no helper stay the same. */
  prog->helpers = h->count != 0u ? h->fns : NULL;
  prog->helper_count = h->count;
  if (memory_clash(prog))
    return diag_fail(m->diag, "REFUSE_LOWER", "memory", "the name memory clashes with the memory export of the host form");
  return 1;
}
