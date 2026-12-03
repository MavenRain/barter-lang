/* The Wasm back end. It writes a Wasm 1.0 (MVP) binary module directly.

   Module layout:
   - Function 0 is the internal allocator `alloc (bytes : i32) -> i64`. It
     bumps the mutable i64 global 0 (the heap pointer) over memory 0, with no
     check. Memory 0 has a fixed size (minimum = maximum): the pages of the
     largest heap top of an entry (heap_base + 8 * heap_words), at least 1
     page.
   - Function 1 + K is IR entry K, exported as its name. Each parameter and the
     result is an i64. Each entry first resets the heap pointer to its heap
     base (0 for an old-form entry), and it sets a Flag parameter to 1 when
     it is not 0.
   - S9a: a host-form entry (IrFunc out_words != 0) has no parameter. It reads
     its input slots from byte 192, stores its result in the out words at
     bytes 0 to 191, and returns a status. Its heap base is 192 + 8 * the slot
     words. A module with such an entry exports memory 0 as "memory".
   - A word is 8 bytes. Word K of the block at address A is at A + 8K.
   - S9a: the IR locals share Wasm locals (live-interval reuse, slots_new).

   Each entry has three i64 scratch locals after its local slots: S and S + 1
   hold the operands of SUB and ADD_CARRY, and S + 2 holds the
   address of an ALLOC. An operator reads its operands into S and S + 1 only
   after both operand expressions are done, so a nested operator cannot
   overwrite them.

   Each sized part (a section, a function body) is written in two passes: the
   first pass counts the bytes, the second pass writes them after the size.
   So the back end needs no buffer. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "target.h"
#include "wasmop.h"

#define WASM_PAGE_BYTES 65536u
#define WASM_DEPTH_MAX 2000u
/* S9a: the limits of a Wasm engine (V8): the locals of one function,
   parameters included, the bytes of one function body, and the pages of
   one memory. */
#define WASM_LOCALS_MAX 50000u
#define WASM_BODY_BYTES_MAX 7654321u
#define WASM_PAGES_MAX 65536u
#define SLOT_NONE 0xFFFFFFFFu

/* The opcodes: the list of src/wasmop.h. */
#define WASM_OP_ENUM(name, byte, imm) name = byte,
enum {
  WASM_OPS(WASM_OP_ENUM)
  TYPE_I32 = 0x7F,
  TYPE_I64 = 0x7E,
  TYPE_FUNC = 0x60,
  TYPE_EMPTY = 0x40,
  ALIGN_WORD = 3
};
#undef WASM_OP_ENUM

enum {
  SECTION_TYPE = 1,
  SECTION_FUNCTION = 3,
  SECTION_MEMORY = 5,
  SECTION_GLOBAL = 6,
  SECTION_EXPORT = 7,
  SECTION_CODE = 10
};

/* A byte sink. With out == NULL it only counts. */
typedef struct {
  FILE *out;
  size_t count;
  FILE *err;
  const uint32_t *slot; /* S9a: the Wasm local of each IR local of the body in work */
} Sink;

typedef int (*Part)(Sink *s, const void *arg);

const char target_name[] = "wasm";

static int put_byte(Sink *s, unsigned v) {
  s->count++;
  return s->out == NULL || fputc((int)(v & 0xFFu), s->out) != EOF;
}

static int put_uleb(Sink *s, uint64_t v) {
  int ok = 1;
  for (; ok && v >= 0x80u; v >>= 7) ok = put_byte(s, (unsigned)(v & 0x7Fu) | 0x80u);
  return ok && put_byte(s, (unsigned)v);
}

/* Signed LEB128 of the two's complement value of V. */
static int put_sleb(Sink *s, uint64_t v) {
  uint64_t fill = (v >> 63) != 0 ? ~(~(uint64_t)0 >> 7) : 0;
  unsigned low = (unsigned)(v & 0x7Fu);
  uint64_t rest = (v >> 7) | fill;
  int last = (rest == 0 && (low & 0x40u) == 0) || (rest == ~(uint64_t)0 && (low & 0x40u) != 0);
  int ok = put_byte(s, last ? low : low | 0x80u);
  return ok && (last || put_sleb(s, rest));
}

static int put_name(Sink *s, const char *name) {
  size_t i;
  size_t len = strlen(name);
  int ok = put_uleb(s, len);
  for (i = 0; i < len && ok; i++) ok = put_byte(s, (unsigned char)name[i]);
  return ok;
}

/* Writes the byte size of PART, then PART. */
static int sized(Sink *s, Part part, const void *arg) {
  Sink count = {NULL, 0, s->err, s->slot};
  return part(&count, arg) && put_uleb(s, count.count) && part(s, arg);
}

static int section(Sink *s, unsigned id, Part part, const void *arg) {
  return put_byte(s, id) && sized(s, part, arg);
}

static int op2(Sink *s, unsigned op, uint64_t imm) {
  return put_byte(s, op) && put_uleb(s, imm);
}

/* S9a: a local.get, local.set or local.tee of IR local L: its Wasm slot. */
static int local_op(Sink *s, unsigned op, uint32_t l) {
  return op2(s, op, s->slot != NULL ? s->slot[l] : l);
}

static int i64_const(Sink *s, uint64_t v) {
  return put_byte(s, OP_I64_CONST) && put_sleb(s, v);
}

static int i32_const(Sink *s, uint64_t v) {
  return put_byte(s, OP_I32_CONST) && put_sleb(s, v);
}

static int memarg(Sink *s, unsigned op, uint32_t word) {
  return put_byte(s, op) && put_uleb(s, ALIGN_WORD) && put_uleb(s, 8u * (uint64_t)word);
}

static int deep(Sink *s) {
  fprintf(s->err, "langc: WASM_DEPTH: -: the IR nests deeper than %u levels\n", WASM_DEPTH_MAX);
  return 0;
}

static int emit_expr(Sink *s, const IrExpr *e, uint32_t t, unsigned depth);

/* The operands are on the stack. Moves them to the scratch locals T, T + 1. */
static int operands(Sink *s, uint32_t t) {
  return op2(s, OP_LOCAL_SET, t + 1u) && op2(s, OP_LOCAL_SET, t);
}

/* The operands are on the stack. Leaves a, then b | (b = 0): the divisor is
   never 0, so div_u and rem_u can not trap. The lowering gives a NonZero b
   (S3); the guard stays for notraptool. */
static int divisor(Sink *s, uint32_t t) {
  return operands(s, t) && op2(s, OP_LOCAL_GET, t) && op2(s, OP_LOCAL_GET, t + 1u) && op2(s, OP_LOCAL_GET, t + 1u) &&
         put_byte(s, OP_I64_EQZ) && put_byte(s, OP_I64_EXTEND_I32_U) && put_byte(s, OP_I64_OR);
}

/* The value on the stack modulo 2^32: and 0xffffffff (S8b). */
static int mask32(Sink *s) {
  return i64_const(s, 0xffffffffu) && put_byte(s, OP_I64_AND);
}

/* The count on the stack modulo 32 (S8b). */
static int count32(Sink *s) {
  return i64_const(s, 31) && put_byte(s, OP_I64_AND);
}

/* The operands x and the count are on the stack. With n = the count
   modulo 32, leaves ((x DIR n) or (x OTHER (32 - n))) modulo 2^32: rotl
   when DIR is shl, rotr when DIR is shr_u. A shift by 32 of x below 2^32
   gives 0 or a value that the mask removes, so n = 0 gives x (S8b). */
static int rotate(Sink *s, uint32_t t, unsigned dir, unsigned other) {
  return operands(s, t) && op2(s, OP_LOCAL_GET, t) && op2(s, OP_LOCAL_GET, t + 1u) && count32(s) &&
         op2(s, OP_LOCAL_TEE, t + 1u) && put_byte(s, dir) && op2(s, OP_LOCAL_GET, t) && i64_const(s, 32) &&
         op2(s, OP_LOCAL_GET, t + 1u) && put_byte(s, OP_I64_SUB) && put_byte(s, other) && put_byte(s, OP_I64_OR) &&
         mask32(s);
}

static int emit_op(Sink *s, IrOp op, uint32_t t) {
  switch (op) {
    case IR_OP_ADD:
      return put_byte(s, OP_I64_ADD);
    case IR_OP_SUB: /* select(a - b, 0, a >= b) */
      return operands(s, t) && op2(s, OP_LOCAL_GET, t) && op2(s, OP_LOCAL_GET, t + 1u) && put_byte(s, OP_I64_SUB) &&
             i64_const(s, 0) && op2(s, OP_LOCAL_GET, t) && op2(s, OP_LOCAL_GET, t + 1u) && put_byte(s, OP_I64_GE_U) &&
             put_byte(s, OP_SELECT);
    case IR_OP_MUL:
      return put_byte(s, OP_I64_MUL);
    case IR_OP_EQ:
      return put_byte(s, OP_I64_EQ) && put_byte(s, OP_I64_EXTEND_I32_U);
    case IR_OP_LE:
      return put_byte(s, OP_I64_LE_U) && put_byte(s, OP_I64_EXTEND_I32_U);
    case IR_OP_ADD_CARRY: /* a + b < a, modulo 2^64 */
      return operands(s, t) && op2(s, OP_LOCAL_GET, t) && op2(s, OP_LOCAL_GET, t + 1u) && put_byte(s, OP_I64_ADD) &&
             op2(s, OP_LOCAL_GET, t) && put_byte(s, OP_I64_LT_U) && put_byte(s, OP_I64_EXTEND_I32_U);
    case IR_OP_DIV:
      return divisor(s, t) && put_byte(s, OP_I64_DIV_U);
    case IR_OP_MOD:
      return divisor(s, t) && put_byte(s, OP_I64_REM_U);
    case IR_OP_LT:
      return put_byte(s, OP_I64_LT_U) && put_byte(s, OP_I64_EXTEND_I32_U);
    case IR_OP_W_ADD:
      return put_byte(s, OP_I64_ADD) && mask32(s);
    case IR_OP_W_SUB:
      return put_byte(s, OP_I64_SUB) && mask32(s);
    case IR_OP_W_MUL:
      return put_byte(s, OP_I64_MUL) && mask32(s);
    case IR_OP_W_MULHI: /* x, y < 2^32, so x * y < 2^64 */
      return put_byte(s, OP_I64_MUL) && i64_const(s, 32) && put_byte(s, OP_I64_SHR_U);
    case IR_OP_W_AND:
      return put_byte(s, OP_I64_AND);
    case IR_OP_W_OR:
      return put_byte(s, OP_I64_OR);
    case IR_OP_W_XOR:
      return put_byte(s, OP_I64_XOR);
    case IR_OP_W_SHL:
      return count32(s) && put_byte(s, OP_I64_SHL) && mask32(s);
    case IR_OP_W_SHR:
      return count32(s) && put_byte(s, OP_I64_SHR_U);
    case IR_OP_W_ROTL:
      return rotate(s, t, OP_I64_SHL, OP_I64_SHR_U);
    case IR_OP_W_ROTR:
      return rotate(s, t, OP_I64_SHR_U, OP_I64_SHL);
  }
  return 0;
}

static int emit_expr(Sink *s, const IrExpr *e, uint32_t t, unsigned depth) {
  if (depth > WASM_DEPTH_MAX) return deep(s);
  switch (e->kind) {
    case IR_EXPR_CONST:
      return i64_const(s, e->value);
    case IR_EXPR_LOCAL:
      return local_op(s, OP_LOCAL_GET, e->local);
    case IR_EXPR_BINARY:
      return emit_expr(s, e->left, t, depth + 1u) && emit_expr(s, e->right, t, depth + 1u) && emit_op(s, e->op, t);
    case IR_EXPR_LOAD:
      return emit_expr(s, e->left, t, depth + 1u) && put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, e->field);
  }
  return 0;
}

static int emit_block(Sink *s, const IrBlock *b, uint32_t t, unsigned depth);

/* local := alloc(8 * n); word k := fields[k]. The address waits in T + 2. */
static int emit_alloc(Sink *s, const IrStmt *st, uint32_t t, unsigned depth) {
  size_t k;
  int ok = i32_const(s, 8u * (uint64_t)st->field_count) && op2(s, OP_CALL, 0) && op2(s, OP_LOCAL_SET, t + 2u);
  for (k = 0; k < st->field_count && ok; k++) {
    ok = op2(s, OP_LOCAL_GET, t + 2u) && put_byte(s, OP_I32_WRAP_I64) && emit_expr(s, st->fields[k], t, depth + 1u) &&
         memarg(s, OP_I64_STORE, (uint32_t)k);
  }
  return ok && op2(s, OP_LOCAL_GET, t + 2u) && local_op(s, OP_LOCAL_SET, st->local);
}

/* Blocks: exit, then arm n - 1 down to arm 0 (the innermost). br_table
   label k ends the block of arm k, so the code of arm k follows. The last
   arm is the default label n - 1, so a value of n - 1 or more runs it. After
   arm k, label n - 1 - k is the exit block. With no arm, nothing runs: a
   value of a family with no constructor does not exist. */
static int emit_switch(Sink *s, const IrStmt *st, uint32_t t, unsigned depth) {
  size_t k;
  size_t n = st->arm_count;
  int ok = 1;
  if (n == 0)
    return 1;
  for (k = 0; k <= n && ok; k++) ok = put_byte(s, OP_BLOCK) && put_byte(s, TYPE_EMPTY);
  ok = ok && emit_expr(s, st->expr, t, depth + 1u) && op2(s, OP_LOCAL_TEE, t) && put_byte(s, OP_I32_WRAP_I64) &&
       i32_const(s, n) && op2(s, OP_LOCAL_GET, t) && i64_const(s, n) && put_byte(s, OP_I64_LT_U) &&
       put_byte(s, OP_SELECT) && op2(s, OP_BR_TABLE, n - 1u);
  for (k = 0; k < n && ok; k++) ok = put_uleb(s, k);
  for (k = 0; k < n && ok; k++) {
    ok = put_byte(s, OP_END) && emit_block(s, &st->arms[k], t, depth + 1u) && op2(s, OP_BR, n - 1u - k);
  }
  return ok && put_byte(s, OP_END);
}

/* counter := expr; then, at the top of each run, leave when counter = 0 or
   (for WHILE) local = 0. counter decreases by 1 after each run. S9a: with
   reset, local top keeps the heap top (global 0) before the loop, and the
   end of each run sets the heap top back to it. */
static int emit_loop(Sink *s, const IrStmt *st, int is_while, uint32_t t, unsigned depth) {
  int reset = st->reset != 0;
  return emit_expr(s, st->expr, t, depth + 1u) && local_op(s, OP_LOCAL_SET, st->counter) &&
         (!reset || (op2(s, OP_GLOBAL_GET, 0) && local_op(s, OP_LOCAL_SET, st->top))) && put_byte(s, OP_BLOCK) &&
         put_byte(s, TYPE_EMPTY) && put_byte(s, OP_LOOP) && put_byte(s, TYPE_EMPTY) &&
         local_op(s, OP_LOCAL_GET, st->counter) && put_byte(s, OP_I64_EQZ) && op2(s, OP_BR_IF, 1) &&
         (!is_while || (local_op(s, OP_LOCAL_GET, st->local) && put_byte(s, OP_I64_EQZ) && op2(s, OP_BR_IF, 1))) &&
         emit_block(s, &st->body, t, depth + 1u) &&
         (!reset || (local_op(s, OP_LOCAL_GET, st->top) && op2(s, OP_GLOBAL_SET, 0))) &&
         local_op(s, OP_LOCAL_GET, st->counter) && i64_const(s, 1) && put_byte(s, OP_I64_SUB) &&
         local_op(s, OP_LOCAL_SET, st->counter) && op2(s, OP_BR, 0) && put_byte(s, OP_END) && put_byte(s, OP_END);
}

static int emit_stmt(Sink *s, const IrStmt *st, uint32_t t, unsigned depth) {
  if (depth > WASM_DEPTH_MAX) return deep(s);
  switch (st->kind) {
    case IR_STMT_SET:
      return emit_expr(s, st->expr, t, depth + 1u) && local_op(s, OP_LOCAL_SET, st->local);
    case IR_STMT_ALLOC:
      return emit_alloc(s, st, t, depth);
    case IR_STMT_IF: /* expr = 0: otherwise, else: body */
      return emit_expr(s, st->expr, t, depth + 1u) && put_byte(s, OP_I64_EQZ) && put_byte(s, OP_IF) &&
             put_byte(s, TYPE_EMPTY) && emit_block(s, &st->otherwise, t, depth + 1u) && put_byte(s, OP_ELSE) &&
             emit_block(s, &st->body, t, depth + 1u) && put_byte(s, OP_END);
    case IR_STMT_SWITCH:
      return emit_switch(s, st, t, depth);
    case IR_STMT_REPEAT:
      return emit_loop(s, st, 0, t, depth);
    case IR_STMT_WHILE:
      return emit_loop(s, st, 1, t, depth);
    case IR_STMT_RETURN:
      return emit_expr(s, st->expr, t, depth + 1u) && put_byte(s, OP_RETURN);
    case IR_STMT_STORE: /* S9a: out word K is at the constant address 8K */
      return i32_const(s, 0) && emit_expr(s, st->expr, t, depth + 1u) && memarg(s, OP_I64_STORE, st->local);
  }
  return 0;
}

static int emit_block(Sink *s, const IrBlock *b, uint32_t t, unsigned depth) {
  size_t i;
  int ok = depth <= WASM_DEPTH_MAX || deep(s);
  for (i = 0; i < b->count && ok; i++) ok = emit_stmt(s, b->items[i], t, depth + 1u);
  return ok;
}

/* alloc (bytes : i32) -> i64: old := heap; heap := old + bytes; return old.
   No check: memory 0 holds the heap bound of each entry. */
static int part_alloc(Sink *s, const void *arg) {
  (void)arg;
  return put_uleb(s, 0) && op2(s, OP_GLOBAL_GET, 0) && op2(s, OP_GLOBAL_GET, 0) && op2(s, OP_LOCAL_GET, 0) &&
         put_byte(s, OP_I64_EXTEND_I32_U) && put_byte(s, OP_I64_ADD) && op2(s, OP_GLOBAL_SET, 0) && put_byte(s, OP_END);
}

/* A Flag parameter K is true when it is not 0: K := K = 0 ? 0 : 1. A Word
   parameter K keeps its low 32 bits (S8b): K := K and 0xffffffff. */
static int flag_norm(Sink *s, const IrFunc *fn, size_t k) {
  switch (fn->params[k]) {
    case IR_SCALAR_NAT:
      return 1;
    case IR_SCALAR_FLAG:
      return i64_const(s, 0) && i64_const(s, 1) && op2(s, OP_LOCAL_GET, k) && put_byte(s, OP_I64_EQZ) &&
             put_byte(s, OP_SELECT) && op2(s, OP_LOCAL_SET, k);
    case IR_SCALAR_WORD:
      return op2(s, OP_LOCAL_GET, k) && mask32(s) && op2(s, OP_LOCAL_SET, k);
  }
  return 0;
}

/* S9a: the Wasm locals of one entry body. */
typedef struct {
  const IrFunc *fn;
  uint32_t *slot; /* the Wasm slot of each IR local */
  uint32_t slots; /* the slots, parameters included; the 3 scratch locals follow */
} Body;

/* S9a: two-pass live-interval reuse of the Wasm locals. Each statement has
   a position in the order of the code.
   Pass 1 finds the last position that names each IR local. Pass 2 gives
   each IR local a slot at its first name, and the slot becomes free after
   the last position of the local. The rules:
   - A parameter keeps its index.
   - A local that a loop names lives to the end of the outermost loop, so a
     value of one run stays for the next run. This includes the counter, the
     WHILE local, and the top local of a reset loop.
   - A local whose first operation is local.get reads the zero of a new
     local, so it gets a new slot, not a free slot. */
typedef struct {
  uint32_t count;        /* the IR locals */
  uint32_t params;       /* the parameters */
  uint32_t pos;          /* the position of the statement in work */
  uint32_t *last;        /* the last position that names the local; SLOT_NONE after its slot is free */
  uint32_t *slot;        /* the slot of the local, or SLOT_NONE */
  unsigned char *first;  /* 0: not named yet; 1: a set names it first; 2: a get names it first */
  uint32_t *free_slots;  /* the slots that no live local has */
  uint32_t free_count;
  uint32_t *list;        /* the locals that the open outermost loop names */
  uint32_t list_count;
  unsigned char *listed; /* 1 when the local is in list */
  uint32_t loops;        /* the open loops */
  uint32_t slot_count;
  int assign; /* 0: pass 1; 1: pass 2 */
  int deep;   /* 1 when the IR nests deeper than WASM_DEPTH_MAX */
  int bad;    /* 1 when the IR names a local outside 0 to count - 1 */
} Live;

/* Pass 2: the slot of L becomes free when its life ends at this position. */
static void live_drop(Live *v, uint32_t l) {
  if (!v->assign || l >= v->count || l < v->params || v->last[l] != v->pos) return;
  v->free_slots[v->free_count++] = v->slot[l];
  v->last[l] = SLOT_NONE;
}

/* One name of the local L at this position. GET: the operation is a read. */
static void live_name(Live *v, uint32_t l, int get) {
  if (l >= v->count) {
    v->bad = 1;
    return;
  }
  if (v->loops != 0u && !v->listed[l]) {
    v->listed[l] = 1;
    v->list[v->list_count++] = l;
  }
  if (!v->assign) {
    v->first[l] = v->first[l] != 0u ? v->first[l] : (unsigned char)(get ? 2u : 1u);
    v->last[l] = v->pos;
    return;
  }
  if (v->slot[l] == SLOT_NONE)
    v->slot[l] = v->first[l] == 2u || v->free_count == 0u ? v->slot_count++ : v->free_slots[--v->free_count];
}

/* DROP = 0: names L; DROP = 1: frees the slot of L when its life ends here. */
static void live_local(Live *v, uint32_t l, int get, int drop) {
  if (drop)
    live_drop(v, l);
  else
    live_name(v, l, get);
}

/* The depth counts match emit_expr, emit_stmt and emit_block. */
static void live_expr(Live *v, const IrExpr *e, unsigned depth, int drop) {
  if (depth > WASM_DEPTH_MAX) {
    v->deep = 1;
    return;
  }
  switch (e->kind) {
    case IR_EXPR_CONST:
      return;
    case IR_EXPR_LOCAL:
      live_local(v, e->local, 1, drop);
      return;
    case IR_EXPR_BINARY:
      live_expr(v, e->left, depth + 1u, drop);
      live_expr(v, e->right, depth + 1u, drop);
      return;
    case IR_EXPR_LOAD:
      live_expr(v, e->left, depth + 1u, drop);
      return;
  }
}

/* The locals that the statement ST names, not those of its blocks, in the
   order of the code. */
static void live_own(Live *v, const IrStmt *st, unsigned depth, int drop) {
  size_t k;
  switch (st->kind) {
    case IR_STMT_SET:
      live_expr(v, st->expr, depth + 1u, drop);
      live_local(v, st->local, 0, drop);
      return;
    case IR_STMT_ALLOC:
      for (k = 0; k < st->field_count; k++) live_expr(v, st->fields[k], depth + 1u, drop);
      live_local(v, st->local, 0, drop);
      return;
    case IR_STMT_IF:
    case IR_STMT_RETURN:
    case IR_STMT_STORE: /* local is the number of an out word, not a local */
      live_expr(v, st->expr, depth + 1u, drop);
      return;
    case IR_STMT_SWITCH: /* emit_switch writes no code for 0 arms */
      if (st->arm_count != 0u) live_expr(v, st->expr, depth + 1u, drop);
      return;
    case IR_STMT_REPEAT:
    case IR_STMT_WHILE:
      live_expr(v, st->expr, depth + 1u, drop);
      live_local(v, st->counter, 0, drop);
      if (st->reset != 0) live_local(v, st->top, 0, drop);
      if (st->kind == IR_STMT_WHILE) live_local(v, st->local, 1, drop);
      return;
  }
}

/* The end of an outermost loop. Pass 1: each local that the loop names lives
   to here at least. Pass 2: the slots of those whose life ends here become
   free. */
static void live_close(Live *v) {
  uint32_t i;
  for (i = 0; i < v->list_count; i++) {
    v->listed[v->list[i]] = 0;
    if (!v->assign)
      v->last[v->list[i]] = v->pos;
    else
      live_drop(v, v->list[i]);
  }
  v->list_count = 0;
}

static void live_block(Live *v, const IrBlock *b, unsigned depth);

/* The locals of ST get their slots before the slots of the locals whose life
   ends at ST become free, so two locals of one statement do not share a
   slot. */
static void live_stmt(Live *v, const IrStmt *st, unsigned depth) {
  size_t k;
  int loop = st->kind == IR_STMT_REPEAT || st->kind == IR_STMT_WHILE;
  if (depth > WASM_DEPTH_MAX) {
    v->deep = 1;
    return;
  }
  v->pos++;
  v->loops += loop ? 1u : 0u;
  live_own(v, st, depth, 0);
  if (v->assign) live_own(v, st, depth, 1);
  if (st->kind == IR_STMT_IF) {
    live_block(v, &st->otherwise, depth + 1u);
    live_block(v, &st->body, depth + 1u);
  }
  for (k = 0; st->kind == IR_STMT_SWITCH && k < st->arm_count; k++) live_block(v, &st->arms[k], depth + 1u);
  if (loop) {
    live_block(v, &st->body, depth + 1u);
    v->pos++;
    v->loops--;
    if (v->loops == 0u) live_close(v);
  }
}

static void live_block(Live *v, const IrBlock *b, unsigned depth) {
  size_t i;
  if (depth > WASM_DEPTH_MAX) {
    v->deep = 1;
    return;
  }
  for (i = 0; i < b->count && !v->deep; i++) live_stmt(v, b->items[i], depth + 1u);
}

/* S9a: fills B with the slots of the IR locals of FN. Above WASM_LOCALS_MAX
   Wasm locals it gives a message (WASM_LOCALS), not a module. 0 after a
   message. */
static int slots_new(const IrFunc *fn, Body *b, FILE *err) {
  Live v;
  Sink e = {NULL, 0, err, NULL};
  size_t n = (size_t)fn->local_count + 1u;
  uint32_t k;
  int ok;
  memset(&v, 0, sizeof v);
  v.count = fn->local_count;
  v.params = (uint32_t)fn->param_count;
  v.slot_count = v.params;
  v.last = calloc(n, sizeof *v.last);
  v.slot = calloc(n, sizeof *v.slot);
  v.first = calloc(n, 1);
  v.free_slots = calloc(n, sizeof *v.free_slots);
  v.list = calloc(n, sizeof *v.list);
  v.listed = calloc(n, 1);
  ok = v.last != NULL && v.slot != NULL && v.first != NULL && v.free_slots != NULL && v.list != NULL &&
       v.listed != NULL;
  if (!ok) fprintf(err, "langc: IO: -: no memory for the locals of entry %s\n", fn->name);
  for (k = 0; ok && k < v.count; k++) v.slot[k] = k < v.params ? k : SLOT_NONE;
  if (ok) live_block(&v, &fn->body, 0);
  v.assign = 1;
  v.pos = 0;
  if (ok && !v.deep && !v.bad) live_block(&v, &fn->body, 0);
  ok = ok && (!v.deep || deep(&e));
  if (ok && v.bad) {
    fprintf(err, "langc: WASM_LOCALS: -: entry %s names a local outside its %u locals\n", fn->name, (unsigned)v.count);
    ok = 0;
  }
  if (ok && (uint64_t)v.slot_count + 3u > WASM_LOCALS_MAX) {
    fprintf(err, "langc: WASM_LOCALS: -: entry %s needs %lu locals, above the limit of %u\n", fn->name,
            (unsigned long)v.slot_count + 3ul, WASM_LOCALS_MAX);
    ok = 0;
  }
  b->fn = fn;
  b->slot = ok ? v.slot : NULL;
  b->slots = v.slot_count;
  if (!ok) free(v.slot);
  free(v.last);
  free(v.first);
  free(v.free_slots);
  free(v.list);
  free(v.listed);
  return ok;
}

static int part_entry(Sink *s, const void *arg) {
  const Body *b = arg;
  const IrFunc *fn = b->fn;
  uint32_t t = b->slots;
  size_t k;
  int ok;
  s->slot = b->slot;
  ok = put_uleb(s, 1) && put_uleb(s, (uint64_t)(b->slots - fn->param_count) + 3u) && put_byte(s, TYPE_I64) &&
       i64_const(s, fn->heap_base) && op2(s, OP_GLOBAL_SET, 0);
  for (k = 0; k < fn->param_count && ok; k++) ok = flag_norm(s, fn, k);
  /* The body ends in RETURN (lower_entry), so no code follows it. */
  ok = ok && emit_block(s, &fn->body, t, 0) && put_byte(s, OP_END);
  s->slot = NULL;
  return ok;
}

/* S9a: the byte size of the body of B, then the body. A body above
   WASM_BODY_BYTES_MAX gives a message (WASM_BODY), not a module. */
static int sized_body(Sink *s, const Body *b) {
  Sink count = {NULL, 0, s->err, NULL};
  if (!part_entry(&count, b)) return 0;
  if (count.count > WASM_BODY_BYTES_MAX) {
    fprintf(s->err, "langc: WASM_BODY: -: the body of entry %s is %lu bytes, above the limit of %u\n", b->fn->name,
            (unsigned long)count.count, WASM_BODY_BYTES_MAX);
    return 0;
  }
  return put_uleb(s, count.count) && part_entry(s, b);
}

static int part_types(Sink *s, const void *arg) {
  const IrProgram *prog = arg;
  size_t i;
  size_t k;
  int ok = put_uleb(s, 1u + prog->func_count) && put_byte(s, TYPE_FUNC) && put_uleb(s, 1) && put_byte(s, TYPE_I32) &&
           put_uleb(s, 1) && put_byte(s, TYPE_I64);
  for (i = 0; i < prog->func_count && ok; i++) {
    ok = put_byte(s, TYPE_FUNC) && put_uleb(s, prog->funcs[i].param_count);
    for (k = 0; k < prog->funcs[i].param_count && ok; k++) ok = put_byte(s, TYPE_I64);
    ok = ok && put_uleb(s, 1) && put_byte(s, TYPE_I64);
  }
  return ok;
}

static int part_functions(Sink *s, const void *arg) {
  const IrProgram *prog = arg;
  size_t i;
  int ok = put_uleb(s, 1u + prog->func_count);
  for (i = 0; i <= prog->func_count && ok; i++) ok = put_uleb(s, i);
  return ok;
}

/* One memory: minimum = maximum = the pages of the largest heap top of an
   entry (S9a: its heap base + 8 * heap_words), at least 1. */
static int part_memory(Sink *s, const void *arg) {
  const IrProgram *prog = arg;
  uint64_t bytes = 0;
  uint64_t top;
  uint64_t pages;
  size_t i;
  for (i = 0; i < prog->func_count; i++) {
    const IrFunc *fn = &prog->funcs[i];
    top = fn->heap_words > (~(uint64_t)0 - fn->heap_base) / 8u ? ~(uint64_t)0 : fn->heap_base + 8u * fn->heap_words;
    bytes = top > bytes ? top : bytes;
  }
  pages = bytes / WASM_PAGE_BYTES + (bytes % WASM_PAGE_BYTES != 0u ? 1u : 0u);
  pages = pages == 0 ? 1u : pages;
  if (pages > WASM_PAGES_MAX) {
    fprintf(s->err, "langc: WASM_MEMORY: -: the heap needs %lu pages, above the limit of %u\n", (unsigned long)pages,
            WASM_PAGES_MAX);
    return 0;
  }
  return put_uleb(s, 1) && put_byte(s, 1) && put_uleb(s, pages) && put_uleb(s, pages);
}

static int part_global(Sink *s, const void *arg) {
  (void)arg;
  return put_uleb(s, 1) && put_byte(s, TYPE_I64) && put_byte(s, 1) && i64_const(s, 0) && put_byte(s, OP_END);
}

static int part_exports(Sink *s, const void *arg) {
  const IrProgram *prog = arg;
  size_t i;
  int host = 0;
  int ok;
  /* S9a (Q-S9-3 (a)): a module with a host-form entry exports memory 0 as
     "memory" (kind 2). Each other module keeps its old exports. */
  for (i = 0; i < prog->func_count; i++) host = host || prog->funcs[i].out_words != 0u;
  ok = put_uleb(s, prog->func_count + (host ? 1u : 0u));
  for (i = 0; i < prog->func_count && ok; i++) {
    ok = put_name(s, prog->funcs[i].name) && put_byte(s, 0) && put_uleb(s, 1u + i);
  }
  return ok && (!host || (put_name(s, "memory") && put_byte(s, 2) && put_uleb(s, 0)));
}

/* S9a: the entries with their local slots. */
typedef struct {
  const IrProgram *prog;
  const Body *bodies;
} Code;

static int part_code(Sink *s, const void *arg) {
  const Code *c = arg;
  size_t i;
  int ok = put_uleb(s, 1u + c->prog->func_count) && sized(s, part_alloc, NULL);
  for (i = 0; i < c->prog->func_count && ok; i++) ok = sized_body(s, &c->bodies[i]);
  return ok;
}

/* One line for each entry: its name. S9a: a host-form entry (out_words != 0)
   also gives its slot words, out words and err words (8-byte words). */
int target_abi_line(const IrFunc *fn, FILE *out, FILE *err) {
  (void)err;
  if (fn->out_words == 0u) {
    fprintf(out, "%s\n", fn->name);
    return 1;
  }
  fprintf(out, "%s slot %u out %u err %u\n", fn->name, (unsigned)fn->slot_words, (unsigned)fn->out_words,
          (unsigned)fn->err_words);
  return 1;
}

/* Both parts are the module bytes. */
int target_write(const IrProgram *prog, TargetPart part, FILE *out, FILE *err) {
  static const unsigned char header[8] = {0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00};
  Sink s = {out, 0, err, NULL};
  Body *bodies = calloc(prog->func_count + 1u, sizeof *bodies);
  Code code = {prog, bodies};
  size_t i;
  int ok = bodies != NULL;
  (void)part;
  if (!ok) fputs("langc: IO: -: no memory for the local slots\n", err);
  /* S9a: the local slots of each entry come first, so a refused entry
     writes no byte. */
  for (i = 0; i < prog->func_count && ok; i++) ok = slots_new(&prog->funcs[i], &bodies[i], err);
  for (i = 0; i < sizeof header && ok; i++) ok = put_byte(&s, header[i]);
  ok = ok && section(&s, SECTION_TYPE, part_types, prog) && section(&s, SECTION_FUNCTION, part_functions, prog) &&
       section(&s, SECTION_MEMORY, part_memory, prog) && section(&s, SECTION_GLOBAL, part_global, NULL) &&
       section(&s, SECTION_EXPORT, part_exports, prog) && section(&s, SECTION_CODE, part_code, &code);
  if (!ok && ferror(out)) fputs("langc: IO: -: cannot write the wasm module\n", err);
  for (i = 0; bodies != NULL && i < prog->func_count; i++) free(bodies[i].slot);
  free(bodies);
  return ok;
}
