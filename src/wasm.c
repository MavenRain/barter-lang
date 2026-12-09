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
   - S14b1: a wide-out entry (IrFunc wide_words != 0) also has a wide-out
     region of wide_words words at wide_base = 192 + 8 * the slot words: a
     count word, then that many element words. Its heap base is then
     192 + 8 * (the slot words + wide_words).
   - A word is 8 bytes. Word K of the block at address A is at A + 8K.
   - S9a: the IR locals share Wasm locals (live-interval reuse, slots_new).
   - S9b: for N entries, function 1 + N + H is IR helper H (not exported).
     A helper uses the heap pointer of its caller and does not reset it. A
     module with a kernel statement has 4096 kernel scratch bytes at the
     largest entry heap top, rounded up to 8.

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
#include "front/poseidon_c.h"
#include "front/pairing_c.h"

#define WASM_PAGE_BYTES 65536u
#define WASM_DEPTH_MAX 2000u
/* S9a: the limits of a Wasm engine (V8): the locals of one function,
   parameters included, the bytes of one function body, and the pages of
   one memory. */
#define WASM_LOCALS_MAX 50000u
#define WASM_BODY_BYTES_MAX 7654321u
#define WASM_PAGES_MAX 65536u
#define SLOT_NONE 0xFFFFFFFFu
/* S9b (U1-design sec 2.3): the scratch bytes of the non-pairing kernels. */
#define KERNEL_SCRATCH_BYTES 4096u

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
  uint32_t call_base;   /* S9b: the function index of IR helper 0 */
  uint32_t kernel_base; /* S9b: the function index of crypto kernel 0 */
  uint64_t scratch;     /* S9b: the byte address of the kernel scratch area */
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
  Sink count = {NULL, 0, s->err, s->slot, s->call_base, s->kernel_base, s->scratch};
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

/* S9b U2 stub: U3 and U4 emit the kernels and the helper calls. */
static int stub(Sink *s, const char *code, const char *what) {
  fprintf(s->err, "langc: %s: -: the Wasm emit of %s is not ready (S9b U3)\n", code, what);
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

/* S9b: pushes fields[0] to fields[field_count - 1] (the CALL arguments). */
static int emit_fields(Sink *s, const IrStmt *st, uint32_t t, unsigned depth) {
  size_t k;
  int ok = 1;
  for (k = 0; k < st->field_count && ok; k++) ok = emit_expr(s, st->fields[k], t, depth + 1u);
  return ok;
}

/* S9b (Q-S9b-3 (a)): local := call helper callee (fields). For a flag
   helper (callee_flag != 0), mark keeps global 0 before the arguments, and
   global 0 gets it back after the call, so the heap of the helper is free
   again. */
static int emit_call(Sink *s, const IrStmt *st, uint32_t t, unsigned depth) {
  int flag = st->callee_flag != 0u;
  return (!flag || (op2(s, OP_GLOBAL_GET, 0) && local_op(s, OP_LOCAL_SET, st->mark))) &&
         emit_fields(s, st, t, depth) && op2(s, OP_CALL, (uint64_t)s->call_base + st->callee) &&
         local_op(s, OP_LOCAL_SET, st->local) &&
         (!flag || (local_op(s, OP_LOCAL_GET, st->mark) && op2(s, OP_GLOBAL_SET, 0)));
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

/* S9b (U1-design sec 2.2): the 14 non-pairing crypto kernel functions,
   emitted iff the module has an IR_STMT_KERNEL. */
enum {
  KFN_FE_MUL = IR_KERNEL_FE_MUL,
  KFN_PT_MUL = IR_KERNEL_PT_MUL,
  KFN_POSEIDON2 = IR_KERNEL_POSEIDON2,
  KFN_SCHNORR_CHECK = IR_KERNEL_SCHNORR_CHECK,
  KFN_MUL,
  KFN_ADD,
  KFN_SUB,
  KFN_G1_DBL,
  KFN_G1_MADD,
  KFN_FP_INV,
  KFN_G1_ON_CURVE,
  KFN_PS_POW5,
  KFN_PS_MIX,
  KFN_KECCAK_F,
  KERNEL_FUNCS
};

/* S9b: the pairingCheckC functions, emitted only when prog_pair. */
enum {
  KFN_PAIRING_CHECK = KERNEL_FUNCS,
  KFN_F2_MUL,
  KFN_F2_XI,
  KFN_F2_INV,
  KFN_F6_MUL,
  KFN_F6_MUL_V,
  KFN_F6_INV,
  KFN_F12_MUL,
  KFN_F12_CONJ,
  KFN_F12_INV,
  KFN_F12_FROB,
  KFN_F12_POW_X,
  KFN_G2_DBL,
  KFN_G2_MADD,
  KFN_G2_PSI,
  KFN_G2_TO_AFF,
  KFN_G2_ADD,
  KFN_G2_VALID,
  KFN_MIL_DBL,
  KFN_MIL_ADD,
  KFN_MILLER,
  KFN_FINAL_EXP,
  KFN_PAIR_RUN,
  KERNEL_FUNCS_PAIR
};

/* The 4 void kernel signatures after the entry/helper types: (i64 x a) -> (). */
enum { KERNEL_TYPES = 4 };
static const uint32_t kernel_arity[KERNEL_TYPES] = {4u, 3u, 5u, 2u};
static const uint32_t kernel_type[KERNEL_FUNCS_PAIR] = {
  0u, /* KFN_FE_MUL (4) */
  0u, /* KFN_PT_MUL (4) */
  1u, /* KFN_POSEIDON2 (3) */
  2u, /* KFN_SCHNORR_CHECK (5) */
  0u, /* KFN_MUL (4) */
  0u, /* KFN_ADD (4) */
  0u, /* KFN_SUB (4) */
  1u, /* KFN_G1_DBL (3) */
  2u, /* KFN_G1_MADD (5) */
  1u, /* KFN_FP_INV (3) */
  1u, /* KFN_G1_ON_CURVE (3) */
  1u, /* KFN_PS_POW5 (3) */
  3u, /* KFN_PS_MIX (2) */
  3u, /* KFN_KECCAK_F (2) */
  3u, /* KFN_PAIRING_CHECK (2) */
  0u, /* KFN_F2_MUL (4) */
  1u, /* KFN_F2_XI (3) */
  1u, /* KFN_F2_INV (3) */
  0u, /* KFN_F6_MUL (4) */
  1u, /* KFN_F6_MUL_V (3) */
  1u, /* KFN_F6_INV (3) */
  0u, /* KFN_F12_MUL (4) */
  1u, /* KFN_F12_CONJ (3) */
  1u, /* KFN_F12_INV (3) */
  1u, /* KFN_F12_FROB (3) */
  1u, /* KFN_F12_POW_X (3) */
  1u, /* KFN_G2_DBL (3) */
  0u, /* KFN_G2_MADD (4) */
  1u, /* KFN_G2_PSI (3) */
  1u, /* KFN_G2_TO_AFF (3) */
  0u, /* KFN_G2_ADD (4) */
  1u, /* KFN_G2_VALID (3) */
  0u, /* KFN_MIL_DBL (4) */
  2u, /* KFN_MIL_ADD (5) */
  0u, /* KFN_MILLER (4) */
  1u, /* KFN_FINAL_EXP (3) */
  1u  /* KFN_PAIR_RUN (3) */
};

/* S9b: local := alloc(8 * IR_KERNEL_WORDS(k)); kernel k (expr, fields, local).
   The kernel writes every word of the result region. */
static int emit_kernel(Sink *s, const IrStmt *st, uint32_t t, unsigned depth) {
  uint32_t k = st->counter;
  uint32_t fn = k == (uint32_t)IR_KERNEL_PAIRING_CHECK ? (uint32_t)KFN_PAIRING_CHECK : k;
  if (k != (uint32_t)IR_KERNEL_FE_MUL && k != (uint32_t)IR_KERNEL_POSEIDON2 && k != (uint32_t)IR_KERNEL_PT_MUL &&
      k != (uint32_t)IR_KERNEL_SCHNORR_CHECK && k != (uint32_t)IR_KERNEL_PAIRING_CHECK)
    return stub(s, "WASM_KERNEL", "a crypto kernel");
  if (st->field_count + 2u != (size_t)kernel_arity[kernel_type[fn]]) {
    fprintf(s->err, "langc: WASM_KERNEL: -: no Wasm kernel %u with %u arguments\n", (unsigned)k,
            (unsigned)st->field_count + 1u);
    return 0;
  }
  return i32_const(s, 8u * (uint64_t)IR_KERNEL_WORDS(k)) && op2(s, OP_CALL, 0) && local_op(s, OP_LOCAL_SET, st->local) &&
         emit_expr(s, st->expr, t, depth + 1u) && emit_fields(s, st, t, depth) &&
         local_op(s, OP_LOCAL_GET, st->local) && op2(s, OP_CALL, (uint64_t)s->kernel_base + fn);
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
    case IR_STMT_KERNEL:
      return emit_kernel(s, st, t, depth);
    case IR_STMT_CALL:
      return emit_call(s, st, t, depth);
    case IR_STMT_PUT: /* S9c1 (Q-S9c-3 (a)): address, word, store at offset 8K */
      return st->field_count == 1u && emit_expr(s, st->fields[0], t, depth + 1u) && put_byte(s, OP_I32_WRAP_I64) &&
             emit_expr(s, st->expr, t, depth + 1u) && memarg(s, OP_I64_STORE, st->local);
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
  int helper;     /* S9b: 1 for an IR helper (part_helper rules in part_entry) */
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
    case IR_STMT_KERNEL:
      live_local(v, st->local, 0, drop);
      live_expr(v, st->expr, depth + 1u, drop);
      for (k = 0; k < st->field_count; k++) live_expr(v, st->fields[k], depth + 1u, drop);
      return;
    case IR_STMT_CALL:
      if (st->callee_flag != 0u) live_local(v, st->mark, 0, drop);
      for (k = 0; k < st->field_count; k++) live_expr(v, st->fields[k], depth + 1u, drop);
      live_local(v, st->local, 0, drop);
      return;
    case IR_STMT_PUT: /* local is the word index in the block, not a local */
      for (k = 0; k < st->field_count; k++) live_expr(v, st->fields[k], depth + 1u, drop);
      live_expr(v, st->expr, depth + 1u, drop);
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
  Sink e = {NULL, 0, err, NULL, 0, 0, 0};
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
  /* S9b (part_helper): a helper keeps the heap pointer of its caller, and
     its parameters are Nat, so it has no reset and no flag_norm. */
  ok = put_uleb(s, 1) && put_uleb(s, (uint64_t)(b->slots - fn->param_count) + 3u) && put_byte(s, TYPE_I64) &&
       (b->helper || (i64_const(s, fn->heap_base) && op2(s, OP_GLOBAL_SET, 0)));
  for (k = 0; k < fn->param_count && ok && !b->helper; k++) ok = flag_norm(s, fn, k);
  /* The body ends in RETURN (lower_entry), so no code follows it. */
  ok = ok && emit_block(s, &fn->body, t, 0) && put_byte(s, OP_END);
  s->slot = NULL;
  return ok;
}

/* S9a: the byte size of the body of B, then the body. A body above
   WASM_BODY_BYTES_MAX gives a message (WASM_BODY), not a module. */
static int sized_body(Sink *s, const Body *b) {
  Sink count = {NULL, 0, s->err, NULL, s->call_base, s->kernel_base, s->scratch};
  if (!part_entry(&count, b)) return 0;
  if (count.count > WASM_BODY_BYTES_MAX) {
    fprintf(s->err, "langc: WASM_BODY: -: the body of entry %s is %lu bytes, above the limit of %u\n", b->fn->name,
            (unsigned long)count.count, WASM_BODY_BYTES_MAX);
    return 0;
  }
  return put_uleb(s, count.count) && part_entry(s, b);
}

/* S9b: IR function K: entry K, then helper K - func_count. */
static const IrFunc *func_at(const IrProgram *prog, size_t k) {
  return k < prog->func_count ? &prog->funcs[k] : &prog->helpers[k - prog->func_count];
}

static int block_kernel(const IrBlock *b, int pair, unsigned depth);

/* S9b: 1 when ST, or a statement of a block of ST, is a kernel statement
   (with PAIR: a pairingCheckC kernel statement). */
static int stmt_kernel(const IrStmt *st, int pair, unsigned depth) {
  size_t k;
  int found = 0;
  switch (st->kind) {
    case IR_STMT_KERNEL:
      return !pair || (uint32_t)st->counter == (uint32_t)IR_KERNEL_PAIRING_CHECK;
    case IR_STMT_SET:
    case IR_STMT_ALLOC:
    case IR_STMT_RETURN:
    case IR_STMT_STORE:
    case IR_STMT_CALL:
    case IR_STMT_PUT:
      return 0;
    case IR_STMT_IF:
      return block_kernel(&st->otherwise, pair, depth + 1u) || block_kernel(&st->body, pair, depth + 1u);
    case IR_STMT_SWITCH:
      for (k = 0; k < st->arm_count && !found; k++) found = block_kernel(&st->arms[k], pair, depth + 1u);
      return found;
    case IR_STMT_REPEAT:
    case IR_STMT_WHILE:
      return block_kernel(&st->body, pair, depth + 1u);
  }
  return 0;
}

/* Above WASM_DEPTH_MAX the scan stops; emit_block refuses that IR. */
static int block_kernel(const IrBlock *b, int pair, unsigned depth) {
  size_t i;
  int found = 0;
  for (i = 0; i < b->count && !found && depth <= WASM_DEPTH_MAX; i++)
    found = stmt_kernel(b->items[i], pair, depth + 1u);
  return found;
}

/* S9b: 1 when an entry or a helper has a kernel statement (a helper such
   as smMsg can call poseidon2C); with PAIR, a pairingCheckC statement. */
static int prog_scan(const IrProgram *prog, int pair) {
  size_t i;
  int found = 0;
  for (i = 0; i < prog->func_count && !found; i++) found = block_kernel(&prog->funcs[i].body, pair, 0);
  for (i = 0; i < prog->helper_count && !found; i++) found = block_kernel(&prog->helpers[i].body, pair, 0);
  return found;
}

static int prog_kernel(const IrProgram *prog) {
  return prog_scan(prog, 0);
}

static int prog_pair(const IrProgram *prog) {
  return prog_scan(prog, 1);
}

/* S9b: the kernel functions of PROG: none, the KERNEL_FUNCS shared ones,
   or with a pairing kernel also the pairingCheckC ones. */
static size_t kernel_funcs(const IrProgram *prog) {
  size_t n = prog_kernel(prog) ? (size_t)KERNEL_FUNCS : 0u;
  return prog_pair(prog) ? (size_t)KERNEL_FUNCS_PAIR : n;
}

/* Type 0 is alloc; type 1 + K is IR function K (entries, then helpers);
   iff prog_kernel, KERNEL_TYPES void kernel types follow. */
static int part_types(Sink *s, const void *arg) {
  const IrProgram *prog = arg;
  size_t n = prog->func_count + prog->helper_count;
  int has_k = prog_kernel(prog);
  size_t i;
  size_t k;
  int ok = put_uleb(s, 1u + n + (has_k ? (size_t)KERNEL_TYPES : 0u)) && put_byte(s, TYPE_FUNC) && put_uleb(s, 1) &&
           put_byte(s, TYPE_I32) && put_uleb(s, 1) && put_byte(s, TYPE_I64);
  for (i = 0; i < n && ok; i++) {
    const IrFunc *fn = func_at(prog, i);
    ok = put_byte(s, TYPE_FUNC) && put_uleb(s, fn->param_count);
    for (k = 0; k < fn->param_count && ok; k++) ok = put_byte(s, TYPE_I64);
    ok = ok && put_uleb(s, 1) && put_byte(s, TYPE_I64);
  }
  for (i = 0; has_k && i < (size_t)KERNEL_TYPES && ok; i++) {
    ok = put_byte(s, TYPE_FUNC) && put_uleb(s, kernel_arity[i]);
    for (k = 0; k < (size_t)kernel_arity[i] && ok; k++) ok = put_byte(s, TYPE_I64);
    ok = ok && put_uleb(s, 0);
  }
  return ok;
}

static int part_functions(Sink *s, const void *arg) {
  const IrProgram *prog = arg;
  size_t n = prog->func_count + prog->helper_count;
  size_t nk = kernel_funcs(prog);
  size_t i;
  int ok = put_uleb(s, 1u + n + nk);
  for (i = 0; i <= n && ok; i++) ok = put_uleb(s, i);
  for (i = 0; i < nk && ok; i++) ok = put_uleb(s, 1u + n + (size_t)kernel_type[i]);
  return ok;
}

/* The largest heap top of an entry (S9a: its heap base + 8 * heap_words).
   A helper uses the heap of its caller, and the heap bound of the caller
   holds the heap of the helper. */
static uint64_t heap_top(const IrProgram *prog) {
  uint64_t bytes = 0;
  uint64_t top;
  size_t i;
  for (i = 0; i < prog->func_count; i++) {
    const IrFunc *fn = &prog->funcs[i];
    top = fn->heap_words > (~(uint64_t)0 - fn->heap_base) / 8u ? ~(uint64_t)0 : fn->heap_base + 8u * fn->heap_words;
    bytes = top > bytes ? top : bytes;
  }
  return bytes;
}

/* S9b (U1-design sec 2.3): the kernel scratch starts at the heap top,
   rounded up to 8. */
static uint64_t scratch_base(const IrProgram *prog) {
  uint64_t top = heap_top(prog);
  return top > ~(uint64_t)0 - 7u ? ~(uint64_t)0 : (top + 7u) & ~(uint64_t)7u;
}

/* S9b: 0 bytes without a kernel, so such a module does not change; one
   page (1024 blocks of 64 B) with a pairing kernel. */
static uint64_t scratch_bytes(const IrProgram *prog) {
  uint64_t bytes = prog_kernel(prog) ? KERNEL_SCRATCH_BYTES : 0u;
  return prog_pair(prog) ? (uint64_t)WASM_PAGE_BYTES : bytes;
}

/* One memory: minimum = maximum = the pages of the largest heap top of an
   entry, S9b: plus the kernel scratch, at least 1. */
static int part_memory(Sink *s, const void *arg) {
  const IrProgram *prog = arg;
  uint64_t base = scratch_base(prog);
  uint64_t extra = scratch_bytes(prog);
  uint64_t bytes = base > ~(uint64_t)0 - extra ? ~(uint64_t)0 : base + extra;
  uint64_t pages;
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

/* S9b: the locals of the Fe helpers: params md, a, b, out, then flat modM
   address m, modN0, limb i of b, sum s, hi, q, borrow lt, r[0..7], u[0..7]. */
enum { KP_MD, KP_A, KP_B, KP_OUT, KL_M, KL_N0, KL_BI, KL_S, KL_HI, KL_Q, KL_LT, KL_R, KL_U = KL_R + 8, KL_END = KL_U + 8 };

static int lget(Sink *s, uint32_t k) {
  return op2(s, OP_LOCAL_GET, k);
}

static int lset(Sink *s, uint32_t k) {
  return op2(s, OP_LOCAL_SET, k);
}

/* Word W of the block at address local A, masked to 32 bits. */
static int limb(Sink *s, uint32_t a, uint32_t w) {
  return lget(s, a) && put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, w) && mask32(s);
}

/* The address in local A plus 8: the flat 8 limbs of an Fe heap block. */
static int flat(Sink *s, uint32_t a) {
  return lget(s, a) && i64_const(s, 8) && put_byte(s, OP_I64_ADD);
}

/* s := x + y + (s >> 32) mod 2^64, with x and y on the stack. */
static int carry_in(Sink *s) {
  return put_byte(s, OP_I64_ADD) && lget(s, KL_S) && i64_const(s, 32) && put_byte(s, OP_I64_SHR_U) &&
         put_byte(s, OP_I64_ADD) && lset(s, KL_S);
}

/* s := x - y - (s >> 63) mod 2^64, with x and y on the stack. */
static int borrow_in(Sink *s) {
  return put_byte(s, OP_I64_SUB) && lget(s, KL_S) && i64_const(s, 63) && put_byte(s, OP_I64_SHR_U) &&
         put_byte(s, OP_I64_SUB) && lset(s, KL_S);
}

static int low(Sink *s, uint32_t k) {
  return lget(s, KL_S) && mask32(s) && lset(s, k);
}

static int high(Sink *s, uint32_t k, unsigned sh) {
  return lget(s, KL_S) && i64_const(s, sh) && put_byte(s, OP_I64_SHR_U) && lset(s, k);
}

/* Limb J of out := local X when lt != 0, else local Y. */
static int pick(Sink *s, uint32_t j, uint32_t x, uint32_t y) {
  return lget(s, KP_OUT) && put_byte(s, OP_I32_WRAP_I64) && lget(s, x) && lget(s, y) && lget(s, KL_LT) &&
         put_byte(s, OP_I32_WRAP_I64) && put_byte(s, OP_SELECT) && memarg(s, OP_I64_STORE, j);
}

/* Declares the 23 i64 locals; loads flat modM into KL_M and modN0 into KL_N0. */
static int fe_prologue(Sink *s) {
  return put_uleb(s, 1) && put_uleb(s, KL_END - KL_M) && put_byte(s, TYPE_I64) && lget(s, KP_MD) &&
         put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, 1) && i64_const(s, 8) && put_byte(s, OP_I64_ADD) &&
         lset(s, KL_M) && limb(s, KP_MD, 2) && lset(s, KL_N0) && i64_const(s, 0) && lset(s, KL_S);
}

/* feCondSub: out := X - modM when X >= modM, else X (X in locals X..X+7). */
static int cond_sub(Sink *s, uint32_t x) {
  uint32_t j;
  int ok = i64_const(s, 0) && lset(s, KL_S);
  for (j = 0; j < 8u && ok; j++) ok = lget(s, x + j) && limb(s, KL_M, j) && borrow_in(s) && low(s, KL_U + j);
  ok = ok && high(s, KL_LT, 63);
  for (j = 0; j < 8u && ok; j++) ok = pick(s, j, x + j, KL_U + j);
  return ok;
}

/* fe_mul (md, a, b, out): 8 CIOS rounds on flat limbs a and b, limb 7 wraps
   mod 2^32, then cond_sub. Matches eval.c:fe_mul; out may alias a or b. */
static int part_fe_mul(Sink *s, const void *arg) {
  uint32_t i;
  uint32_t j;
  int ok = fe_prologue(s);
  (void)arg;
  for (i = 0; i < 8u && ok; i++) {
    ok = limb(s, KP_B, i) && lset(s, KL_BI) && i64_const(s, 0) && lset(s, KL_S);
    for (j = 0; j < 8u && ok; j++)
      ok = lget(s, KL_R + j) && limb(s, KP_A, j) && lget(s, KL_BI) && put_byte(s, OP_I64_MUL) && carry_in(s) &&
           low(s, KL_U + j);
    ok = ok && high(s, KL_HI, 32) && lget(s, KL_U) && lget(s, KL_N0) && put_byte(s, OP_I64_MUL) && mask32(s) &&
         lset(s, KL_Q) && i64_const(s, 0) && lset(s, KL_S);
    for (j = 0; j < 8u && ok; j++)
      ok = lget(s, KL_U + j) && lget(s, KL_Q) && limb(s, KL_M, j) && put_byte(s, OP_I64_MUL) && carry_in(s) &&
           (j == 0u || low(s, KL_R + j - 1u));
    ok = ok && lget(s, KL_HI) && lget(s, KL_S) && i64_const(s, 32) && put_byte(s, OP_I64_SHR_U) &&
         put_byte(s, OP_I64_ADD) && mask32(s) && lset(s, KL_R + 7u);
  }
  return ok && cond_sub(s, KL_R) && put_byte(s, OP_END);
}

/* fe_add (md, a, b, out): feCondSub (feAddRaw a b), matching eval.c:fe_add. */
static int part_fe_add(Sink *s, const void *arg) {
  uint32_t j;
  int ok = fe_prologue(s);
  (void)arg;
  for (j = 0; j < 8u && ok; j++) ok = limb(s, KP_A, j) && limb(s, KP_B, j) && carry_in(s) && low(s, KL_R + j);
  return ok && cond_sub(s, KL_R) && put_byte(s, OP_END);
}

/* fe_sub (md, a, b, out): feSubRaw a b, plus modM when a < b (eval.c:fe_sub). */
static int part_fe_sub(Sink *s, const void *arg) {
  uint32_t j;
  int ok = fe_prologue(s);
  (void)arg;
  for (j = 0; j < 8u && ok; j++) ok = limb(s, KP_A, j) && limb(s, KP_B, j) && borrow_in(s) && low(s, KL_R + j);
  ok = ok && high(s, KL_LT, 63) && i64_const(s, 0) && lset(s, KL_S);
  for (j = 0; j < 8u && ok; j++) ok = lget(s, KL_R + j) && limb(s, KL_M, j) && carry_in(s) && low(s, KL_U + j);
  for (j = 0; j < 8u && ok; j++) ok = pick(s, j, KL_U + j, KL_R + j);
  return ok && put_byte(s, OP_END);
}

/* Kernel feMulC (md, a, b, out): out := [0, fe_mul(md, a + 8, b + 8, out + 8)]. */
static int part_k_fe_mul(Sink *s, const void *arg) {
  (void)arg;
  return put_uleb(s, 0) && lget(s, KP_OUT) && put_byte(s, OP_I32_WRAP_I64) && i64_const(s, 0) &&
         memarg(s, OP_I64_STORE, 0) && lget(s, KP_MD) && flat(s, KP_A) && flat(s, KP_B) && flat(s, KP_OUT) &&
         op2(s, OP_CALL, (uint64_t)s->kernel_base + KFN_MUL) && put_byte(s, OP_END);
}

/* S9b: Poseidon2 scratch layout (blocks 0..23, 1536 B < KERNEL_SCRATCH_BYTES). */
enum {
  PS_MD,
  PS_R,
  PS_R2,
  PS_ONE,
  PS_MDS,
  PS_S = PS_MDS + 9,
  PS_T = PS_S + 3,
  PS_P = PS_T + 3,
  PS_SQ,
  PS_RC,
  PS_END = PS_RC + 3
};

static int ps_blk(Sink *s, uint32_t blk) {
  return i64_const(s, s->scratch + 64u * (uint64_t)blk);
}

static int ps_put_fe(Sink *s, uint32_t blk, const uint32_t v[8]) {
  uint32_t j;
  int ok = 1;
  for (j = 0; j < 8u && ok; j++)
    ok = ps_blk(s, blk) && put_byte(s, OP_I32_WRAP_I64) && i64_const(s, v[j]) && memarg(s, OP_I64_STORE, j);
  return ok;
}

static int ps_call(Sink *s, uint32_t fn) {
  return op2(s, OP_CALL, (uint64_t)s->kernel_base + fn);
}

/* ps_pow5 (md, x, out): x2 := x*x, x4 := x2*x2, out := x4*x using PS_SQ. */
static int part_ps_pow5(Sink *s, const void *arg) {
  (void)arg;
  return put_uleb(s, 0) && lget(s, 0u) && lget(s, 1u) && lget(s, 1u) && ps_blk(s, PS_SQ) && ps_call(s, KFN_MUL) &&
         lget(s, 0u) && ps_blk(s, PS_SQ) && ps_blk(s, PS_SQ) && ps_blk(s, PS_SQ) && ps_call(s, KFN_MUL) &&
         lget(s, 0u) && ps_blk(s, PS_SQ) && lget(s, 1u) && lget(s, 2u) && ps_call(s, KFN_MUL) && put_byte(s, OP_END);
}

/* ps_mix (md, st): row i is (mds[3i]*s0 + mds[3i+1]*s1) + mds[3i+2]*s2 in
   PS_T[0..2], then copies back to st[0..2] (matches eval.c:ps_c_mix). */
static int part_ps_mix(Sink *s, const void *arg) {
  uint32_t i;
  uint32_t j;
  int ok = put_uleb(s, 0);
  (void)arg;
  for (i = 0; i < 3u && ok; i++) {
    ok = lget(s, 0u) && ps_blk(s, PS_MDS + 3u * i) && lget(s, 1u) && ps_blk(s, PS_T + i) && ps_call(s, KFN_MUL) &&
         lget(s, 0u) && ps_blk(s, PS_MDS + 3u * i + 1u) && lget(s, 1u) && i64_const(s, 64) && put_byte(s, OP_I64_ADD) &&
         ps_blk(s, PS_P) && ps_call(s, KFN_MUL) && lget(s, 0u) && ps_blk(s, PS_T + i) && ps_blk(s, PS_P) &&
         ps_blk(s, PS_T + i) && ps_call(s, KFN_ADD) && lget(s, 0u) && ps_blk(s, PS_MDS + 3u * i + 2u) &&
         lget(s, 1u) && i64_const(s, 128) && put_byte(s, OP_I64_ADD) && ps_blk(s, PS_P) && ps_call(s, KFN_MUL) &&
         lget(s, 0u) && ps_blk(s, PS_T + i) && ps_blk(s, PS_P) && ps_blk(s, PS_T + i) && ps_call(s, KFN_ADD);
  }
  for (i = 0; i < 3u && ok; i++) {
    for (j = 0; j < 8u && ok; j++) {
      ok = lget(s, 1u) && put_byte(s, OP_I32_WRAP_I64) && ps_blk(s, PS_T + i) && put_byte(s, OP_I32_WRAP_I64) &&
           memarg(s, OP_I64_LOAD, j) && memarg(s, OP_I64_STORE, 8u * i + j);
    }
  }
  return ok && put_byte(s, OP_END);
}

/* Kernel poseidon2C (a, b, out): 65 rounds (4 full, 57 partial, 4 full) over
   ps_c_r, ps_c_r2, ps_c_mds, ps_c_rc, matching eval.c:poseidon2c. */
static int part_k_poseidon2(Sink *s, const void *arg) {
  static const uint32_t zero[8] = {0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
  static const uint32_t one[8] = {1u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
  uint32_t k;
  uint32_t i;
  int ok = put_uleb(s, 0);
  (void)arg;
  /* Synthetic frMod stub at PS_MD: word 1 = PS_R - 8 (so + 8 gives flat limbs
     of ps_c_r), word 2 = PS_C_N0. */
  ok = ok && ps_blk(s, PS_MD) && put_byte(s, OP_I32_WRAP_I64) && i64_const(s, 0) && memarg(s, OP_I64_STORE, 0) &&
       ps_blk(s, PS_MD) && put_byte(s, OP_I32_WRAP_I64) && i64_const(s, s->scratch + 64u * (uint64_t)PS_R - 8u) &&
       memarg(s, OP_I64_STORE, 1) && ps_blk(s, PS_MD) && put_byte(s, OP_I32_WRAP_I64) && i64_const(s, PS_C_N0) &&
       memarg(s, OP_I64_STORE, 2) && ps_put_fe(s, PS_R, ps_c_r) && ps_put_fe(s, PS_R2, ps_c_r2) &&
       ps_put_fe(s, PS_ONE, one);
  for (i = 0; i < 9u && ok; i++) ok = ps_put_fe(s, PS_MDS + i, ps_c_mds[i]);
  /* State (0, a * R2, b * R2) in PS_S[0..2]. */
  ok = ok && ps_put_fe(s, PS_S, zero) && ps_blk(s, PS_MD) && flat(s, 0u) && ps_blk(s, PS_R2) && ps_blk(s, PS_S + 1u) &&
       ps_call(s, KFN_MUL) && ps_blk(s, PS_MD) && flat(s, 1u) && ps_blk(s, PS_R2) && ps_blk(s, PS_S + 2u) &&
       ps_call(s, KFN_MUL);
  for (k = 0; k < PS_C_ROUNDS && ok; k++) {
    for (i = 0; i < 3u && ok; i++) {
      ok = ps_put_fe(s, PS_RC + i, ps_c_rc[3u * k + i]) && ps_blk(s, PS_MD) && ps_blk(s, PS_S + i) &&
           ps_blk(s, PS_RC + i) && ps_blk(s, PS_S + i) && ps_call(s, KFN_ADD);
    }
    if (k < PS_C_HALF || k >= PS_C_HALF + PS_C_PART) {
      for (i = 0; i < 3u && ok; i++)
        ok = ps_blk(s, PS_MD) && ps_blk(s, PS_S + i) && ps_blk(s, PS_S + i) && ps_call(s, KFN_PS_POW5);
    } else {
      ok = ok && ps_blk(s, PS_MD) && ps_blk(s, PS_S) && ps_blk(s, PS_S) && ps_call(s, KFN_PS_POW5);
    }
    ok = ok && ps_blk(s, PS_MD) && ps_blk(s, PS_S) && ps_call(s, KFN_PS_MIX);
  }
  /* out := [0, s[0] * 1] (from Montgomery form). */
  return ok && lget(s, 2u) && put_byte(s, OP_I32_WRAP_I64) && i64_const(s, 0) && memarg(s, OP_I64_STORE, 0) &&
         ps_blk(s, PS_MD) && ps_blk(s, PS_S) && ps_blk(s, PS_ONE) && flat(s, 2u) && ps_call(s, KFN_MUL) &&
         put_byte(s, OP_END);
}

/* S9b: the G1 operands of ptMulC. An operand O below G_PARAM is scratch
   block O (blocks 0 to 23, 1536 B); G_AT(L, W) is the address in local L
   plus 8 W. A Jacobian point at address A has the flat X, Y and Z at A,
   A + 64 and A + 128. */
#define G_PARAM 1024u
#define G_AT(l, w) (G_PARAM + 128u * (uint32_t)(l) + (uint32_t)(w))
enum {
  GB_X, GB_Y, GB_Z,                                     /* acc, the point of ptMulC */
  GB_YY, GB_S, GB_XX, GB_MM, GB_T, GB_X3, GB_Y8, GB_YZ, /* g1_dbl */
  GB_ZZ, GB_MT, GB_H, GB_R,                             /* g1_madd */
  GB_HH, GB_HHH, GB_V, GB_HT, GB_HX3, GB_U,             /* g_madd_h */
  GB_ZI, GB_ZI2, GB_AT                                  /* g_affine */
};

/* The locals of g1_dbl (md, a, out), g1_madd (md, a, px, py, out, then r1)
   and the ptMulC kernel (md, k, p, out, then px, py, r1, the bit count i,
   the modE node e and its tag). px, py and r1 are flat addresses. */
enum { GD_MD, GD_A, GD_OUT };
enum { GA_MD, GA_A, GA_PX, GA_PY, GA_OUT, GA_R1 };
enum { GM_MD, GM_K, GM_P, GM_OUT, GM_PX, GM_PY, GM_R1, GM_I, GM_E, GM_TAG, GM_END };

/* The address of G1 operand O. */
static int g_addr(Sink *s, uint32_t o) {
  uint32_t w = o < G_PARAM ? 0u : (o - G_PARAM) % 128u;
  return o < G_PARAM ? i64_const(s, s->scratch + 64u * o)
                     : lget(s, (o - G_PARAM) / 128u) && (w == 0u || (i64_const(s, 8u * w) && put_byte(s, OP_I64_ADD)));
}

/* The Fe helper FN (md, A, B, OUT); md is local 0. */
static int g_op(Sink *s, uint32_t fn, uint32_t a, uint32_t b, uint32_t out) {
  return lget(s, 0) && g_addr(s, a) && g_addr(s, b) && g_addr(s, out) && ps_call(s, fn);
}

/* The OR of the 8 limbs of operand O, each mod 2^32: fe_zero is its eqz. */
static int g_or(Sink *s, uint32_t o) {
  uint32_t j;
  int ok = 1;
  for (j = 0; j < 8u && ok; j++)
    ok = g_addr(s, o) && put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, j) && mask32(s) &&
         (j == 0u || put_byte(s, OP_I64_OR));
  return ok;
}

/* Operand OUT := operand IN, limb by limb mod 2^32. */
static int g_copy(Sink *s, uint32_t in, uint32_t out) {
  uint32_t j;
  int ok = 1;
  for (j = 0; j < 8u && ok; j++)
    ok = g_addr(s, out) && put_byte(s, OP_I32_WRAP_I64) && g_addr(s, in) && put_byte(s, OP_I32_WRAP_I64) &&
         memarg(s, OP_I64_LOAD, j) && mask32(s) && memarg(s, OP_I64_STORE, j);
  return ok;
}

/* Operand OUT := 0. */
static int g_zero(Sink *s, uint32_t out) {
  uint32_t j;
  int ok = 1;
  for (j = 0; j < 8u && ok; j++)
    ok = g_addr(s, out) && put_byte(s, OP_I32_WRAP_I64) && i64_const(s, 0) && memarg(s, OP_I64_STORE, j);
  return ok;
}

/* The Jacobian point at local L := (0, 0, 0). */
static int g_jac_zero(Sink *s, uint32_t l) {
  return g_zero(s, G_AT(l, 0)) && g_zero(s, G_AT(l, 8)) && g_zero(s, G_AT(l, 16));
}

/* The start of an if with no result; the condition is the i32 on the stack. */
static int g_if(Sink *s) {
  return put_byte(s, OP_IF) && put_byte(s, TYPE_EMPTY);
}

/* Local L := (word W of the block at local A) + 8: the flat limbs of the Fe
   at that address. */
static int g_flat_of(Sink *s, uint32_t a, uint32_t w, uint32_t l) {
  return lget(s, a) && put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, w) && i64_const(s, 8) &&
         put_byte(s, OP_I64_ADD) && lset(s, l);
}

/* g1_dbl (md, a, out): eval.c:pt_dbl; out can be a. Y = 0 or Z = 0 gives
   out := (0, 0, 0): each OR is below 2^32, so their product is 0 exactly
   when one of them is 0. */
static int part_g1_dbl(Sink *s, const void *arg) {
  const uint32_t x = G_AT(GD_A, 0);
  const uint32_t y = G_AT(GD_A, 8);
  const uint32_t z = G_AT(GD_A, 16);
  (void)arg;
  return put_uleb(s, 0) && g_or(s, y) && g_or(s, z) && put_byte(s, OP_I64_MUL) && put_byte(s, OP_I64_EQZ) &&
         g_if(s) && g_jac_zero(s, GD_OUT) && put_byte(s, OP_ELSE) && g_op(s, KFN_MUL, y, y, GB_YY) &&
         g_op(s, KFN_MUL, x, GB_YY, GB_S) && g_op(s, KFN_ADD, GB_S, GB_S, GB_S) && g_op(s, KFN_ADD, GB_S, GB_S, GB_S) &&
         g_op(s, KFN_MUL, x, x, GB_XX) && g_op(s, KFN_ADD, GB_XX, GB_XX, GB_MM) &&
         g_op(s, KFN_ADD, GB_MM, GB_XX, GB_MM) && g_op(s, KFN_MUL, GB_MM, GB_MM, GB_T) &&
         g_op(s, KFN_SUB, GB_T, GB_S, GB_T) && g_op(s, KFN_SUB, GB_T, GB_S, GB_X3) &&
         g_op(s, KFN_MUL, GB_YY, GB_YY, GB_Y8) && g_op(s, KFN_ADD, GB_Y8, GB_Y8, GB_Y8) &&
         g_op(s, KFN_ADD, GB_Y8, GB_Y8, GB_Y8) && g_op(s, KFN_ADD, GB_Y8, GB_Y8, GB_Y8) &&
         g_op(s, KFN_MUL, y, z, GB_YZ) && g_op(s, KFN_SUB, GB_S, GB_X3, GB_T) && g_op(s, KFN_MUL, GB_MM, GB_T, GB_T) &&
         g_op(s, KFN_SUB, GB_T, GB_Y8, G_AT(GD_OUT, 8)) && g_op(s, KFN_ADD, GB_YZ, GB_YZ, G_AT(GD_OUT, 16)) &&
         g_copy(s, GB_X3, G_AT(GD_OUT, 0)) && put_byte(s, OP_END) && put_byte(s, OP_END);
}

/* eval.c:pt_madd_gen with h in GB_H and r = S - Y in GB_R. */
static int g_madd_h(Sink *s) {
  return g_op(s, KFN_MUL, GB_H, GB_H, GB_HH) && g_op(s, KFN_MUL, GB_H, GB_HH, GB_HHH) &&
         g_op(s, KFN_MUL, G_AT(GA_A, 0), GB_HH, GB_V) && g_op(s, KFN_MUL, GB_R, GB_R, GB_HT) &&
         g_op(s, KFN_SUB, GB_HT, GB_HHH, GB_HT) && g_op(s, KFN_SUB, GB_HT, GB_V, GB_HT) &&
         g_op(s, KFN_SUB, GB_HT, GB_V, GB_HX3) && g_op(s, KFN_SUB, GB_V, GB_HX3, GB_HT) &&
         g_op(s, KFN_MUL, GB_R, GB_HT, GB_HT) && g_op(s, KFN_MUL, G_AT(GA_A, 8), GB_HHH, GB_U) &&
         g_op(s, KFN_SUB, GB_HT, GB_U, G_AT(GA_OUT, 8)) && g_op(s, KFN_MUL, G_AT(GA_A, 16), GB_H, G_AT(GA_OUT, 16)) &&
         g_copy(s, GB_HX3, G_AT(GA_OUT, 0));
}

/* eval.c:pt_madd after its 2 first cases: h != 0 gives g_madd_h; h = 0 and
   r = 0 gives g1_dbl (md, a, out); else out := (0, 0, 0). */
static int g_madd_main(Sink *s) {
  const uint32_t z = G_AT(GA_A, 16);
  return g_op(s, KFN_MUL, z, z, GB_ZZ) && g_op(s, KFN_MUL, G_AT(GA_PX, 0), GB_ZZ, GB_MT) &&
         g_op(s, KFN_SUB, GB_MT, G_AT(GA_A, 0), GB_H) && g_op(s, KFN_MUL, G_AT(GA_PY, 0), GB_ZZ, GB_MT) &&
         g_op(s, KFN_MUL, GB_MT, z, GB_MT) && g_op(s, KFN_SUB, GB_MT, G_AT(GA_A, 8), GB_R) && g_or(s, GB_H) &&
         put_byte(s, OP_I64_EQZ) && g_if(s) && g_or(s, GB_R) && put_byte(s, OP_I64_EQZ) && g_if(s) &&
         lget(s, GA_MD) && lget(s, GA_A) && lget(s, GA_OUT) && ps_call(s, KFN_G1_DBL) && put_byte(s, OP_ELSE) &&
         g_jac_zero(s, GA_OUT) && put_byte(s, OP_END) && put_byte(s, OP_ELSE) && g_madd_h(s) && put_byte(s, OP_END);
}

/* g1_madd (md, a, px, py, out): eval.c:pt_madd; out can be a. r1 := (word
   4 of md) + 8. px = py = 0 gives out := a; else Z = 0 gives out := (px,
   py, r1); else g_madd_main. */
static int part_g1_madd(Sink *s, const void *arg) {
  uint32_t c;
  int ok = put_uleb(s, 1) && put_uleb(s, 1) && put_byte(s, TYPE_I64) && g_flat_of(s, GA_MD, 4, GA_R1) &&
           g_or(s, G_AT(GA_PX, 0)) && g_or(s, G_AT(GA_PY, 0)) && put_byte(s, OP_I64_OR) && put_byte(s, OP_I64_EQZ) &&
           g_if(s);
  (void)arg;
  for (c = 0; c < 3u && ok; c++) ok = g_copy(s, G_AT(GA_A, 8u * c), G_AT(GA_OUT, 8u * c));
  return ok && put_byte(s, OP_ELSE) && g_or(s, G_AT(GA_A, 16)) && put_byte(s, OP_I64_EQZ) && g_if(s) &&
         g_copy(s, G_AT(GA_PX, 0), G_AT(GA_OUT, 0)) && g_copy(s, G_AT(GA_PY, 0), G_AT(GA_OUT, 8)) &&
         g_copy(s, G_AT(GA_R1, 0), G_AT(GA_OUT, 16)) && put_byte(s, OP_ELSE) && g_madd_main(s) &&
         put_byte(s, OP_END) && put_byte(s, OP_END) && put_byte(s, OP_END);
}

/* The walk of eval.c:pt_mulc, the top bit first: while i != 0, i := i - 1;
   acc := g1_dbl (acc); when bit i % 32 of limb i / 32 of k (word 1 + i /
   32) is 1, acc := g1_madd (acc, px, py). */
static int g_walk(Sink *s) {
  return put_byte(s, OP_BLOCK) && put_byte(s, TYPE_EMPTY) && put_byte(s, OP_LOOP) && put_byte(s, TYPE_EMPTY) &&
         lget(s, GM_I) && put_byte(s, OP_I64_EQZ) && op2(s, OP_BR_IF, 1) && lget(s, GM_I) && i64_const(s, 1) &&
         put_byte(s, OP_I64_SUB) && lset(s, GM_I) && lget(s, GM_MD) && g_addr(s, GB_X) && g_addr(s, GB_X) &&
         ps_call(s, KFN_G1_DBL) && lget(s, GM_K) && lget(s, GM_I) && i64_const(s, 5) && put_byte(s, OP_I64_SHR_U) &&
         i64_const(s, 3) && put_byte(s, OP_I64_SHL) && put_byte(s, OP_I64_ADD) && put_byte(s, OP_I32_WRAP_I64) &&
         memarg(s, OP_I64_LOAD, 1) && lget(s, GM_I) && i64_const(s, 31) && put_byte(s, OP_I64_AND) &&
         put_byte(s, OP_I64_SHR_U) && i64_const(s, 1) && put_byte(s, OP_I64_AND) && put_byte(s, OP_I32_WRAP_I64) &&
         g_if(s) && lget(s, GM_MD) && g_addr(s, GB_X) && lget(s, GM_PX) && lget(s, GM_PY) && g_addr(s, GB_X) &&
         ps_call(s, KFN_G1_MADD) && put_byte(s, OP_END) && op2(s, OP_BR, 0) && put_byte(s, OP_END) &&
         put_byte(s, OP_END);
}

/* Word W of out := out + OFF, or 0 when OFF is 0. */
static int g_word(Sink *s, uint32_t w, uint32_t off) {
  return lget(s, GM_OUT) && put_byte(s, OP_I32_WRAP_I64) &&
         (off == 0u ? i64_const(s, 0) : lget(s, GM_OUT) && i64_const(s, off) && put_byte(s, OP_I64_ADD)) &&
         memarg(s, OP_I64_STORE, w);
}

/* eval.c:pt_to_affine into out: Z = 0 gives x = y = 0; else zi := r1; for
   each node of the modE chain (word 5 of md), the top bit first, until the
   fbEnd tag 0: zi := zi zi, then zi := zi Z on fbOne (tag 2); zi2 = zi zi;
   x = X zi2; t = zi2 zi; y = Y t. x and y are the flat limbs at out + 32
   and out + 104. */
static int g_affine(Sink *s) {
  const uint32_t ox = G_AT(GM_OUT, 4);
  const uint32_t oy = G_AT(GM_OUT, 13);
  return g_or(s, GB_Z) && put_byte(s, OP_I64_EQZ) && g_if(s) && g_zero(s, ox) && g_zero(s, oy) &&
         put_byte(s, OP_ELSE) && g_copy(s, G_AT(GM_R1, 0), GB_ZI) && lget(s, GM_MD) && put_byte(s, OP_I32_WRAP_I64) &&
         memarg(s, OP_I64_LOAD, 5) && lset(s, GM_E) && put_byte(s, OP_BLOCK) && put_byte(s, TYPE_EMPTY) &&
         put_byte(s, OP_LOOP) && put_byte(s, TYPE_EMPTY) && lget(s, GM_E) && put_byte(s, OP_I32_WRAP_I64) &&
         memarg(s, OP_I64_LOAD, 0) && lset(s, GM_TAG) && lget(s, GM_TAG) && put_byte(s, OP_I64_EQZ) &&
         op2(s, OP_BR_IF, 1) && g_op(s, KFN_MUL, GB_ZI, GB_ZI, GB_ZI) && lget(s, GM_TAG) && i64_const(s, 2) &&
         put_byte(s, OP_I64_XOR) && put_byte(s, OP_I64_EQZ) && g_if(s) && g_op(s, KFN_MUL, GB_ZI, GB_Z, GB_ZI) &&
         put_byte(s, OP_END) && lget(s, GM_E) && put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, 1) &&
         lset(s, GM_E) && op2(s, OP_BR, 0) && put_byte(s, OP_END) && put_byte(s, OP_END) &&
         g_op(s, KFN_MUL, GB_ZI, GB_ZI, GB_ZI2) && g_op(s, KFN_MUL, GB_X, GB_ZI2, ox) &&
         g_op(s, KFN_MUL, GB_ZI2, GB_ZI, GB_AT) && g_op(s, KFN_MUL, GB_Y, GB_AT, oy) && put_byte(s, OP_END);
}

/* Kernel ptMulC (md, k, p, out): eval.c:pt_mulc. px := (word 1 of p) + 8,
   py := (word 2 of p) + 8, r1 := (word 4 of md) + 8; acc := (0, 0, 0); i
   := 256; the walk; then the Pt1 words of out (word 0 = 0, word 1 = out +
   24, word 2 = out + 96, word 3 = 0, word 12 = 0) and g_affine. */
static int part_k_pt_mul(Sink *s, const void *arg) {
  (void)arg;
  return put_uleb(s, 1) && put_uleb(s, GM_END - GM_PX) && put_byte(s, TYPE_I64) && g_flat_of(s, GM_P, 1, GM_PX) &&
         g_flat_of(s, GM_P, 2, GM_PY) && g_flat_of(s, GM_MD, 4, GM_R1) && g_zero(s, GB_X) && g_zero(s, GB_Y) &&
         g_zero(s, GB_Z) && i64_const(s, 256) && lset(s, GM_I) && g_walk(s) && g_word(s, 0, 0) && g_word(s, 1, 24) &&
         g_word(s, 2, 96) && g_word(s, 3, 0) && g_word(s, 12, 0) && g_affine(s) && put_byte(s, OP_END);
}

/* The locals of keccak_f (st, z): st addresses 25 i64 lanes (lane x + 5 y),
   z is not used; then the 25 lanes, the 5 columns, t and u. */
enum { KK_ST, KK_Z, KK_LANE, KK_C = KK_LANE + 25, KK_T = KK_C + 5, KK_U, KK_END };

/* The 24 round constants of Keccak-f[1600] (FIPS 202 sec 3.2.5). */
static const uint64_t kc_rc[24] = {
  0x0000000000000001u, 0x0000000000008082u, 0x800000000000808Au, 0x8000000080008000u, 0x000000000000808Bu,
  0x0000000080000001u, 0x8000000080008081u, 0x8000000000008009u, 0x000000000000008Au, 0x0000000000000088u,
  0x0000000080008009u, 0x000000008000000Au, 0x000000008000808Bu, 0x800000000000008Bu, 0x8000000000008089u,
  0x8000000000008003u, 0x8000000000008002u, 0x8000000000000080u, 0x000000000000800Au, 0x800000008000000Au,
  0x8000000080008081u, 0x8000000000008080u, 0x0000000080000001u, 0x8000000080008008u};

/* Local V turned left by B bits, 0 < B < 64. */
static int kc_rotl(Sink *s, uint32_t v, unsigned b) {
  return lget(s, v) && i64_const(s, b) && put_byte(s, OP_I64_SHL) && lget(s, v) && i64_const(s, 64u - b) &&
         put_byte(s, OP_I64_SHR_U) && put_byte(s, OP_I64_OR);
}

/* One round on the lane locals with round constant RC: theta, rho and pi,
   chi, iota (the loops of eval.c sc_c_keccak_f unrolled). */
static int kc_round_code(Sink *s, uint64_t rc) {
  static const unsigned rotation[24] = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
                                        27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
  static const unsigned lane[24] = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
                                    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};
  uint32_t x;
  uint32_t y;
  uint32_t step;
  int ok = 1;
  for (x = 0; x < 5u && ok; x++) {
    ok = lget(s, KK_LANE + x);
    for (y = 5u; y < 25u && ok; y += 5u) ok = lget(s, KK_LANE + y + x) && put_byte(s, OP_I64_XOR);
    ok = ok && lset(s, KK_C + x);
  }
  for (x = 0; x < 5u && ok; x++) {
    ok = lget(s, KK_C + (x + 4u) % 5u) && kc_rotl(s, KK_C + (x + 1u) % 5u, 1u) && put_byte(s, OP_I64_XOR) &&
         lset(s, KK_T);
    for (y = 0; y < 25u && ok; y += 5u)
      ok = lget(s, KK_LANE + y + x) && lget(s, KK_T) && put_byte(s, OP_I64_XOR) && lset(s, KK_LANE + y + x);
  }
  ok = ok && lget(s, KK_LANE + 1u) && lset(s, KK_T);
  for (step = 0; step < 24u && ok; step++)
    ok = lget(s, KK_LANE + lane[step]) && lset(s, KK_U) && kc_rotl(s, KK_T, rotation[step]) &&
         lset(s, KK_LANE + lane[step]) && lget(s, KK_U) && lset(s, KK_T);
  for (y = 0; y < 25u && ok; y += 5u) {
    for (x = 0; x < 5u && ok; x++) ok = lget(s, KK_LANE + y + x) && lset(s, KK_C + x);
    for (x = 0; x < 5u && ok; x++)
      ok = lget(s, KK_C + x) && lget(s, KK_C + (x + 1u) % 5u) && i64_const(s, ~(uint64_t)0) &&
           put_byte(s, OP_I64_XOR) && lget(s, KK_C + (x + 2u) % 5u) && put_byte(s, OP_I64_AND) &&
           put_byte(s, OP_I64_XOR) && lset(s, KK_LANE + y + x);
  }
  return ok && lget(s, KK_LANE) && i64_const(s, rc) && put_byte(s, OP_I64_XOR) && lset(s, KK_LANE);
}

/* keccak_f (st, z): the 24 rounds of Keccak-f[1600] on the 25 lanes at st,
   in place, all in i64 locals (no Data section). */
static int part_keccak_f(Sink *s, const void *arg) {
  uint32_t i;
  int ok = put_uleb(s, 1) && put_uleb(s, KK_END - KK_LANE) && put_byte(s, TYPE_I64);
  (void)arg;
  for (i = 0; i < 25u && ok; i++)
    ok = lget(s, KK_ST) && put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, i) && lset(s, KK_LANE + i);
  for (i = 0; i < 24u && ok; i++) ok = kc_round_code(s, kc_rc[i]);
  for (i = 0; i < 25u && ok; i++)
    ok = lget(s, KK_ST) && put_byte(s, OP_I32_WRAP_I64) && lget(s, KK_LANE + i) && memarg(s, OP_I64_STORE, i);
  return ok && put_byte(s, OP_END);
}

/* Pushes 1 (i64) when operand A < operand B (256-bit unsigned, limbs mod 2^32),
   else 0, using local TMP for the borrow chain. */
static int g_lt(Sink *s, uint32_t a, uint32_t b, uint32_t tmp) {
  uint32_t j;
  int ok = i64_const(s, 0) && lset(s, tmp);
  for (j = 0; j < 8u && ok; j++) {
    ok = g_addr(s, a) && put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, j) && mask32(s) && g_addr(s, b) &&
         put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, j) && mask32(s) && put_byte(s, OP_I64_SUB) &&
         lget(s, tmp) && i64_const(s, 63) && put_byte(s, OP_I64_SHR_U) && put_byte(s, OP_I64_SUB) && lset(s, tmp);
  }
  return ok && lget(s, tmp) && i64_const(s, 63) && put_byte(s, OP_I64_SHR_U);
}

/* The OR of (a[j] ^ b[j]) mod 2^32 over j = 0..7: 0 exactly when a == b. */
static int g_eq_diff(Sink *s, uint32_t a, uint32_t b) {
  uint32_t j;
  int ok = 1;
  for (j = 0; j < 8u && ok; j++) {
    ok = g_addr(s, a) && put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, j) && mask32(s) && g_addr(s, b) &&
         put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, j) && mask32(s) && put_byte(s, OP_I64_XOR) &&
         (j == 0u || put_byte(s, OP_I64_OR));
  }
  return ok;
}

/* The locals of fp_inv (md, x, out): flat r1, current 64-bit exponent word w,
   bit count i. Uses GB_AT as the running product so out may alias x. */
enum { FI_MD, FI_X, FI_OUT, FI_R1, FI_W, FI_I, FI_END };

static int fp_inv_word(Sink *s, uint64_t w, unsigned bits) {
  return i64_const(s, w) && lset(s, FI_W) && i64_const(s, bits) && lset(s, FI_I) && put_byte(s, OP_BLOCK) &&
         put_byte(s, TYPE_EMPTY) && put_byte(s, OP_LOOP) && put_byte(s, TYPE_EMPTY) && lget(s, FI_I) &&
         put_byte(s, OP_I64_EQZ) && op2(s, OP_BR_IF, 1) && lget(s, FI_I) && i64_const(s, 1) &&
         put_byte(s, OP_I64_SUB) && lset(s, FI_I) && g_op(s, KFN_MUL, GB_AT, GB_AT, GB_AT) && lget(s, FI_W) &&
         lget(s, FI_I) && put_byte(s, OP_I64_SHR_U) && i64_const(s, 1) && put_byte(s, OP_I64_AND) &&
         put_byte(s, OP_I32_WRAP_I64) && g_if(s) && g_op(s, KFN_MUL, GB_AT, G_AT(FI_X, 0), GB_AT) &&
         put_byte(s, OP_END) && op2(s, OP_BR, 0) && put_byte(s, OP_END) && put_byte(s, OP_END);
}

/* fp_inv (md, x, out): x^(p - 2) over BN254 Fp (254 bits, matching eval.c
   fe_inv on fpE0). r1 comes from word 4 of md. Reusable by pairingCheckC. */
static int part_fp_inv(Sink *s, const void *arg) {
  (void)arg;
  return put_uleb(s, 1) && put_uleb(s, FI_END - FI_R1) && put_byte(s, TYPE_I64) && g_flat_of(s, FI_MD, 4, FI_R1) &&
         g_copy(s, G_AT(FI_R1, 0), GB_AT) && fp_inv_word(s, UINT64_C(0x30644e72e131a029), 62u) &&
         fp_inv_word(s, UINT64_C(0xb85045b68181585d), 64u) && fp_inv_word(s, UINT64_C(0x97816a916871ca8d), 64u) &&
         fp_inv_word(s, UINT64_C(0x3c208c16d87cfd45), 64u) && g_copy(s, GB_AT, G_AT(FI_OUT, 0)) && put_byte(s, OP_END);
}

/* The locals of g1_on_curve (md, p, out): flat modM, modR1, ptX, ptY, and
   scratch borrow s. Writes 1 (valid) or 0 (invalid) to word 0 of out. */
enum { GC_MD, GC_P, GC_OUT, GC_M, GC_R1, GC_X, GC_Y, GC_S, GC_END };

/* g1_on_curve (md, p, out): eval.c:sc_c_on_curve. Checks x < p, y < p, and
   either (0, 0) or y^2 == x^3 + 3 R1 in Montgomery form. Uses blocks 3..7. */
static int part_g1_on_curve(Sink *s, const void *arg) {
  (void)arg;
  return put_uleb(s, 1) && put_uleb(s, GC_END - GC_M) && put_byte(s, TYPE_I64) && lget(s, GC_OUT) &&
         put_byte(s, OP_I32_WRAP_I64) && i64_const(s, 0) && memarg(s, OP_I64_STORE, 0) &&
         g_flat_of(s, GC_MD, 1, GC_M) && g_flat_of(s, GC_MD, 4, GC_R1) && g_flat_of(s, GC_P, 1, GC_X) &&
         g_flat_of(s, GC_P, 2, GC_Y) && g_lt(s, G_AT(GC_X, 0), G_AT(GC_M, 0), GC_S) &&
         g_lt(s, G_AT(GC_Y, 0), G_AT(GC_M, 0), GC_S) && put_byte(s, OP_I64_AND) && put_byte(s, OP_I32_WRAP_I64) &&
         g_if(s) && g_or(s, G_AT(GC_X, 0)) && g_or(s, G_AT(GC_Y, 0)) && put_byte(s, OP_I64_OR) &&
         put_byte(s, OP_I64_EQZ) && g_if(s) && lget(s, GC_OUT) && put_byte(s, OP_I32_WRAP_I64) && i64_const(s, 1) &&
         memarg(s, OP_I64_STORE, 0) && put_byte(s, OP_ELSE) &&
         g_op(s, KFN_MUL, G_AT(GC_Y, 0), G_AT(GC_Y, 0), GB_YY) &&
         g_op(s, KFN_MUL, G_AT(GC_X, 0), G_AT(GC_X, 0), GB_XX) &&
         g_op(s, KFN_MUL, GB_XX, G_AT(GC_X, 0), GB_XX) &&
         g_op(s, KFN_ADD, G_AT(GC_R1, 0), G_AT(GC_R1, 0), GB_MM) &&
         g_op(s, KFN_ADD, GB_MM, G_AT(GC_R1, 0), GB_MM) && g_op(s, KFN_ADD, GB_XX, GB_MM, GB_T) && lget(s, GC_OUT) &&
         put_byte(s, OP_I32_WRAP_I64) && g_eq_diff(s, GB_YY, GB_T) && put_byte(s, OP_I64_EQZ) &&
         put_byte(s, OP_I64_EXTEND_I32_U) && memarg(s, OP_I64_STORE, 0) && put_byte(s, OP_END) && put_byte(s, OP_END) &&
         put_byte(s, OP_END);
}

/* S9b: schnorrCheckC scratch blocks 24..46 (disjoint from G1 0..23) and
   Keccak state at blocks 48..51 (25 i64 lanes, total 3328 B < 4096 B). */
enum {
  SC_MD = 24,
  SC_P,
  SC_R1,
  SC_GY,
  SC_R,
  SC_ONE,
  SC_C,
  SC_E = SC_C + 5,
  SC_AX,
  SC_AY,
  SC_BX,
  SC_BY,
  SC_JX,
  SC_JY,
  SC_JZ,
  SC_T0,
  SC_T1,
  SC_T2,
  SC_T3,
  SC_KC = 48
};

/* The locals of schnorrCheckC (p, r, s, m, out), then flat addresses and loop
   and packing temporaries. */
enum { SK_P, SK_R, SK_S, SK_M, SK_OUT, SK_PX, SK_PY, SK_RX, SK_RY, SK_SF, SK_MF, SK_I, SK_L, SK_U, SK_END };

#define SC_FP_N0 0xe4866389u
static const uint32_t sc_fp_p[8] = {0xd87cfd47u, 0x3c208c16u, 0x6871ca8du, 0x97816a91u,
                                    0x8181585du, 0xb85045b6u, 0xe131a029u, 0x30644e72u};
static const uint32_t sc_fp_r1[8] = {0xc58f0d9du, 0xd35d438du, 0xf5c70b3du, 0x0a78eb28u,
                                     0x7879462cu, 0x666ea36fu, 0x9a07df2fu, 0x0e0a77c1u};

/* Fe helper FN with the synthetic fpMod stub at SC_MD. */
static int sc_op(Sink *s, uint32_t fn, uint32_t a, uint32_t b, uint32_t out) {
  return g_addr(s, SC_MD) && g_addr(s, a) && g_addr(s, b) && g_addr(s, out) && ps_call(s, fn);
}

/* Pushes the 32-bit byte-swap of local V (high 32 bits of result are 0). */
static int sc_bswap32(Sink *s, uint32_t v) {
  return lget(s, v) && i64_const(s, 0xFFu) && put_byte(s, OP_I64_AND) && i64_const(s, 24) && put_byte(s, OP_I64_SHL) &&
         lget(s, v) && i64_const(s, 0xFF00u) && put_byte(s, OP_I64_AND) && i64_const(s, 8) &&
         put_byte(s, OP_I64_SHL) && put_byte(s, OP_I64_OR) && lget(s, v) && i64_const(s, 8) &&
         put_byte(s, OP_I64_SHR_U) && i64_const(s, 0xFF00u) && put_byte(s, OP_I64_AND) && put_byte(s, OP_I64_OR) &&
         lget(s, v) && i64_const(s, 24) && put_byte(s, OP_I64_SHR_U) && i64_const(s, 0xFFu) &&
         put_byte(s, OP_I64_AND) && put_byte(s, OP_I64_OR);
}

/* Packs two 32-bit limbs (HI to low 32 bits, LO to high 32 bits, each byte
   swapped for big-endian byte order) of scratch block BLK into one 64-bit
   Keccak lane, then stores (DO_XOR == 0) or XOR-stores (DO_XOR != 0) into
   SC_KC word LANE. */
static int sc_kc_lane(Sink *s, uint32_t blk, uint32_t hi, uint32_t lo, uint32_t lane, int do_xor) {
  return g_addr(s, SC_KC) && put_byte(s, OP_I32_WRAP_I64) &&
         (!do_xor || (g_addr(s, SC_KC) && put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, lane))) &&
         g_addr(s, blk) && put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, hi) && lset(s, SK_L) &&
         sc_bswap32(s, SK_L) && g_addr(s, blk) && put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, lo) &&
         lset(s, SK_L) && sc_bswap32(s, SK_L) && i64_const(s, 32) && put_byte(s, OP_I64_SHL) &&
         put_byte(s, OP_I64_OR) && (!do_xor || put_byte(s, OP_I64_XOR)) && memarg(s, OP_I64_STORE, lane);
}

/* XORs constant VAL into SC_KC word LANE. */
static int sc_kc_xor(Sink *s, uint32_t lane, uint64_t val) {
  return g_addr(s, SC_KC) && put_byte(s, OP_I32_WRAP_I64) && g_addr(s, SC_KC) && put_byte(s, OP_I32_WRAP_I64) &&
         memarg(s, OP_I64_LOAD, lane) && i64_const(s, val) && put_byte(s, OP_I64_XOR) &&
         memarg(s, OP_I64_STORE, lane);
}

/* eval.c:sc_c_challenge on SC_C[0..4] mod SC_R into SC_E: 2-block padded
   Keccak-256 (0x01 at byte 160, 0x80 at byte 271), then 5x conditional sub. */
static int sc_challenge(Sink *s) {
  uint32_t i;
  uint32_t j;
  int ok = 1;
  for (i = 0; i < 4u && ok; i++)
    for (j = 0; j < 4u && ok; j++) ok = sc_kc_lane(s, SC_C + i, 7u - 2u * j, 6u - 2u * j, 4u * i + j, 0);
  ok = ok && sc_kc_lane(s, SC_C + 4u, 7u, 6u, 16u, 0);
  for (i = 17u; i < 25u && ok; i++)
    ok = g_addr(s, SC_KC) && put_byte(s, OP_I32_WRAP_I64) && i64_const(s, 0) && memarg(s, OP_I64_STORE, i);
  ok = ok && g_addr(s, SC_KC) && i64_const(s, 0) && ps_call(s, KFN_KECCAK_F);
  ok = ok && sc_kc_lane(s, SC_C + 4u, 5u, 4u, 0u, 1) && sc_kc_lane(s, SC_C + 4u, 3u, 2u, 1u, 1) &&
       sc_kc_lane(s, SC_C + 4u, 1u, 0u, 2u, 1) && sc_kc_xor(s, 3u, 1u) &&
       sc_kc_xor(s, 16u, UINT64_C(0x8000000000000000)) && g_addr(s, SC_KC) && i64_const(s, 0) &&
       ps_call(s, KFN_KECCAK_F);
  for (i = 0; i < 4u && ok; i++) {
    ok = g_addr(s, SC_KC) && put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, i) && lset(s, SK_U) &&
         g_addr(s, SC_E) && put_byte(s, OP_I32_WRAP_I64) && sc_bswap32(s, SK_U) &&
         memarg(s, OP_I64_STORE, 7u - 2u * i) && lget(s, SK_U) && i64_const(s, 32) && put_byte(s, OP_I64_SHR_U) &&
         lset(s, SK_U) && g_addr(s, SC_E) && put_byte(s, OP_I32_WRAP_I64) && sc_bswap32(s, SK_U) &&
         memarg(s, OP_I64_STORE, 6u - 2u * i);
  }
  ok = ok && i64_const(s, 5) && lset(s, SK_I) && put_byte(s, OP_BLOCK) && put_byte(s, TYPE_EMPTY) &&
       put_byte(s, OP_LOOP) && put_byte(s, TYPE_EMPTY) && lget(s, SK_I) && put_byte(s, OP_I64_EQZ) &&
       op2(s, OP_BR_IF, 1) && lget(s, SK_I) && i64_const(s, 1) && put_byte(s, OP_I64_SUB) && lset(s, SK_I) &&
       g_lt(s, SC_E, SC_R, SK_L) && put_byte(s, OP_I64_EQZ) && g_if(s) && i64_const(s, 0) && lset(s, SK_L);
  for (j = 0; j < 8u && ok; j++) {
    ok = g_addr(s, SC_E) && put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, j) && mask32(s) &&
         g_addr(s, SC_R) && put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, j) && mask32(s) &&
         put_byte(s, OP_I64_SUB) && lget(s, SK_L) && i64_const(s, 63) && put_byte(s, OP_I64_SHR_U) &&
         put_byte(s, OP_I64_SUB) && lset(s, SK_L) && g_addr(s, SC_E) && put_byte(s, OP_I32_WRAP_I64) && lget(s, SK_L) &&
         mask32(s) && memarg(s, OP_I64_STORE, j);
  }
  return ok && put_byte(s, OP_END) && op2(s, OP_BR, 0) && put_byte(s, OP_END) && put_byte(s, OP_END);
}

/* eval.c:sc_c_mul: (OUT_X, OUT_Y) = K_FLAT * (PX, PY) affine via g1_dbl,
   g1_madd, and fp_inv on SC_MD. Uses GB_* blocks 0..23. */
static int sc_mul(Sink *s, uint32_t k_flat, uint32_t px, uint32_t py, uint32_t out_x, uint32_t out_y) {
  return g_zero(s, GB_X) && g_zero(s, GB_Y) && g_zero(s, GB_Z) && i64_const(s, 256) && lset(s, SK_I) &&
         put_byte(s, OP_BLOCK) && put_byte(s, TYPE_EMPTY) && put_byte(s, OP_LOOP) && put_byte(s, TYPE_EMPTY) &&
         lget(s, SK_I) && put_byte(s, OP_I64_EQZ) && op2(s, OP_BR_IF, 1) && lget(s, SK_I) && i64_const(s, 1) &&
         put_byte(s, OP_I64_SUB) && lset(s, SK_I) && g_addr(s, SC_MD) && g_addr(s, GB_X) && g_addr(s, GB_X) &&
         ps_call(s, KFN_G1_DBL) && g_addr(s, k_flat) && lget(s, SK_I) && i64_const(s, 5) &&
         put_byte(s, OP_I64_SHR_U) && i64_const(s, 3) && put_byte(s, OP_I64_SHL) && put_byte(s, OP_I64_ADD) &&
         put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, 0) && mask32(s) && lget(s, SK_I) && i64_const(s, 31) &&
         put_byte(s, OP_I64_AND) && put_byte(s, OP_I64_SHR_U) && i64_const(s, 1) && put_byte(s, OP_I64_AND) &&
         put_byte(s, OP_I32_WRAP_I64) && g_if(s) && g_addr(s, SC_MD) && g_addr(s, GB_X) && g_addr(s, px) &&
         g_addr(s, py) && g_addr(s, GB_X) && ps_call(s, KFN_G1_MADD) && put_byte(s, OP_END) && op2(s, OP_BR, 0) &&
         put_byte(s, OP_END) && put_byte(s, OP_END) && g_or(s, GB_Z) && put_byte(s, OP_I64_EQZ) && g_if(s) &&
         g_zero(s, out_x) && g_zero(s, out_y) && put_byte(s, OP_ELSE) && g_addr(s, SC_MD) && g_addr(s, GB_Z) &&
         g_addr(s, GB_ZI) && ps_call(s, KFN_FP_INV) && sc_op(s, KFN_MUL, GB_ZI, GB_ZI, GB_ZI2) &&
         sc_op(s, KFN_MUL, GB_X, GB_ZI2, out_x) && sc_op(s, KFN_MUL, GB_ZI2, GB_ZI, GB_AT) &&
         sc_op(s, KFN_MUL, GB_Y, GB_AT, out_y) && put_byte(s, OP_END);
}

/* eval.c:sc_c_jac_eq on (SC_AX, SC_AY) and (SC_JX, SC_JY, SC_JZ), writing
   the 0/1 tag into word 0 of SK_OUT. */
static int sc_jac_eq(Sink *s) {
  return g_or(s, SC_AX) && g_or(s, SC_AY) && put_byte(s, OP_I64_OR) && put_byte(s, OP_I64_EQZ) &&
         put_byte(s, OP_I64_EXTEND_I32_U) && lset(s, SK_L) && g_or(s, SC_JZ) && put_byte(s, OP_I64_EQZ) && g_if(s) &&
         lget(s, SK_OUT) && put_byte(s, OP_I32_WRAP_I64) && lget(s, SK_L) && memarg(s, OP_I64_STORE, 0) &&
         put_byte(s, OP_ELSE) && sc_op(s, KFN_MUL, SC_JZ, SC_JZ, SC_T0) && sc_op(s, KFN_MUL, SC_AX, SC_T0, SC_T1) &&
         sc_op(s, KFN_MUL, SC_JZ, SC_T0, SC_T2) && sc_op(s, KFN_MUL, SC_AY, SC_T2, SC_T3) && lget(s, SK_OUT) &&
         put_byte(s, OP_I32_WRAP_I64) && lget(s, SK_L) && put_byte(s, OP_I64_EQZ) &&
         put_byte(s, OP_I64_EXTEND_I32_U) && g_eq_diff(s, SC_JX, SC_T1) && put_byte(s, OP_I64_EQZ) &&
         put_byte(s, OP_I64_EXTEND_I32_U) && put_byte(s, OP_I64_AND) && g_eq_diff(s, SC_JY, SC_T3) &&
         put_byte(s, OP_I64_EQZ) && put_byte(s, OP_I64_EXTEND_I32_U) && put_byte(s, OP_I64_AND) &&
         memarg(s, OP_I64_STORE, 0) && put_byte(s, OP_END);
}

/* Kernel schnorrCheckC (p, r, s, m, out): eval.c:schnorr_checkc. Writes
   [tag, 0] (0 = inl unit, 1 = inr unit) to out. */
static int part_k_schnorr_check(Sink *s, const void *arg) {
  static const uint32_t one[8] = {1u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
  (void)arg;
  return put_uleb(s, 1) && put_uleb(s, SK_END - SK_PX) && put_byte(s, TYPE_I64) && lget(s, SK_OUT) &&
         put_byte(s, OP_I32_WRAP_I64) && i64_const(s, 0) && memarg(s, OP_I64_STORE, 0) && lget(s, SK_OUT) &&
         put_byte(s, OP_I32_WRAP_I64) && i64_const(s, 0) && memarg(s, OP_I64_STORE, 1) && g_addr(s, SC_MD) &&
         put_byte(s, OP_I32_WRAP_I64) && i64_const(s, 0) && memarg(s, OP_I64_STORE, 0) && g_addr(s, SC_MD) &&
         put_byte(s, OP_I32_WRAP_I64) && i64_const(s, s->scratch + 64u * (uint64_t)SC_P - 8u) &&
         memarg(s, OP_I64_STORE, 1) && g_addr(s, SC_MD) && put_byte(s, OP_I32_WRAP_I64) && i64_const(s, SC_FP_N0) &&
         memarg(s, OP_I64_STORE, 2) && g_addr(s, SC_MD) && put_byte(s, OP_I32_WRAP_I64) && i64_const(s, 0) &&
         memarg(s, OP_I64_STORE, 3) && g_addr(s, SC_MD) && put_byte(s, OP_I32_WRAP_I64) &&
         i64_const(s, s->scratch + 64u * (uint64_t)SC_R1 - 8u) && memarg(s, OP_I64_STORE, 4) && g_addr(s, SC_MD) &&
         put_byte(s, OP_I32_WRAP_I64) && i64_const(s, 0) && memarg(s, OP_I64_STORE, 5) && ps_put_fe(s, SC_P, sc_fp_p) &&
         ps_put_fe(s, SC_R1, sc_fp_r1) && ps_put_fe(s, SC_R, ps_c_r) && ps_put_fe(s, SC_ONE, one) &&
         g_flat_of(s, SK_P, 1, SK_PX) && g_flat_of(s, SK_P, 2, SK_PY) && g_flat_of(s, SK_R, 1, SK_RX) &&
         g_flat_of(s, SK_R, 2, SK_RY) && flat(s, SK_S) && lset(s, SK_SF) && flat(s, SK_M) && lset(s, SK_MF) &&
         g_addr(s, SC_MD) && lget(s, SK_P) && g_addr(s, SC_T0) && ps_call(s, KFN_G1_ON_CURVE) && g_addr(s, SC_T0) &&
         put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, 0) && lset(s, SK_L) && g_or(s, G_AT(SK_PX, 0)) &&
         g_or(s, G_AT(SK_PY, 0)) && put_byte(s, OP_I64_OR) && put_byte(s, OP_I64_EQZ) &&
         put_byte(s, OP_I64_EXTEND_I32_U) && put_byte(s, OP_I64_EQZ) && put_byte(s, OP_I64_EXTEND_I32_U) &&
         lget(s, SK_L) && put_byte(s, OP_I64_AND) && lset(s, SK_L) && g_addr(s, SC_MD) && lget(s, SK_R) &&
         g_addr(s, SC_T0) && ps_call(s, KFN_G1_ON_CURVE) && g_addr(s, SC_T0) && put_byte(s, OP_I32_WRAP_I64) &&
         memarg(s, OP_I64_LOAD, 0) && lget(s, SK_L) && put_byte(s, OP_I64_AND) && lset(s, SK_L) &&
         g_lt(s, G_AT(SK_SF, 0), SC_R, SK_U) && lget(s, SK_L) && put_byte(s, OP_I64_AND) && lset(s, SK_L) &&
         lget(s, SK_L) && put_byte(s, OP_I32_WRAP_I64) && g_if(s) &&
         sc_op(s, KFN_MUL, G_AT(SK_RX, 0), SC_ONE, SC_C) && sc_op(s, KFN_MUL, G_AT(SK_RY, 0), SC_ONE, SC_C + 1u) &&
         sc_op(s, KFN_MUL, G_AT(SK_PX, 0), SC_ONE, SC_C + 2u) &&
         sc_op(s, KFN_MUL, G_AT(SK_PY, 0), SC_ONE, SC_C + 3u) && g_copy(s, G_AT(SK_MF, 0), SC_C + 4u) &&
         sc_challenge(s) && sc_op(s, KFN_ADD, SC_R1, SC_R1, SC_GY) &&
         sc_mul(s, G_AT(SK_SF, 0), SC_R1, SC_GY, SC_AX, SC_AY) &&
         sc_mul(s, SC_E, G_AT(SK_PX, 0), G_AT(SK_PY, 0), SC_BX, SC_BY) && g_zero(s, SC_JX) && g_zero(s, SC_JY) &&
         g_zero(s, SC_JZ) && g_addr(s, SC_MD) && g_addr(s, SC_JX) && g_addr(s, G_AT(SK_RX, 0)) &&
         g_addr(s, G_AT(SK_RY, 0)) && g_addr(s, SC_JX) && ps_call(s, KFN_G1_MADD) && g_addr(s, SC_MD) &&
         g_addr(s, SC_JX) && g_addr(s, SC_BX) && g_addr(s, SC_BY) && g_addr(s, SC_JX) && ps_call(s, KFN_G1_MADD) &&
         sc_jac_eq(s) && put_byte(s, OP_END) && put_byte(s, OP_END);
}

/* S9b: the pairingCheckC scratch blocks (64 KiB, 1024 blocks). Blocks 0..23
   are the G1 blocks (g1_on_curve, and fp_inv at GB_AT); blocks 24..49 hold
   the BN254 constants (the synthetic fpMod stub, p, R1, zero, the twist b
   and the 5 Frobenius constants); from block 50 each level has its own
   temporaries. An Fp2 is 2 blocks, an Fp6 6 and an Fp12 12. */
enum {
  PC_MD = 24,
  PC_P,
  PC_R1,
  PC_ZERO,
  PC_TWB,
  PC_FROB = PC_TWB + 2,
  PC_F2_P = 50,
  PC_F2_T = PC_F2_P + 4,
  PC_F2_U = PC_F2_T + 2,
  PC_F2_D,
  PC_F2_N0,
  PC_F2_N1,
  PC_F6_U = 64,
  PC_F6_V = PC_F6_U + 2,
  PC_F6_W = PC_F6_V + 2,
  PC_F6_T = PC_F6_W + 2,
  PC_F6_TT = PC_F6_T + 6,
  PC_F12_U = PC_F6_TT + 6,
  PC_F12_V = PC_F12_U + 6,
  PC_F12_T = PC_F12_V + 6,
  PC_POW_T = PC_F12_T + 12,
  PC_G2D_X2 = PC_POW_T + 12,
  PC_G2D_M = PC_G2D_X2 + 2,
  PC_G2D_Y2 = PC_G2D_M + 2,
  PC_G2D_S = PC_G2D_Y2 + 2,
  PC_G2D_U = PC_G2D_S + 2,
  PC_G2D_Y8 = PC_G2D_U + 2,
  PC_G2D_O = PC_G2D_Y8 + 2,
  PC_G2A_Z2 = PC_G2D_O + 6,
  PC_G2A_Z3 = PC_G2A_Z2 + 2,
  PC_G2A_H = PC_G2A_Z3 + 2,
  PC_G2A_R = PC_G2A_H + 2,
  PC_G2A_H2 = PC_G2A_R + 2,
  PC_G2A_H3 = PC_G2A_H2 + 2,
  PC_G2A_XH2 = PC_G2A_H3 + 2,
  PC_G2A_U = PC_G2A_XH2 + 2,
  PC_G2A_V = PC_G2A_U + 2,
  PC_G2A_O = PC_G2A_V + 2,
  PC_G2P_C = PC_G2A_O + 6,
  PC_G2P_T = PC_G2P_C + 2,
  PC_G2F_ZI = PC_G2P_T + 4,
  PC_G2F_ZI2 = PC_G2F_ZI + 2,
  PC_G2F_ZI3 = PC_G2F_ZI2 + 2,
  PC_G2F_O = PC_G2F_ZI3 + 2,
  PC_G2AD_J = PC_G2F_O + 4,
  PC_G2V_L = PC_G2AD_J + 6,
  PC_G2V_X2 = PC_G2V_L + 2,
  PC_G2V_J = PC_G2V_X2 + 2,
  PC_G2V_A = PC_G2V_J + 6,
  PC_G2V_B = PC_G2V_A + 4,
  PC_G2V_A1 = PC_G2V_B + 4,
  PC_G2V_C = PC_G2V_A1 + 4,
  PC_G2V_D = PC_G2V_C + 4,
  PC_G2V_E = PC_G2V_D + 4,
  PC_MLD_A = PC_G2V_E + 4,
  PC_MLD_L = PC_MLD_A + 12,
  PC_MLD_X2 = PC_MLD_L + 12,
  PC_MLD_M = PC_MLD_X2 + 2,
  PC_MLD_Y2 = PC_MLD_M + 2,
  PC_MLD_Z2 = PC_MLD_Y2 + 2,
  PC_MLD_U = PC_MLD_Z2 + 2,
  PC_MLA_L = PC_MLD_U + 2,
  PC_MLA_T2 = PC_MLA_L + 12,
  PC_MLA_Z2 = PC_MLA_T2 + 6,
  PC_MLA_Z3 = PC_MLA_Z2 + 2,
  PC_MLA_RR = PC_MLA_Z3 + 2,
  PC_MLA_U = PC_MLA_RR + 2,
  PC_MIL_F = PC_MLA_U + 2,
  PC_MIL_T = PC_MIL_F + 12,
  PC_MIL_Q1 = PC_MIL_T + 6,
  PC_MIL_Q2 = PC_MIL_Q1 + 4,
  PC_FE_M = PC_MIL_Q2 + 4,
  PC_FE_FX = PC_FE_M + 12,
  PC_FE_FX2 = PC_FE_FX + 12,
  PC_FE_FX3 = PC_FE_FX2 + 12,
  PC_FE_MP = PC_FE_FX3 + 12,
  PC_FE_MP2 = PC_FE_MP + 12,
  PC_FE_Y0 = PC_FE_MP2 + 12,
  PC_FE_Y5 = PC_FE_Y0 + 12,
  PC_FE_T0 = PC_FE_Y5 + 12,
  PC_FE_T1 = PC_FE_T0 + 12,
  PC_FE_A = PC_FE_T1 + 12,
  PC_FE_B = PC_FE_A + 12,
  PC_RUN_ACC = PC_FE_B + 12,
  PC_RUN_M = PC_RUN_ACC + 12,
  PC_RUN_P = PC_RUN_M + 12,
  PC_RUN_Q = PC_RUN_P + 2,
  PC_RUN_FLG = PC_RUN_Q + 4,
  PC_END = PC_RUN_FLG + 1
};

/* Fe K (64 B each) of the aggregate operand O: scratch block O + K, or the
   address in a local plus 64 K. */
static uint32_t pc_at(uint32_t o, uint32_t k) {
  return o < G_PARAM ? o + k : o + 8u * k;
}

/* The kernel helper FN (md, A, OUT); md is local 0. */
static int pc_op1(Sink *s, uint32_t fn, uint32_t a, uint32_t out) {
  return lget(s, 0) && g_addr(s, a) && g_addr(s, out) && ps_call(s, fn);
}

/* Fp2 R := A op B per Fe (FN is KFN_ADD or KFN_SUB); R can be A or B. */
static int pc_f2_lin(Sink *s, uint32_t fn, uint32_t a, uint32_t b, uint32_t r) {
  return g_op(s, fn, pc_at(a, 0), pc_at(b, 0), pc_at(r, 0)) && g_op(s, fn, pc_at(a, 1), pc_at(b, 1), pc_at(r, 1));
}

/* The N Fe values at aggregate OUT := the N Fe values at aggregate IN. */
static int pc_copy(Sink *s, uint32_t in, uint32_t out, uint32_t n) {
  uint32_t k;
  int ok = 1;
  for (k = 0; k < n && ok; k++) ok = g_copy(s, pc_at(in, k), pc_at(out, k));
  return ok;
}

/* PC_F2_N1 := 9 X (eval.c:pc_fe_nine: 3 doubles, then one add). */
static int pc_nine(Sink *s, uint32_t x) {
  return g_op(s, KFN_ADD, x, x, PC_F2_N0) && g_op(s, KFN_ADD, PC_F2_N0, PC_F2_N0, PC_F2_N1) &&
         g_op(s, KFN_ADD, PC_F2_N1, PC_F2_N1, PC_F2_N0) && g_op(s, KFN_ADD, PC_F2_N0, x, PC_F2_N1);
}

/* f2_mul (md, a, b, out): eval.c:pc_f2_mul; out can be a or b. */
static int part_f2_mul(Sink *s, const void *arg) {
  const uint32_t a = G_AT(1, 0);
  const uint32_t b = G_AT(2, 0);
  (void)arg;
  return put_uleb(s, 0) && g_op(s, KFN_MUL, pc_at(a, 0), pc_at(b, 0), PC_F2_P) &&
         g_op(s, KFN_MUL, pc_at(a, 1), pc_at(b, 1), PC_F2_P + 1u) &&
         g_op(s, KFN_SUB, PC_F2_P, PC_F2_P + 1u, PC_F2_T) &&
         g_op(s, KFN_MUL, pc_at(a, 0), pc_at(b, 1), PC_F2_P + 2u) &&
         g_op(s, KFN_MUL, pc_at(a, 1), pc_at(b, 0), PC_F2_P + 3u) &&
         g_op(s, KFN_ADD, PC_F2_P + 2u, PC_F2_P + 3u, PC_F2_T + 1u) && pc_copy(s, PC_F2_T, G_AT(3, 0), 2u) &&
         put_byte(s, OP_END);
}

/* f2_xi (md, a, out): eval.c:pc_f2_mul_xi, (9 + u) a; out can be a. */
static int part_f2_xi(Sink *s, const void *arg) {
  const uint32_t a = G_AT(1, 0);
  (void)arg;
  return put_uleb(s, 0) && pc_nine(s, pc_at(a, 0)) && g_op(s, KFN_SUB, PC_F2_N1, pc_at(a, 1), PC_F2_T) &&
         pc_nine(s, pc_at(a, 1)) && g_op(s, KFN_ADD, pc_at(a, 0), PC_F2_N1, PC_F2_T + 1u) &&
         pc_copy(s, PC_F2_T, G_AT(2, 0), 2u) && put_byte(s, OP_END);
}

/* f2_inv (md, a, out): eval.c:pc_f2_inv, the conjugate of a times the
   inverse (fp_inv) of a0^2 + a1^2; out can be a. */
static int part_f2_inv(Sink *s, const void *arg) {
  const uint32_t a = G_AT(1, 0);
  (void)arg;
  return put_uleb(s, 0) && g_op(s, KFN_MUL, pc_at(a, 0), pc_at(a, 0), PC_F2_P) &&
         g_op(s, KFN_MUL, pc_at(a, 1), pc_at(a, 1), PC_F2_P + 1u) &&
         g_op(s, KFN_ADD, PC_F2_P, PC_F2_P + 1u, PC_F2_D) && pc_op1(s, KFN_FP_INV, PC_F2_D, PC_F2_D) &&
         g_op(s, KFN_MUL, pc_at(a, 0), PC_F2_D, PC_F2_T) && g_op(s, KFN_MUL, pc_at(a, 1), PC_F2_D, PC_F2_U) &&
         g_op(s, KFN_SUB, PC_ZERO, PC_F2_U, PC_F2_T + 1u) && pc_copy(s, PC_F2_T, G_AT(2, 0), 2u) &&
         put_byte(s, OP_END);
}

/* f6_mul (md, a, b, out): eval.c:pc_f6_mul; out can be a or b. */
static int part_f6_mul(Sink *s, const void *arg) {
  const uint32_t a = G_AT(1, 0);
  const uint32_t b = G_AT(2, 0);
  const uint32_t u = PC_F6_U;
  const uint32_t v = PC_F6_V;
  const uint32_t w = PC_F6_W;
  const uint32_t t = PC_F6_T;
  (void)arg;
  return put_uleb(s, 0) && g_op(s, KFN_F2_MUL, pc_at(a, 0), pc_at(b, 0), u) &&
         g_op(s, KFN_F2_MUL, pc_at(a, 2), pc_at(b, 4), v) && g_op(s, KFN_F2_MUL, pc_at(a, 4), pc_at(b, 2), w) &&
         pc_f2_lin(s, KFN_ADD, v, w, v) && pc_op1(s, KFN_F2_XI, v, v) && pc_f2_lin(s, KFN_ADD, u, v, t) &&
         g_op(s, KFN_F2_MUL, pc_at(a, 4), pc_at(b, 4), u) && pc_op1(s, KFN_F2_XI, u, u) &&
         g_op(s, KFN_F2_MUL, pc_at(a, 0), pc_at(b, 2), v) && pc_f2_lin(s, KFN_ADD, u, v, u) &&
         g_op(s, KFN_F2_MUL, pc_at(a, 2), pc_at(b, 0), v) && pc_f2_lin(s, KFN_ADD, u, v, t + 2u) &&
         g_op(s, KFN_F2_MUL, pc_at(a, 0), pc_at(b, 4), u) && g_op(s, KFN_F2_MUL, pc_at(a, 2), pc_at(b, 2), v) &&
         pc_f2_lin(s, KFN_ADD, u, v, u) && g_op(s, KFN_F2_MUL, pc_at(a, 4), pc_at(b, 0), v) &&
         pc_f2_lin(s, KFN_ADD, u, v, t + 4u) && pc_copy(s, t, G_AT(3, 0), 6u) && put_byte(s, OP_END);
}

/* f6_mul_v (md, a, out): eval.c:pc_f6_mul_v, (xi a2, a0, a1); out can be a. */
static int part_f6_mul_v(Sink *s, const void *arg) {
  const uint32_t a = G_AT(1, 0);
  (void)arg;
  return put_uleb(s, 0) && pc_op1(s, KFN_F2_XI, pc_at(a, 4), PC_F6_T) && pc_copy(s, a, PC_F6_T + 2u, 4u) &&
         pc_copy(s, PC_F6_T, G_AT(2, 0), 6u) && put_byte(s, OP_END);
}

/* f6_inv (md, a, out): eval.c:pc_f6_inv with pc_f6_inv_by and
   pc_f6_inv_scale; out can be a. */
static int part_f6_inv(Sink *s, const void *arg) {
  const uint32_t a = G_AT(1, 0);
  const uint32_t t0 = PC_F6_TT;
  const uint32_t t1 = PC_F6_TT + 2u;
  const uint32_t t2 = PC_F6_TT + 4u;
  const uint32_t u = PC_F6_U;
  const uint32_t v = PC_F6_V;
  (void)arg;
  return put_uleb(s, 0) && g_op(s, KFN_F2_MUL, pc_at(a, 0), pc_at(a, 0), t0) &&
         g_op(s, KFN_F2_MUL, pc_at(a, 2), pc_at(a, 4), u) && pc_op1(s, KFN_F2_XI, u, u) &&
         pc_f2_lin(s, KFN_SUB, t0, u, t0) && g_op(s, KFN_F2_MUL, pc_at(a, 4), pc_at(a, 4), t1) &&
         pc_op1(s, KFN_F2_XI, t1, t1) && g_op(s, KFN_F2_MUL, pc_at(a, 0), pc_at(a, 2), u) &&
         pc_f2_lin(s, KFN_SUB, t1, u, t1) && g_op(s, KFN_F2_MUL, pc_at(a, 2), pc_at(a, 2), t2) &&
         g_op(s, KFN_F2_MUL, pc_at(a, 0), pc_at(a, 4), u) && pc_f2_lin(s, KFN_SUB, t2, u, t2) &&
         g_op(s, KFN_F2_MUL, pc_at(a, 4), t1, u) && g_op(s, KFN_F2_MUL, pc_at(a, 2), t2, v) &&
         pc_f2_lin(s, KFN_ADD, u, v, u) && pc_op1(s, KFN_F2_XI, u, u) &&
         g_op(s, KFN_F2_MUL, pc_at(a, 0), t0, v) && pc_f2_lin(s, KFN_ADD, u, v, u) &&
         pc_op1(s, KFN_F2_INV, u, u) && g_op(s, KFN_F2_MUL, t0, u, PC_F6_T) &&
         g_op(s, KFN_F2_MUL, t1, u, PC_F6_T + 2u) && g_op(s, KFN_F2_MUL, t2, u, PC_F6_T + 4u) &&
         pc_copy(s, PC_F6_T, G_AT(2, 0), 6u) && put_byte(s, OP_END);
}

/* Fp6 R := A op B per Fe (FN is KFN_ADD or KFN_SUB); R can be A or B. */
static int pc_f6_lin(Sink *s, uint32_t fn, uint32_t a, uint32_t b, uint32_t r) {
  uint32_t k;
  int ok = 1;
  for (k = 0; k < 6u && ok; k++) ok = g_op(s, fn, pc_at(a, k), pc_at(b, k), pc_at(r, k));
  return ok;
}

static int pc_f2_zero(Sink *s, uint32_t o) {
  return g_zero(s, pc_at(o, 0)) && g_zero(s, pc_at(o, 1));
}

static int pc_f2_one(Sink *s, uint32_t o) {
  return g_copy(s, PC_R1, pc_at(o, 0)) && g_zero(s, pc_at(o, 1));
}

static int pc_f2_neg(Sink *s, uint32_t a, uint32_t r) {
  return g_op(s, KFN_SUB, PC_ZERO, pc_at(a, 0), pc_at(r, 0)) &&
         g_op(s, KFN_SUB, PC_ZERO, pc_at(a, 1), pc_at(r, 1));
}

static int pc_f2_conj(Sink *s, uint32_t a, uint32_t r) {
  return g_copy(s, pc_at(a, 0), pc_at(r, 0)) && g_op(s, KFN_SUB, PC_ZERO, pc_at(a, 1), pc_at(r, 1));
}

static int pc_f2_mul_fe(Sink *s, uint32_t a, uint32_t k, uint32_t r) {
  return g_op(s, KFN_MUL, pc_at(a, 0), k, pc_at(r, 0)) && g_op(s, KFN_MUL, pc_at(a, 1), k, pc_at(r, 1));
}

static int pc_f2_or(Sink *s, uint32_t o) {
  return g_or(s, pc_at(o, 0)) && g_or(s, pc_at(o, 1)) && put_byte(s, OP_I64_OR);
}

static int pc_p2_or(Sink *s, uint32_t o) {
  return pc_f2_or(s, o) && pc_f2_or(s, pc_at(o, 2)) && put_byte(s, OP_I64_OR);
}

static int pc_f2_eq_diff(Sink *s, uint32_t a, uint32_t b) {
  return g_eq_diff(s, pc_at(a, 0), pc_at(b, 0)) && g_eq_diff(s, pc_at(a, 1), pc_at(b, 1)) && put_byte(s, OP_I64_OR);
}

static int pc_p2_eq_diff(Sink *s, uint32_t a, uint32_t b) {
  return pc_f2_eq_diff(s, a, b) && pc_f2_eq_diff(s, pc_at(a, 2), pc_at(b, 2)) && put_byte(s, OP_I64_OR);
}

static int pc_f12_one(Sink *s, uint32_t o) {
  uint32_t k;
  int ok = g_copy(s, PC_R1, pc_at(o, 0));
  for (k = 1u; k < 12u && ok; k++) ok = g_zero(s, pc_at(o, k));
  return ok;
}

static int pc_j2_inf(Sink *s, uint32_t o) {
  return pc_f2_one(s, o) && pc_f2_one(s, pc_at(o, 2)) && pc_f2_zero(s, pc_at(o, 4));
}

static uint64_t pc_bits64(const uint8_t *e, uint32_t n) {
  uint64_t v = 0;
  uint32_t i;
  for (i = 0; i < n; i++) v = (v << 1) | (uint64_t)(e[i] != 0u);
  return v;
}

/* f12_mul (md, a, b, out): eval.c:pc_f12_mul; out can be a or b. */
static int part_f12_mul(Sink *s, const void *arg) {
  const uint32_t a = G_AT(1, 0);
  const uint32_t b = G_AT(2, 0);
  const uint32_t u = PC_F12_U;
  const uint32_t v = PC_F12_V;
  const uint32_t t = PC_F12_T;
  (void)arg;
  return put_uleb(s, 0) && g_op(s, KFN_F6_MUL, pc_at(a, 0), pc_at(b, 0), u) &&
         g_op(s, KFN_F6_MUL, pc_at(a, 6), pc_at(b, 6), v) && pc_op1(s, KFN_F6_MUL_V, v, v) &&
         pc_f6_lin(s, KFN_ADD, u, v, t) && g_op(s, KFN_F6_MUL, pc_at(a, 0), pc_at(b, 6), u) &&
         g_op(s, KFN_F6_MUL, pc_at(a, 6), pc_at(b, 0), v) && pc_f6_lin(s, KFN_ADD, u, v, t + 6u) &&
         pc_copy(s, t, G_AT(3, 0), 12u) && put_byte(s, OP_END);
}

/* f12_conj (md, a, out): eval.c:pc_f12_conj; out can be a. */
static int part_f12_conj(Sink *s, const void *arg) {
  const uint32_t a = G_AT(1, 0);
  const uint32_t out = G_AT(2, 0);
  uint32_t k;
  int ok = put_uleb(s, 0) && pc_copy(s, a, out, 6u);
  (void)arg;
  for (k = 6u; k < 12u && ok; k++) ok = g_op(s, KFN_SUB, PC_ZERO, pc_at(a, k), pc_at(out, k));
  return ok && put_byte(s, OP_END);
}

/* f12_inv (md, a, out): eval.c:pc_f12_inv and pc_f12_inv_by; out can be a. */
static int part_f12_inv(Sink *s, const void *arg) {
  const uint32_t a = G_AT(1, 0);
  const uint32_t u = PC_F12_U;
  const uint32_t v = PC_F12_V;
  const uint32_t t = PC_F12_T;
  uint32_t k;
  int ok = put_uleb(s, 0) && g_op(s, KFN_F6_MUL, pc_at(a, 0), pc_at(a, 0), u) &&
           g_op(s, KFN_F6_MUL, pc_at(a, 6), pc_at(a, 6), v) && pc_op1(s, KFN_F6_MUL_V, v, v) &&
           pc_f6_lin(s, KFN_SUB, u, v, u) && pc_op1(s, KFN_F6_INV, u, u) &&
           g_op(s, KFN_F6_MUL, pc_at(a, 0), u, t) && g_op(s, KFN_F6_MUL, pc_at(a, 6), u, v);
  (void)arg;
  for (k = 0; k < 6u && ok; k++) ok = g_op(s, KFN_SUB, PC_ZERO, v + k, t + 6u + k);
  return ok && pc_copy(s, t, G_AT(2, 0), 12u) && put_byte(s, OP_END);
}

/* f12_frob (md, a, out): eval.c:pc_f12_frob; out can be a. */
static int part_f12_frob(Sink *s, const void *arg) {
  static const uint32_t fg[5] = {2u, 6u, 0u, 4u, 8u};
  const uint32_t a = G_AT(1, 0);
  const uint32_t t = PC_F12_T;
  uint32_t i;
  int ok = put_uleb(s, 0) && pc_f2_conj(s, pc_at(a, 0), t);
  (void)arg;
  for (i = 0; i < 5u && ok; i++) {
    uint32_t k = 2u * (i + 1u);
    ok = pc_f2_conj(s, pc_at(a, k), t + k) && g_op(s, KFN_F2_MUL, t + k, PC_FROB + fg[i], t + k);
  }
  return ok && pc_copy(s, t, G_AT(2, 0), 12u) && put_byte(s, OP_END);
}

/* f12_pow_x (md, a, out): eval.c:pc_f12_pow over pr_c_x[63]; out can be a. */
static int part_f12_pow_x(Sink *s, const void *arg) {
  uint64_t bits = pc_bits64(pr_c_x, PR_C_X_N);
  (void)arg;
  return put_uleb(s, 1) && put_uleb(s, 1) && put_byte(s, TYPE_I64) && pc_f12_one(s, PC_POW_T) &&
         i64_const(s, PR_C_X_N) && lset(s, 3u) && put_byte(s, OP_BLOCK) && put_byte(s, TYPE_EMPTY) &&
         put_byte(s, OP_LOOP) && put_byte(s, TYPE_EMPTY) && lget(s, 3u) && put_byte(s, OP_I64_EQZ) &&
         op2(s, OP_BR_IF, 1) && lget(s, 3u) && i64_const(s, 1) && put_byte(s, OP_I64_SUB) && lset(s, 3u) &&
         g_op(s, KFN_F12_MUL, PC_POW_T, PC_POW_T, PC_POW_T) && i64_const(s, bits) && lget(s, 3u) &&
         put_byte(s, OP_I64_SHR_U) && i64_const(s, 1) && put_byte(s, OP_I64_AND) && put_byte(s, OP_I32_WRAP_I64) &&
         g_if(s) && g_op(s, KFN_F12_MUL, PC_POW_T, G_AT(1, 0), PC_POW_T) && put_byte(s, OP_END) &&
         op2(s, OP_BR, 0) && put_byte(s, OP_END) && put_byte(s, OP_END) && pc_copy(s, PC_POW_T, G_AT(2, 0), 12u) &&
         put_byte(s, OP_END);
}

/* g2_dbl (md, t, out): eval.c:pc_j2_dbl; out can be t. */
static int part_g2_dbl(Sink *s, const void *arg) {
  const uint32_t x = G_AT(1, 0);
  const uint32_t y = pc_at(x, 2u);
  const uint32_t z = pc_at(x, 4u);
  const uint32_t x2 = PC_G2D_X2;
  const uint32_t m = PC_G2D_M;
  const uint32_t y2 = PC_G2D_Y2;
  const uint32_t ps = PC_G2D_S;
  const uint32_t u = PC_G2D_U;
  const uint32_t y8 = PC_G2D_Y8;
  const uint32_t o = PC_G2D_O;
  (void)arg;
  return put_uleb(s, 0) && g_op(s, KFN_F2_MUL, x, x, x2) && pc_f2_lin(s, KFN_ADD, x2, x2, m) &&
         pc_f2_lin(s, KFN_ADD, m, x2, m) && g_op(s, KFN_F2_MUL, y, y, y2) && g_op(s, KFN_F2_MUL, x, y2, ps) &&
         pc_f2_lin(s, KFN_ADD, ps, ps, ps) && pc_f2_lin(s, KFN_ADD, ps, ps, ps) && g_op(s, KFN_F2_MUL, m, m, u) &&
         pc_f2_lin(s, KFN_SUB, u, ps, u) && pc_f2_lin(s, KFN_SUB, u, ps, o) && g_op(s, KFN_F2_MUL, y2, y2, y8) &&
         pc_f2_lin(s, KFN_ADD, y8, y8, y8) && pc_f2_lin(s, KFN_ADD, y8, y8, y8) &&
         pc_f2_lin(s, KFN_SUB, ps, o, u) && g_op(s, KFN_F2_MUL, m, u, u) && pc_f2_lin(s, KFN_ADD, y8, y8, y8) &&
         pc_f2_lin(s, KFN_SUB, u, y8, o + 2u) && g_op(s, KFN_F2_MUL, y, z, u) &&
         pc_f2_lin(s, KFN_ADD, u, u, o + 4u) && pc_copy(s, o, G_AT(2, 0), 6u) && put_byte(s, OP_END);
}

/* g2_madd (md, t, q, out): eval.c:pc_j2_add_aff + pc_j2_add_gen; out can be t. */
static int part_g2_madd(Sink *s, const void *arg) {
  const uint32_t t = G_AT(1, 0);
  const uint32_t q = G_AT(2, 0);
  const uint32_t out = G_AT(3, 0);
  const uint32_t z2 = PC_G2A_Z2;
  const uint32_t z3 = PC_G2A_Z3;
  const uint32_t h = PC_G2A_H;
  const uint32_t rr = PC_G2A_R;
  const uint32_t h2 = PC_G2A_H2;
  const uint32_t h3 = PC_G2A_H3;
  const uint32_t xh2 = PC_G2A_XH2;
  const uint32_t u = PC_G2A_U;
  const uint32_t v = PC_G2A_V;
  const uint32_t o = PC_G2A_O;
  (void)arg;
  return put_uleb(s, 0) && pc_p2_or(s, q) && put_byte(s, OP_I64_EQZ) && g_if(s) && pc_copy(s, t, out, 6u) &&
         put_byte(s, OP_ELSE) && pc_f2_or(s, pc_at(t, 4u)) && put_byte(s, OP_I64_EQZ) && g_if(s) &&
         pc_copy(s, q, out, 4u) && pc_f2_one(s, pc_at(out, 4u)) && put_byte(s, OP_ELSE) &&
         g_op(s, KFN_F2_MUL, pc_at(t, 4u), pc_at(t, 4u), z2) && g_op(s, KFN_F2_MUL, z2, pc_at(t, 4u), z3) &&
         g_op(s, KFN_F2_MUL, pc_at(q, 0), z2, h) && g_op(s, KFN_F2_MUL, pc_at(q, 2u), z3, rr) &&
         pc_f2_lin(s, KFN_SUB, h, pc_at(t, 0), h) && pc_f2_lin(s, KFN_SUB, rr, pc_at(t, 2u), rr) &&
         pc_f2_or(s, h) && put_byte(s, OP_I64_EQZ) && g_if(s) && pc_f2_or(s, rr) && put_byte(s, OP_I64_EQZ) &&
         g_if(s) && pc_op1(s, KFN_G2_DBL, t, out) && put_byte(s, OP_ELSE) && pc_j2_inf(s, out) &&
         put_byte(s, OP_END) && put_byte(s, OP_ELSE) && g_op(s, KFN_F2_MUL, h, h, h2) &&
         g_op(s, KFN_F2_MUL, h2, h, h3) && g_op(s, KFN_F2_MUL, pc_at(t, 0), h2, xh2) &&
         g_op(s, KFN_F2_MUL, rr, rr, u) && pc_f2_lin(s, KFN_SUB, u, h3, u) && pc_f2_lin(s, KFN_SUB, u, xh2, u) &&
         pc_f2_lin(s, KFN_SUB, u, xh2, o) && pc_f2_lin(s, KFN_SUB, xh2, o, u) && g_op(s, KFN_F2_MUL, rr, u, u) &&
         g_op(s, KFN_F2_MUL, pc_at(t, 2u), h3, v) && pc_f2_lin(s, KFN_SUB, u, v, o + 2u) &&
         g_op(s, KFN_F2_MUL, pc_at(t, 4u), h, o + 4u) && pc_copy(s, o, out, 6u) && put_byte(s, OP_END) &&
         put_byte(s, OP_END) && put_byte(s, OP_END) && put_byte(s, OP_END);
}

/* g2_psi (md, q, out): eval.c:pc_p2_psi; out can be q. */
static int part_g2_psi(Sink *s, const void *arg) {
  const uint32_t q = G_AT(1, 0);
  (void)arg;
  return put_uleb(s, 0) && pc_f2_conj(s, pc_at(q, 0), PC_G2P_C) &&
         g_op(s, KFN_F2_MUL, PC_G2P_C, PC_FROB + 2u, PC_G2P_T) && pc_f2_conj(s, pc_at(q, 2u), PC_G2P_C) &&
         g_op(s, KFN_F2_MUL, PC_G2P_C, PC_FROB + 4u, PC_G2P_T + 2u) && pc_copy(s, PC_G2P_T, G_AT(2, 0), 4u) &&
         put_byte(s, OP_END);
}

/* g2_to_aff (md, t, out): eval.c:pc_j2_to_aff. */
static int part_g2_to_aff(Sink *s, const void *arg) {
  const uint32_t t = G_AT(1, 0);
  const uint32_t out = G_AT(2, 0);
  (void)arg;
  return put_uleb(s, 0) && pc_f2_or(s, pc_at(t, 4u)) && put_byte(s, OP_I64_EQZ) && g_if(s) &&
         pc_f2_zero(s, out) && pc_f2_zero(s, pc_at(out, 2u)) && put_byte(s, OP_ELSE) &&
         pc_op1(s, KFN_F2_INV, pc_at(t, 4u), PC_G2F_ZI) && g_op(s, KFN_F2_MUL, PC_G2F_ZI, PC_G2F_ZI, PC_G2F_ZI2) &&
         g_op(s, KFN_F2_MUL, PC_G2F_ZI2, PC_G2F_ZI, PC_G2F_ZI3) &&
         g_op(s, KFN_F2_MUL, pc_at(t, 0), PC_G2F_ZI2, PC_G2F_O) &&
         g_op(s, KFN_F2_MUL, pc_at(t, 2u), PC_G2F_ZI3, PC_G2F_O + 2u) && pc_copy(s, PC_G2F_O, out, 4u) &&
         put_byte(s, OP_END) && put_byte(s, OP_END);
}

/* g2_add (md, a, b, out): eval.c:pc_p2_add; out can be a or b. */
static int part_g2_add(Sink *s, const void *arg) {
  const uint32_t a = G_AT(1, 0);
  const uint32_t b = G_AT(2, 0);
  const uint32_t j = PC_G2AD_J;
  (void)arg;
  return put_uleb(s, 0) && pc_p2_or(s, a) && put_byte(s, OP_I64_EQZ) && g_if(s) && pc_j2_inf(s, j) &&
         put_byte(s, OP_ELSE) && pc_copy(s, a, j, 4u) && pc_f2_one(s, j + 4u) && put_byte(s, OP_END) &&
         g_op(s, KFN_G2_MADD, j, b, j) && pc_op1(s, KFN_G2_TO_AFF, j, G_AT(3, 0)) && put_byte(s, OP_END);
}

/* g2_valid (md, q, out): eval.c:pc_p2_in_sub (range, twist curve equation,
   and 63-bit Frobenius subgroup check). Writes 1 or 0 to word 0 of out. */
static int part_g2_valid(Sink *s, const void *arg) {
  const uint32_t q = G_AT(1, 0);
  uint64_t xbits = pc_bits64(pr_c_x, PR_C_X_N);
  (void)arg;
  return put_uleb(s, 1) && put_uleb(s, 2) && put_byte(s, TYPE_I64) && lget(s, 2u) && put_byte(s, OP_I32_WRAP_I64) &&
         i64_const(s, 0) && memarg(s, OP_I64_STORE, 0) && g_lt(s, pc_at(q, 0), PC_P, 3u) &&
         g_lt(s, pc_at(q, 1u), PC_P, 3u) && put_byte(s, OP_I64_AND) && g_lt(s, pc_at(q, 2u), PC_P, 3u) &&
         put_byte(s, OP_I64_AND) && g_lt(s, pc_at(q, 3u), PC_P, 3u) && put_byte(s, OP_I64_AND) &&
         put_byte(s, OP_I32_WRAP_I64) && g_if(s) && pc_p2_or(s, q) && put_byte(s, OP_I64_EQZ) && g_if(s) &&
         lget(s, 2u) && put_byte(s, OP_I32_WRAP_I64) && i64_const(s, 1) && memarg(s, OP_I64_STORE, 0) &&
         put_byte(s, OP_ELSE) && g_op(s, KFN_F2_MUL, pc_at(q, 2u), pc_at(q, 2u), PC_G2V_L) &&
         g_op(s, KFN_F2_MUL, pc_at(q, 0), pc_at(q, 0), PC_G2V_X2) &&
         g_op(s, KFN_F2_MUL, PC_G2V_X2, pc_at(q, 0), PC_G2V_X2) &&
         pc_f2_lin(s, KFN_ADD, PC_G2V_X2, PC_TWB, PC_G2V_X2) && pc_f2_eq_diff(s, PC_G2V_L, PC_G2V_X2) &&
         put_byte(s, OP_I64_EQZ) && g_if(s) && pc_j2_inf(s, PC_G2V_J) && i64_const(s, PR_C_X_N) && lset(s, 4u) &&
         put_byte(s, OP_BLOCK) && put_byte(s, TYPE_EMPTY) && put_byte(s, OP_LOOP) && put_byte(s, TYPE_EMPTY) &&
         lget(s, 4u) && put_byte(s, OP_I64_EQZ) && op2(s, OP_BR_IF, 1) && lget(s, 4u) && i64_const(s, 1) &&
         put_byte(s, OP_I64_SUB) && lset(s, 4u) && pc_op1(s, KFN_G2_DBL, PC_G2V_J, PC_G2V_J) &&
         i64_const(s, xbits) && lget(s, 4u) && put_byte(s, OP_I64_SHR_U) && i64_const(s, 1) &&
         put_byte(s, OP_I64_AND) && put_byte(s, OP_I32_WRAP_I64) && g_if(s) &&
         g_op(s, KFN_G2_MADD, PC_G2V_J, q, PC_G2V_J) && put_byte(s, OP_END) && op2(s, OP_BR, 0) &&
         put_byte(s, OP_END) && put_byte(s, OP_END) && pc_op1(s, KFN_G2_TO_AFF, PC_G2V_J, PC_G2V_A) &&
         pc_op1(s, KFN_G2_PSI, PC_G2V_A, PC_G2V_B) && g_op(s, KFN_G2_ADD, PC_G2V_A, q, PC_G2V_A1) &&
         pc_op1(s, KFN_G2_PSI, PC_G2V_B, PC_G2V_C) && g_op(s, KFN_G2_ADD, PC_G2V_C, PC_G2V_B, PC_G2V_D) &&
         g_op(s, KFN_G2_ADD, PC_G2V_D, PC_G2V_A1, PC_G2V_D) && pc_op1(s, KFN_G2_PSI, PC_G2V_C, PC_G2V_E) &&
         g_op(s, KFN_G2_ADD, PC_G2V_E, PC_G2V_E, PC_G2V_E) && lget(s, 2u) && put_byte(s, OP_I32_WRAP_I64) &&
         pc_p2_eq_diff(s, PC_G2V_E, PC_G2V_D) && put_byte(s, OP_I64_EQZ) && put_byte(s, OP_I64_EXTEND_I32_U) &&
         memarg(s, OP_I64_STORE, 0) && put_byte(s, OP_END) && put_byte(s, OP_END) && put_byte(s, OP_END) &&
         put_byte(s, OP_END);
}

/* mil_dbl (md, p, f, t): eval.c:pc_mil_dbl + pc_line_dbl, updating f and t
   in place. */
static int part_mil_dbl(Sink *s, const void *arg) {
  const uint32_t p = G_AT(1, 0);
  const uint32_t f = G_AT(2, 0);
  const uint32_t t = G_AT(3, 0);
  const uint32_t a = PC_MLD_A;
  const uint32_t l = PC_MLD_L;
  const uint32_t x2 = PC_MLD_X2;
  const uint32_t m = PC_MLD_M;
  const uint32_t y2 = PC_MLD_Y2;
  const uint32_t z2 = PC_MLD_Z2;
  const uint32_t u = PC_MLD_U;
  (void)arg;
  return put_uleb(s, 0) && g_op(s, KFN_F12_MUL, f, f, a) && g_op(s, KFN_F2_MUL, pc_at(t, 0), pc_at(t, 0), x2) &&
         pc_f2_lin(s, KFN_ADD, x2, x2, m) && pc_f2_lin(s, KFN_ADD, m, x2, m) &&
         g_op(s, KFN_F2_MUL, pc_at(t, 2u), pc_at(t, 2u), y2) && g_op(s, KFN_F2_MUL, pc_at(t, 4u), pc_at(t, 4u), z2) &&
         g_op(s, KFN_F2_MUL, m, pc_at(t, 0), l + 8u) && pc_f2_lin(s, KFN_ADD, y2, y2, u) &&
         pc_f2_lin(s, KFN_SUB, l + 8u, u, l + 8u) && g_op(s, KFN_F2_MUL, m, z2, l + 6u) &&
         pc_f2_mul_fe(s, l + 6u, pc_at(p, 0), l + 6u) && pc_f2_neg(s, l + 6u, l + 6u) &&
         g_op(s, KFN_F2_MUL, pc_at(t, 2u), pc_at(t, 4u), u) && pc_f2_lin(s, KFN_ADD, u, u, l) &&
         g_op(s, KFN_F2_MUL, l, z2, l) && pc_f2_mul_fe(s, l, pc_at(p, 1u), l) && pc_f2_zero(s, l + 2u) &&
         pc_f2_zero(s, l + 4u) && pc_f2_zero(s, l + 10u) && g_op(s, KFN_F12_MUL, a, l, f) &&
         pc_op1(s, KFN_G2_DBL, t, t) && put_byte(s, OP_END);
}

/* mil_add (md, p, q, f, t): eval.c:pc_mil_add + pc_line_add, updating f and
   t in place. */
static int part_mil_add(Sink *s, const void *arg) {
  const uint32_t p = G_AT(1, 0);
  const uint32_t q = G_AT(2, 0);
  const uint32_t f = G_AT(3, 0);
  const uint32_t t = G_AT(4, 0);
  const uint32_t l = PC_MLA_L;
  const uint32_t t2 = PC_MLA_T2;
  const uint32_t z2 = PC_MLA_Z2;
  const uint32_t z3 = PC_MLA_Z3;
  const uint32_t rr = PC_MLA_RR;
  const uint32_t u = PC_MLA_U;
  (void)arg;
  return put_uleb(s, 0) && g_op(s, KFN_F2_MUL, pc_at(t, 4u), pc_at(t, 4u), z2) &&
         g_op(s, KFN_F2_MUL, z2, pc_at(t, 4u), z3) && g_op(s, KFN_F2_MUL, pc_at(q, 2u), z3, u) &&
         pc_f2_lin(s, KFN_SUB, u, pc_at(t, 2u), rr) && g_op(s, KFN_G2_MADD, t, q, t2) &&
         pc_f2_mul_fe(s, t2 + 4u, pc_at(p, 1u), l) && pc_f2_zero(s, l + 2u) && pc_f2_zero(s, l + 4u) &&
         pc_f2_mul_fe(s, rr, pc_at(p, 0), l + 6u) && pc_f2_neg(s, l + 6u, l + 6u) &&
         g_op(s, KFN_F2_MUL, rr, pc_at(q, 0), l + 8u) && g_op(s, KFN_F2_MUL, pc_at(q, 2u), t2 + 4u, u) &&
         pc_f2_lin(s, KFN_SUB, l + 8u, u, l + 8u) && pc_f2_zero(s, l + 10u) && g_op(s, KFN_F12_MUL, f, l, f) &&
         pc_copy(s, t2, t, 6u) && put_byte(s, OP_END);
}

static int pc_op_mil_add(Sink *s, uint32_t p, uint32_t q, uint32_t f, uint32_t t) {
  return lget(s, 0) && g_addr(s, p) && g_addr(s, q) && g_addr(s, f) && g_addr(s, t) && ps_call(s, KFN_MIL_ADD);
}

/* miller (md, p, q, out): eval.c:pc_miller (64 bits pr_c_miller + milTail). */
static int part_miller(Sink *s, const void *arg) {
  const uint32_t p = G_AT(1, 0);
  const uint32_t q = G_AT(2, 0);
  const uint32_t out = G_AT(3, 0);
  uint64_t mbits = pc_bits64(pr_c_miller, PR_C_MILLER_N);
  (void)arg;
  return put_uleb(s, 1) && put_uleb(s, 1) && put_byte(s, TYPE_I64) && g_or(s, pc_at(p, 0)) &&
         g_or(s, pc_at(p, 1u)) && put_byte(s, OP_I64_OR) && pc_p2_or(s, q) && put_byte(s, OP_I64_MUL) &&
         put_byte(s, OP_I64_EQZ) && g_if(s) && pc_f12_one(s, out) && put_byte(s, OP_ELSE) &&
         pc_f12_one(s, PC_MIL_F) && pc_copy(s, q, PC_MIL_T, 4u) && pc_f2_one(s, PC_MIL_T + 4u) &&
         i64_const(s, PR_C_MILLER_N) && lset(s, 4u) && put_byte(s, OP_BLOCK) && put_byte(s, TYPE_EMPTY) &&
         put_byte(s, OP_LOOP) && put_byte(s, TYPE_EMPTY) && lget(s, 4u) && put_byte(s, OP_I64_EQZ) &&
         op2(s, OP_BR_IF, 1) && lget(s, 4u) && i64_const(s, 1) && put_byte(s, OP_I64_SUB) && lset(s, 4u) &&
         g_op(s, KFN_MIL_DBL, p, PC_MIL_F, PC_MIL_T) && i64_const(s, mbits) && lget(s, 4u) &&
         put_byte(s, OP_I64_SHR_U) && i64_const(s, 1) && put_byte(s, OP_I64_AND) && put_byte(s, OP_I32_WRAP_I64) &&
         g_if(s) && pc_op_mil_add(s, p, q, PC_MIL_F, PC_MIL_T) && put_byte(s, OP_END) && op2(s, OP_BR, 0) &&
         put_byte(s, OP_END) && put_byte(s, OP_END) && pc_op1(s, KFN_G2_PSI, q, PC_MIL_Q1) &&
         pc_op1(s, KFN_G2_PSI, PC_MIL_Q1, PC_MIL_Q2) && pc_f2_neg(s, PC_MIL_Q2 + 2u, PC_MIL_Q2 + 2u) &&
         pc_op_mil_add(s, p, PC_MIL_Q1, PC_MIL_F, PC_MIL_T) && pc_op_mil_add(s, p, PC_MIL_Q2, PC_MIL_F, PC_MIL_T) &&
         pc_copy(s, PC_MIL_F, out, 12u) && put_byte(s, OP_END) && put_byte(s, OP_END);
}

/* final_exp (md, a, out): eval.c:pc_final_exp (pc_fin_easy + pc_fin_hard);
   out can be a. */
static int part_final_exp(Sink *s, const void *arg) {
  const uint32_t in = G_AT(1, 0);
  const uint32_t out = G_AT(2, 0);
  const uint32_t m = PC_FE_M;
  const uint32_t fx = PC_FE_FX;
  const uint32_t fx2 = PC_FE_FX2;
  const uint32_t fx3 = PC_FE_FX3;
  const uint32_t mp = PC_FE_MP;
  const uint32_t mp2 = PC_FE_MP2;
  const uint32_t y0 = PC_FE_Y0;
  const uint32_t y5 = PC_FE_Y5;
  const uint32_t t0 = PC_FE_T0;
  const uint32_t t1 = PC_FE_T1;
  const uint32_t a = PC_FE_A;
  const uint32_t b = PC_FE_B;
  (void)arg;
  return put_uleb(s, 0) && pc_op1(s, KFN_F12_CONJ, in, a) && pc_op1(s, KFN_F12_INV, in, b) &&
         g_op(s, KFN_F12_MUL, a, b, t0) && pc_op1(s, KFN_F12_FROB, t0, a) && pc_op1(s, KFN_F12_FROB, a, a) &&
         g_op(s, KFN_F12_MUL, a, t0, m) && pc_op1(s, KFN_F12_POW_X, m, fx) && pc_op1(s, KFN_F12_POW_X, fx, fx2) &&
         pc_op1(s, KFN_F12_POW_X, fx2, fx3) && pc_op1(s, KFN_F12_FROB, m, mp) && pc_op1(s, KFN_F12_FROB, mp, mp2) &&
         g_op(s, KFN_F12_MUL, mp, mp2, a) && pc_op1(s, KFN_F12_FROB, mp2, b) && g_op(s, KFN_F12_MUL, a, b, y0) &&
         pc_op1(s, KFN_F12_CONJ, fx2, y5) && pc_op1(s, KFN_F12_FROB, fx3, a) && g_op(s, KFN_F12_MUL, fx3, a, a) &&
         pc_op1(s, KFN_F12_CONJ, a, a) && g_op(s, KFN_F12_MUL, a, a, a) && pc_op1(s, KFN_F12_FROB, fx2, b) &&
         g_op(s, KFN_F12_MUL, fx, b, b) && pc_op1(s, KFN_F12_CONJ, b, b) && g_op(s, KFN_F12_MUL, a, b, a) &&
         g_op(s, KFN_F12_MUL, a, y5, t0) && pc_op1(s, KFN_F12_FROB, fx, a) && pc_op1(s, KFN_F12_CONJ, a, a) &&
         g_op(s, KFN_F12_MUL, a, y5, a) && g_op(s, KFN_F12_MUL, a, t0, a) && g_op(s, KFN_F12_MUL, a, a, a) &&
         pc_op1(s, KFN_F12_FROB, fx2, b) && pc_op1(s, KFN_F12_FROB, b, b) && g_op(s, KFN_F12_MUL, t0, b, b) &&
         g_op(s, KFN_F12_MUL, a, b, a) && g_op(s, KFN_F12_MUL, a, a, t1) && pc_op1(s, KFN_F12_CONJ, m, a) &&
         g_op(s, KFN_F12_MUL, t1, a, a) && g_op(s, KFN_F12_MUL, a, a, a) && g_op(s, KFN_F12_MUL, t1, y0, b) &&
         g_op(s, KFN_F12_MUL, a, b, out) && put_byte(s, OP_END);
}

/* Locals of pair_run (md, l, out): list cursor, Pt1*, Pt2*, Fp2*, flat Fe*, ok. */
enum { PR_MD, PR_L, PR_OUT, PR_CUR, PR_P, PR_Q, PR_F2, PR_FE, PR_OK, PR_END };

static int pc_unpack_pt1(Sink *s) {
  return g_flat_of(s, PR_P, 1u, PR_FE) && g_copy(s, G_AT(PR_FE, 0), PC_RUN_P) && g_flat_of(s, PR_P, 2u, PR_FE) &&
         g_copy(s, G_AT(PR_FE, 0), PC_RUN_P + 1u);
}

static int pc_unpack_pt2(Sink *s) {
  return lget(s, PR_Q) && put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, 1u) && lset(s, PR_F2) &&
         g_flat_of(s, PR_F2, 1u, PR_FE) && g_copy(s, G_AT(PR_FE, 0), PC_RUN_Q) && g_flat_of(s, PR_F2, 2u, PR_FE) &&
         g_copy(s, G_AT(PR_FE, 0), PC_RUN_Q + 1u) && lget(s, PR_Q) && put_byte(s, OP_I32_WRAP_I64) &&
         memarg(s, OP_I64_LOAD, 2u) && lset(s, PR_F2) && g_flat_of(s, PR_F2, 1u, PR_FE) &&
         g_copy(s, G_AT(PR_FE, 0), PC_RUN_Q + 2u) && g_flat_of(s, PR_F2, 2u, PR_FE) &&
         g_copy(s, G_AT(PR_FE, 0), PC_RUN_Q + 3u);
}

/* Pushes 1 (i64) iff Fp12 at scratch block A equals f12One, else 0. */
static int pc_f12_is_one(Sink *s, uint32_t a) {
  uint32_t k;
  int ok = g_eq_diff(s, a, PC_R1);
  for (k = 1u; k < 12u && ok; k++) ok = g_or(s, a + k) && put_byte(s, OP_I64_OR);
  return ok && put_byte(s, OP_I64_EQZ) && put_byte(s, OP_I64_EXTEND_I32_U);
}

/* pair_run (md, l, out): eval.c:pairing_checkc after constant setup. Writes
   [tag, 0] (0 = inl unit, 1 = inr unit) to out. */
static int part_pair_run(Sink *s, const void *arg) {
  (void)arg;
  return put_uleb(s, 1) && put_uleb(s, PR_END - PR_CUR) && put_byte(s, TYPE_I64) && lget(s, PR_OUT) &&
         put_byte(s, OP_I32_WRAP_I64) && i64_const(s, 0) && memarg(s, OP_I64_STORE, 0) && lget(s, PR_OUT) &&
         put_byte(s, OP_I32_WRAP_I64) && i64_const(s, 0) && memarg(s, OP_I64_STORE, 1u) && i64_const(s, 1) &&
         lset(s, PR_OK) && lget(s, PR_L) && lset(s, PR_CUR) && put_byte(s, OP_BLOCK) && put_byte(s, TYPE_EMPTY) &&
         put_byte(s, OP_LOOP) && put_byte(s, TYPE_EMPTY) && lget(s, PR_CUR) && put_byte(s, OP_I32_WRAP_I64) &&
         memarg(s, OP_I64_LOAD, 0) && put_byte(s, OP_I64_EQZ) && op2(s, OP_BR_IF, 1) && lget(s, PR_CUR) &&
         put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, 1u) && lset(s, PR_P) && lget(s, PR_CUR) &&
         put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, 2u) && lset(s, PR_Q) && lget(s, PR_CUR) &&
         put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, 3u) && lset(s, PR_CUR) && lget(s, PR_MD) &&
         lget(s, PR_P) && g_addr(s, PC_RUN_FLG) && ps_call(s, KFN_G1_ON_CURVE) && g_addr(s, PC_RUN_FLG) &&
         put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, 0) && lget(s, PR_OK) && put_byte(s, OP_I64_AND) &&
         lset(s, PR_OK) && lget(s, PR_OK) && put_byte(s, OP_I64_EQZ) && op2(s, OP_BR_IF, 1) && pc_unpack_pt2(s) &&
         pc_op1(s, KFN_G2_VALID, PC_RUN_Q, PC_RUN_FLG) && g_addr(s, PC_RUN_FLG) && put_byte(s, OP_I32_WRAP_I64) &&
         memarg(s, OP_I64_LOAD, 0) && lget(s, PR_OK) && put_byte(s, OP_I64_AND) && lset(s, PR_OK) &&
         lget(s, PR_OK) && put_byte(s, OP_I64_EQZ) && op2(s, OP_BR_IF, 1) && op2(s, OP_BR, 0) &&
         put_byte(s, OP_END) && put_byte(s, OP_END) && lget(s, PR_OK) && put_byte(s, OP_I32_WRAP_I64) && g_if(s) &&
         pc_f12_one(s, PC_RUN_ACC) && lget(s, PR_L) && lset(s, PR_CUR) && put_byte(s, OP_BLOCK) &&
         put_byte(s, TYPE_EMPTY) && put_byte(s, OP_LOOP) && put_byte(s, TYPE_EMPTY) && lget(s, PR_CUR) &&
         put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, 0) && put_byte(s, OP_I64_EQZ) &&
         op2(s, OP_BR_IF, 1) && lget(s, PR_CUR) && put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, 1u) &&
         lset(s, PR_P) && lget(s, PR_CUR) && put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, 2u) &&
         lset(s, PR_Q) && lget(s, PR_CUR) && put_byte(s, OP_I32_WRAP_I64) && memarg(s, OP_I64_LOAD, 3u) &&
         lset(s, PR_CUR) && pc_unpack_pt1(s) && pc_unpack_pt2(s) &&
         g_op(s, KFN_MILLER, PC_RUN_P, PC_RUN_Q, PC_RUN_M) &&
         g_op(s, KFN_F12_MUL, PC_RUN_ACC, PC_RUN_M, PC_RUN_ACC) && op2(s, OP_BR, 0) && put_byte(s, OP_END) &&
         put_byte(s, OP_END) && pc_op1(s, KFN_FINAL_EXP, PC_RUN_ACC, PC_RUN_ACC) && lget(s, PR_OUT) &&
         put_byte(s, OP_I32_WRAP_I64) && pc_f12_is_one(s, PC_RUN_ACC) && memarg(s, OP_I64_STORE, 0) &&
         put_byte(s, OP_END) && put_byte(s, OP_END);
}

/* Kernel pairingCheckC (l, out): loads BN254/twist/Frobenius constants into
   pairing scratch, zeroes PC_ZERO, then delegates to pair_run(PC_MD, l, out). */
static int part_k_pair_check(Sink *s, const void *arg) {
  uint32_t k;
  int ok = put_uleb(s, 0) && g_addr(s, PC_MD) && put_byte(s, OP_I32_WRAP_I64) && i64_const(s, 0) &&
           memarg(s, OP_I64_STORE, 0) && g_addr(s, PC_MD) && put_byte(s, OP_I32_WRAP_I64) &&
           i64_const(s, s->scratch + 64u * (uint64_t)PC_P - 8u) && memarg(s, OP_I64_STORE, 1u) && g_addr(s, PC_MD) &&
           put_byte(s, OP_I32_WRAP_I64) && i64_const(s, SC_FP_N0) && memarg(s, OP_I64_STORE, 2u) &&
           g_addr(s, PC_MD) && put_byte(s, OP_I32_WRAP_I64) && i64_const(s, 0) && memarg(s, OP_I64_STORE, 3u) &&
           g_addr(s, PC_MD) && put_byte(s, OP_I32_WRAP_I64) &&
           i64_const(s, s->scratch + 64u * (uint64_t)PC_R1 - 8u) && memarg(s, OP_I64_STORE, 4u) &&
           g_addr(s, PC_MD) && put_byte(s, OP_I32_WRAP_I64) && i64_const(s, 0) && memarg(s, OP_I64_STORE, 5u) &&
           ps_put_fe(s, PC_P, sc_fp_p) && ps_put_fe(s, PC_R1, sc_fp_r1) && g_zero(s, PC_ZERO) &&
           ps_put_fe(s, PC_TWB, pr_c_twist_b[0]) && ps_put_fe(s, PC_TWB + 1u, pr_c_twist_b[1]);
  (void)arg;
  for (k = 0; k < 5u && ok; k++)
    ok = ps_put_fe(s, PC_FROB + 2u * k, pr_c_frob[k][0]) && ps_put_fe(s, PC_FROB + 2u * k + 1u, pr_c_frob[k][1]);
  return ok && g_addr(s, PC_MD) && lget(s, 0) && lget(s, 1u) && ps_call(s, KFN_PAIR_RUN) && put_byte(s, OP_END);
}

static const Part kernel_parts[KERNEL_FUNCS_PAIR] = {
  part_k_fe_mul,        /* KFN_FE_MUL */
  part_k_pt_mul,        /* KFN_PT_MUL */
  part_k_poseidon2,     /* KFN_POSEIDON2 */
  part_k_schnorr_check, /* KFN_SCHNORR_CHECK */
  part_fe_mul,          /* KFN_MUL */
  part_fe_add,          /* KFN_ADD */
  part_fe_sub,          /* KFN_SUB */
  part_g1_dbl,          /* KFN_G1_DBL */
  part_g1_madd,         /* KFN_G1_MADD */
  part_fp_inv,          /* KFN_FP_INV */
  part_g1_on_curve,     /* KFN_G1_ON_CURVE */
  part_ps_pow5,         /* KFN_PS_POW5 */
  part_ps_mix,          /* KFN_PS_MIX */
  part_keccak_f,        /* KFN_KECCAK_F */
  part_k_pair_check,    /* KFN_PAIRING_CHECK */
  part_f2_mul,          /* KFN_F2_MUL */
  part_f2_xi,           /* KFN_F2_XI */
  part_f2_inv,          /* KFN_F2_INV */
  part_f6_mul,          /* KFN_F6_MUL */
  part_f6_mul_v,        /* KFN_F6_MUL_V */
  part_f6_inv,          /* KFN_F6_INV */
  part_f12_mul,         /* KFN_F12_MUL */
  part_f12_conj,        /* KFN_F12_CONJ */
  part_f12_inv,         /* KFN_F12_INV */
  part_f12_frob,        /* KFN_F12_FROB */
  part_f12_pow_x,       /* KFN_F12_POW_X */
  part_g2_dbl,          /* KFN_G2_DBL */
  part_g2_madd,         /* KFN_G2_MADD */
  part_g2_psi,          /* KFN_G2_PSI */
  part_g2_to_aff,       /* KFN_G2_TO_AFF */
  part_g2_add,          /* KFN_G2_ADD */
  part_g2_valid,        /* KFN_G2_VALID */
  part_mil_dbl,         /* KFN_MIL_DBL */
  part_mil_add,         /* KFN_MIL_ADD */
  part_miller,          /* KFN_MILLER */
  part_final_exp,       /* KFN_FINAL_EXP */
  part_pair_run         /* KFN_PAIR_RUN */
};

/* S9a: the entries with their local slots. */
typedef struct {
  const IrProgram *prog;
  const Body *bodies;
} Code;

static int part_code(Sink *s, const void *arg) {
  const Code *c = arg;
  size_t i;
  size_t n = c->prog->func_count + c->prog->helper_count;
  size_t nk = kernel_funcs(c->prog);
  int ok = put_uleb(s, 1u + n + nk) && sized(s, part_alloc, NULL);
  for (i = 0; i < n && ok; i++) ok = sized_body(s, &c->bodies[i]);
  for (i = 0; i < nk && ok; i++) ok = sized(s, kernel_parts[i], NULL);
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
  if (fn->wide_words != 0u) {
    /* S14b1 (Q-S14b-16 (a)): the wide-out byte base and its word bound. */
    fprintf(out, "%s slot %u out %u err %u wide %llu %u\n", fn->name, (unsigned)fn->slot_words,
            (unsigned)fn->out_words, (unsigned)fn->err_words, (unsigned long long)fn->wide_base,
            (unsigned)fn->wide_words);
    return 1;
  }
  fprintf(out, "%s slot %u out %u err %u\n", fn->name, (unsigned)fn->slot_words, (unsigned)fn->out_words,
          (unsigned)fn->err_words);
  return 1;
}

/* Both parts are the module bytes. */
int target_write(const IrProgram *prog, TargetPart part, FILE *out, FILE *err) {
  static const unsigned char header[8] = {0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00};
  size_t n = prog->func_count + prog->helper_count;
  Sink s = {out, 0, err, NULL, (uint32_t)(1u + prog->func_count), (uint32_t)(1u + n), scratch_base(prog)};
  Body *bodies = calloc(n + 1u, sizeof *bodies);
  Code code = {prog, bodies};
  size_t i;
  int ok = bodies != NULL;
  (void)part;
  if (!ok) fputs("langc: IO: -: no memory for the local slots\n", err);
  /* S9a: the local slots of each entry come first, so a refused entry
     writes no byte. S9b: the helpers follow the entries. */
  for (i = 0; i < n && ok; i++) {
    ok = slots_new(func_at(prog, i), &bodies[i], err);
    bodies[i].helper = i >= prog->func_count;
  }
  for (i = 0; i < sizeof header && ok; i++) ok = put_byte(&s, header[i]);
  ok = ok && section(&s, SECTION_TYPE, part_types, prog) && section(&s, SECTION_FUNCTION, part_functions, prog) &&
       section(&s, SECTION_MEMORY, part_memory, prog) && section(&s, SECTION_GLOBAL, part_global, NULL) &&
       section(&s, SECTION_EXPORT, part_exports, prog) && section(&s, SECTION_CODE, part_code, &code);
  if (!ok && ferror(out)) fputs("langc: IO: -: cannot write the wasm module\n", err);
  for (i = 0; bodies != NULL && i < n; i++) free(bodies[i].slot);
  free(bodies);
  return ok;
}
