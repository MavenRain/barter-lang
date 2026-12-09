/* The first-order IR between the front end and a target. SHARED by the tcc
   kits.

   Each value is one unsigned 64-bit word: a Nat, a Flag (0 or 1), a
   Word (below 2^32, S8b), a constructor tag, or a heap address. Locals are numbered from 0. The
   parameters of an entry are locals 0 to param_count - 1. A heap block is a
   run of words. A target sets its own word width in memory (Wasm: 8 bytes,
   EVM: 32 bytes) and resets its bump allocator at each call. An entry has a
   static heap bound (heap_words); the lowering refuses an entry without one.

   Each op is total (S3): no expression traps, and a value has no trap
   flag. ADD and MUL wrap; ADD_CARRY gives 1 on an overflow. A heap block is
   word 0 = the tag, then field K at word 1 + K. */
#ifndef LANG_IR_H
#define LANG_IR_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
  IR_SCALAR_NAT,
  IR_SCALAR_FLAG,
  IR_SCALAR_WORD /* S8b: a Word; the entry keeps the low 32 bits */
} IrScalar;

typedef enum {
  IR_OP_ADD,       /* the sum modulo 2^64 */
  IR_OP_SUB,       /* truncates at 0 */
  IR_OP_MUL,       /* the product modulo 2^64 */
  IR_OP_EQ,        /* 1 when equal, else 0 */
  IR_OP_LE,        /* 1 when left <= right, else 0 */
  IR_OP_ADD_CARRY, /* 1 when the sum is larger than 2^64 - 1, else 0 */
  IR_OP_DIV,       /* the quotient; the right operand is a NonZero (S3) */
  IR_OP_MOD,       /* the remainder; the right operand is a NonZero (S3) */
  IR_OP_LT,        /* 1 when left < right, else 0 (S8b: wLt) */
  /* S8b: the Word ops. Each operand of a Word op is below 2^32, and the
     result is below 2^32. A shift count is the right operand modulo 32. */
  IR_OP_W_ADD,     /* the sum modulo 2^32 */
  IR_OP_W_SUB,     /* the difference modulo 2^32 */
  IR_OP_W_MUL,     /* the product modulo 2^32 */
  IR_OP_W_MULHI,   /* the product divided by 2^32 */
  IR_OP_W_AND,     /* the bitwise and */
  IR_OP_W_OR,      /* the bitwise or */
  IR_OP_W_XOR,     /* the bitwise exclusive or */
  IR_OP_W_SHL,     /* left shifted left by the count, modulo 2^32 */
  IR_OP_W_SHR,     /* left shifted right by the count */
  IR_OP_W_ROTL,    /* left rotated left by the count */
  IR_OP_W_ROTR     /* left rotated right by the count */
} IrOp;

typedef enum {
  IR_EXPR_CONST,  /* value */
  IR_EXPR_LOCAL,  /* local */
  IR_EXPR_BINARY, /* op left right */
  IR_EXPR_LOAD    /* word number field of the block at address left */
} IrExprKind;

typedef struct IrExpr IrExpr;
struct IrExpr {
  IrExprKind kind;
  uint64_t value;
  uint32_t local;
  IrOp op;
  uint32_t field;
  const IrExpr *left;
  const IrExpr *right;
};

typedef struct IrStmt IrStmt;

typedef struct {
  const IrStmt *const *items;
  size_t count;
} IrBlock;

typedef enum {
  IR_STMT_SET,    /* local := expr */
  IR_STMT_ALLOC,  /* local := address of a new block; word k := fields[k] */
  IR_STMT_IF,     /* expr != 0: body, else: otherwise */
  IR_STMT_SWITCH, /* run arms[expr]; a value outside 0 to arm_count - 1 runs the last arm */
  IR_STMT_REPEAT, /* counter := expr, then run body counter times */
  IR_STMT_WHILE,  /* counter := expr; run body while counter > 0 and local != 0,
                     counter decreasing by 1 at each run; body sets local */
  IR_STMT_RETURN, /* return expr */
  IR_STMT_STORE,  /* S9a: out word local := expr (the host form) */
  IR_STMT_KERNEL, /* S9b (Q-S9-1 (a)): local := the address of a new result
                     region of IR_KERNEL_WORDS (counter) words, then kernel
                     counter (expr, fields) writes each word of the region */
  IR_STMT_CALL,   /* S9b (Q-S9b-3 (a)): local := call helper callee
                     (fields[0] to fields[field_count - 1]) */
  IR_STMT_PUT     /* S9c1 (Q-S9c-3 (a)): word local of the block at address
                     fields[0] := expr */
} IrStmtKind;

/* S9b (Q-S9-1 (a)): the counter of an IR_STMT_KERNEL names the C builtin
   that the kernel computes. The arguments are expr, then the fields, in the
   builtin order: feMulC md a b; ptMulC md k p; poseidon2C a b;
   schnorrCheckC p r s m; pairingCheckC l. The FE_MUL and POSEIDON2 result
   is an Fe (9 words). The PT_MUL result is a Pt1 with its two Fe blocks
   (21 words). The SCHNORR_CHECK and PAIRING_CHECK result is a Sum Unit
   Unit (2 words: word 0 = the tag, word 1 = 0). */
typedef enum {
  IR_KERNEL_FE_MUL,
  IR_KERNEL_PT_MUL,
  IR_KERNEL_POSEIDON2,
  IR_KERNEL_SCHNORR_CHECK,
  IR_KERNEL_PAIRING_CHECK
} IrKernel;
#define IR_KERNEL_COUNT 5u
#define IR_KERNEL_WORDS(k)                                                     \
  ((k) == IR_KERNEL_FE_MUL ? 9u : (k) == IR_KERNEL_PT_MUL ? 21u              \
   : (k) == IR_KERNEL_POSEIDON2                           ? 9u               \
                                                          : 2u)

struct IrStmt {
  IrStmtKind kind;
  uint32_t local;
  uint32_t counter;
  const IrExpr *expr;
  const IrExpr *const *fields;
  size_t field_count;
  IrBlock body;
  IrBlock otherwise;
  const IrBlock *arms;
  size_t arm_count;
  int reset;    /* S9a: REPEAT and WHILE: != 0 = local top keeps the heap
                   top before the loop, and each step sets it back */
  uint32_t top; /* S9a: local holding the saved heap top when reset != 0 */
  uint32_t callee;      /* S9b (CALL): the helper number */
  uint64_t callee_heap; /* S9b (CALL): the heap bound of the helper */
  uint32_t callee_flag; /* S9b/S9c1 (CALL): 1 (HELPER_TAG) for Sum Unit Unit
                           tag, 2 (HELPER_SLOT) for a loop step slot helper,
                           else 0; non-zero resets heap mark after CALL */
  uint32_t mark;        /* S9b (CALL with callee_flag != 0): the local that
                           keeps global 0 over the call */
};

/* The largest heap bound: 1 GiB of 8-byte words. It was the arena limit of
   langc eval before S8c u3b (the arena is 2 GiB, Q-S8c-12 (a)). */
#define IR_HEAP_WORDS_MAX ((uint64_t)1 << 27)

/* S9a (Q-S9-3 (a)): the host region. Bytes 0 to 191 of linear memory hold
   up to 24 out words of a host-form entry. Input slots start at byte 192
   in binder order, and the bump heap starts after the input slots. */
#define IR_OUT_WORDS_MAX 24u
#define IR_HOST_HEAP_BASE ((uint64_t)8 * IR_OUT_WORDS_MAX)

/* One exported entry. The body block ends in RETURN on each path. */
typedef struct {
  const char *name;
  const IrScalar *params;
  size_t param_count;
  IrScalar result;
  uint32_t local_count; /* includes the parameters */
  IrBlock body;
  uint64_t heap_words; /* the ALLOC words on the longest path (S3) */
  /* S9a (Q-S9-3 (a), Q-S9a-1 (a)): unified fixed-slot host form. out_words
     is 0 for an old-form scalar entry. heap_base is 0 for an old-form entry,
     else IR_HOST_HEAP_BASE + 8 * slot_words. err_words is 1 for Verdict A. */
  uint32_t out_words;
  uint64_t heap_base;
  uint32_t slot_words;
  uint32_t err_words;
  /* S14b1 (Q-S14b-5 (a), Q-S14b-13 (a)): wide-out region. wide_words is 0
     for an entry with no wide list in its result; then wide_base is 0. Else
     wide_words is 1 + B (a count word, then B element words), wide_base is
     IR_HOST_HEAP_BASE + 8 * slot_words, and heap_base is
     IR_HOST_HEAP_BASE + 8 * (slot_words + wide_words). */
  uint32_t wide_words;
  uint64_t wide_base;
} IrFunc;

/* S9b (Q-S9b-3 (a)): a helper is a module function that is not exported.
   It has one Nat parameter for each open argument, one i64 result,
   out_words 0 and heap_base 0. It uses the heap pointer of its caller. A
   CALL statement calls it. */
typedef struct {
  const IrFunc *funcs;
  size_t func_count;
  const IrFunc *helpers;
  size_t helper_count;
} IrProgram;

#endif
