/* Portable C99 Wasm 1.0 (MVP) interpreter for barter-lang (barterd).
 * Self-contained 37-opcode engine: section 2 (Import) is refused at load time.
 * Compiles cleanly with tcc -std=c99 -Wall -Werror and clang -Wswitch-enum. */
#include "wasm_interp.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "wasmop.h"

#define PATCH_NONE 0xFFFFFFFFu
#define BR_AUX_ARITY 1u
#define BR_AUX_RET 2u

/* Raw Wasm opcode enum derived from src/wasmop.h. */
#define WI_OP_ENUM(name, byte, imm) WI_##name = byte,
typedef enum { WASM_OPS(WI_OP_ENUM) } RawOp;
#undef WI_OP_ENUM

/* Compact pre-decoded bytecode opcodes (dense 0..34, no runtime control stack). */
typedef enum {
  BC_JZ = 0, BC_JMP, BC_BR, BC_BR_IF, BC_BR_TABLE, BC_RETURN, BC_CALL, BC_SELECT,
  BC_LOCAL_GET, BC_LOCAL_SET, BC_LOCAL_TEE, BC_GLOBAL_GET, BC_GLOBAL_SET,
  BC_I64_LOAD, BC_I64_STORE, BC_I32_CONST, BC_I64_CONST32, BC_I64_CONST64,
  BC_I64_EQZ, BC_I64_EQ, BC_I64_LT_U, BC_I64_LE_U, BC_I64_GE_U,
  BC_I64_ADD, BC_I64_SUB, BC_I64_MUL, BC_I64_DIV_U, BC_I64_REM_U,
  BC_I64_AND, BC_I64_OR, BC_I64_XOR, BC_I64_SHL, BC_I64_SHR_U,
  BC_I32_WRAP_I64, BC_I64_EXTEND_I32_U
} BcOp;

typedef struct { uint8_t op, aux; uint16_t sp_to; uint32_t imm; } BcInsn;
typedef struct { uint32_t pc; uint16_t sp_to; uint8_t is_ret, pad; } BrTarget;
typedef struct { uint32_t start, count; } BrTable;
typedef struct { uint32_t param_count, result_count; uint8_t *params, result_type; } FuncType;
typedef struct { uint8_t val_type, mut; uint64_t init; } GlobalDef;
typedef struct { const unsigned char *name; uint8_t kind; uint32_t name_len, idx; } ExportDef;

typedef struct {
  uint32_t type_idx, param_count, result_count, total_locals, max_stack, max_ctrl;
  size_t body_off, body_len;
  int decoded;
  BcInsn *code; uint32_t code_len, code_cap;
  uint64_t *u64_pool; uint32_t u64_len, u64_cap;
  BrTarget *br_targets; uint32_t br_tlen, br_tcap;
  BrTable *br_tables; uint32_t br_tablen, br_tabcap;
} WasmFunc;

struct WasmModule {
  unsigned char *raw; size_t raw_len;
  FuncType *types; uint32_t type_count;
  WasmFunc *funcs; uint32_t func_count;
  GlobalDef *globals; uint32_t global_count;
  ExportDef *exports; uint32_t export_count;
  int has_memory, memory_exported, validated; uint32_t mem_pages;
};

typedef struct { WasmFunc *fn; const BcInsn *ip; uint64_t *fbase; size_t lbase; } CallFrame;

struct WasmInstance {
  WasmModule *mod; uint64_t *mem; size_t mem_bytes;
  uint64_t globals[WASM_GLOBALS_MAX], *vstack, *lstack;
  CallFrame *frames; int host_le;
};

typedef struct {
  const unsigned char *buf; size_t pos, end;
  WasmErr err; char *errbuf; size_t errcap;
} Reader;

enum { CTRL_FUNC = 0, CTRL_BLOCK = 1, CTRL_LOOP = 2, CTRL_IF = 3 };

typedef struct {
  uint8_t kind, arity, res_type, unreachable, outer_dead, has_else;
  uint32_t start_sp, start_pc, if_pc, else_pc, patch_head, bt_head;
} CtrlFrame;

typedef struct { uint8_t *types; uint32_t sp, cap, max_sp; } TypeStack;

static uint8_t op_known[256], op_bin_bc[256];
static int op_init_done = 0;

static void init_op_table(void) {
  static const unsigned char valid_ops[] = {
#define WI_OP_BYTE(name, byte, imm) byte,
    WASM_OPS(WI_OP_BYTE)
#undef WI_OP_BYTE
  };
  static const uint8_t pairs[][2] = {
    {WI_OP_I64_EQ, BC_I64_EQ}, {WI_OP_I64_LT_U, BC_I64_LT_U}, {WI_OP_I64_LE_U, BC_I64_LE_U},
    {WI_OP_I64_GE_U, BC_I64_GE_U}, {WI_OP_I64_ADD, BC_I64_ADD}, {WI_OP_I64_SUB, BC_I64_SUB},
    {WI_OP_I64_MUL, BC_I64_MUL}, {WI_OP_I64_DIV_U, BC_I64_DIV_U}, {WI_OP_I64_REM_U, BC_I64_REM_U},
    {WI_OP_I64_AND, BC_I64_AND}, {WI_OP_I64_OR, BC_I64_OR}, {WI_OP_I64_XOR, BC_I64_XOR},
    {WI_OP_I64_SHL, BC_I64_SHL}, {WI_OP_I64_SHR_U, BC_I64_SHR_U}
  };
  size_t i;
  if (op_init_done) return;
  memset(op_known, 0, sizeof op_known); memset(op_bin_bc, 0, sizeof op_bin_bc);
  for (i = 0u; i < sizeof valid_ops; i++) op_known[valid_ops[i]] = 1u;
  for (i = 0u; i < sizeof pairs / sizeof pairs[0]; i++) op_bin_bc[pairs[i][0]] = pairs[i][1];
  op_init_done = 1;
}

static int detect_little_endian(void) {
  uint16_t one = 1u; unsigned char b[2]; memcpy(b, &one, 2u); return b[0] == 1u ? 1 : 0;
}

const char *wasm_err_str(WasmErr err) {
  switch (err) {
    case WASM_OK: return "ok";
    case WASM_ERR_OOM: return "out of memory";
    case WASM_ERR_TRUNCATED: return "truncated wasm binary";
    case WASM_ERR_MAGIC: return "bad wasm magic or version";
    case WASM_ERR_SECTION: return "unsupported or malformed section";
    case WASM_ERR_IMPORT_REFUSED: return "import section refused";
    case WASM_ERR_LEB: return "malformed LEB128";
    case WASM_ERR_TYPE: return "malformed type";
    case WASM_ERR_MEMORY_LIMIT: return "invalid memory limit";
    case WASM_ERR_GLOBAL: return "malformed global";
    case WASM_ERR_EXPORT: return "malformed export";
    case WASM_ERR_OPCODE: return "opcode outside subset";
    case WASM_ERR_VALIDATE: return "validation failure";
    case WASM_ERR_NO_EXPORT: return "exported function not found";
    case WASM_ERR_ARITY: return "wrong argument count";
    case WASM_TRAP_DIV_ZERO: return "trap div";
    case WASM_TRAP_OOB: return "trap oob";
    case WASM_TRAP_CALL_DEPTH: return "limit depth";
    case WASM_TRAP_STACK_OVERFLOW: return "limit stack";
    case WASM_TRAP_LOCALS_OVERFLOW: return "limit locals";
    case WASM_TRAP_STEP_LIMIT: return "limit steps";
  }
  return "unknown error";
}

int wasm_err_is_trap(WasmErr err) {
  switch (err) {
    case WASM_TRAP_DIV_ZERO: case WASM_TRAP_OOB: case WASM_TRAP_CALL_DEPTH:
    case WASM_TRAP_STACK_OVERFLOW: case WASM_TRAP_LOCALS_OVERFLOW: case WASM_TRAP_STEP_LIMIT:
      return 1;
    case WASM_OK: case WASM_ERR_OOM: case WASM_ERR_TRUNCATED: case WASM_ERR_MAGIC:
    case WASM_ERR_SECTION: case WASM_ERR_IMPORT_REFUSED: case WASM_ERR_LEB:
    case WASM_ERR_TYPE: case WASM_ERR_MEMORY_LIMIT: case WASM_ERR_GLOBAL:
    case WASM_ERR_EXPORT: case WASM_ERR_OPCODE: case WASM_ERR_VALIDATE:
    case WASM_ERR_NO_EXPORT: case WASM_ERR_ARITY:
      return 0;
  }
  return 0;
}

static void set_err(char *eb, size_t ec, const char *msg) {
  if (eb != NULL && ec > 0u) snprintf(eb, ec, "%s", msg);
}

static int r_fail(Reader *r, WasmErr err, const char *msg) {
  if (r->err == WASM_OK) { r->err = err; set_err(r->errbuf, r->errcap, msg); }
  return 0;
}

static int get_u8(Reader *r, uint8_t *out) {
  if (r->pos >= r->end) return r_fail(r, WASM_ERR_TRUNCATED, "unexpected end of wasm");
  *out = r->buf[r->pos++];
  return 1;
}

static int get_uleb32(Reader *r, uint32_t *out) {
  uint32_t res = 0u; unsigned shift = 0u; uint8_t b = 0u;
  for (;;) {
    if (!get_u8(r, &b)) return 0;
    if (shift == 28u) {
      if ((b & 0xF0u) != 0u) return r_fail(r, WASM_ERR_LEB, "u32 LEB128 overflow");
      *out = res | ((uint32_t)(b & 0x0Fu) << 28u); return 1;
    }
    res |= (uint32_t)(b & 0x7Fu) << shift;
    if ((b & 0x80u) == 0u) { *out = res; return 1; }
    shift += 7u;
  }
}

static int get_sleb(Reader *r, unsigned bits, uint64_t *out) {
  uint64_t res = 0u;
  unsigned shift = 0u, last = bits == 32u ? 28u : 63u;
  unsigned sm = bits == 32u ? 0x08u : 0x01u, um = bits == 32u ? 0x70u : 0x7Eu, vm = bits == 32u ? 0x0Fu : 0x01u;
  uint8_t b = 0u;
  for (;;) {
    if (!get_u8(r, &b)) return 0;
    if (shift == last) {
      unsigned sign = (b & sm) != 0u ? 1u : 0u, upper = b & um;
      if ((b & 0x80u) != 0u) return r_fail(r, WASM_ERR_LEB, "signed LEB128 too long");
      if ((!sign && upper != 0u) || (sign && upper != um))
        return r_fail(r, WASM_ERR_LEB, "signed LEB128 non-canonical");
      res |= (uint64_t)(b & vm) << last;
      *out = bits == 32u ? (uint64_t)(uint32_t)res : res; return 1;
    }
    res |= (uint64_t)(b & 0x7Fu) << shift; shift += 7u;
    if ((b & 0x80u) == 0u) {
      if (shift < bits && (b & 0x40u) != 0u) res |= (~(uint64_t)0u) << shift;
      *out = bits == 32u ? (uint64_t)(uint32_t)res : res; return 1;
    }
  }
}

static int get_name(Reader *r, const unsigned char **name, uint32_t *len) {
  size_t i = 0u;
  if (!get_uleb32(r, len)) return 0;
  if (*len > r->end - r->pos) return r_fail(r, WASM_ERR_TRUNCATED, "truncated name");
  *name = r->buf + r->pos;
  r->pos += *len;
  while (i < *len) {
    unsigned lead = (*name)[i++], n, lo = 0x80u, hi = 0xBFu;
    if (lead < 0x80u) continue;
    if (lead >= 0xC2u && lead <= 0xDFu) n = 1u;
    else if (lead >= 0xE0u && lead <= 0xEFu) {
      n = 2u;
      if (lead == 0xE0u) lo = 0xA0u;
      if (lead == 0xEDu) hi = 0x9Fu;
    } else if (lead >= 0xF0u && lead <= 0xF4u) {
      n = 3u;
      if (lead == 0xF0u) lo = 0x90u;
      if (lead == 0xF4u) hi = 0x8Fu;
    } else return r_fail(r, WASM_ERR_SECTION, "invalid UTF-8 name");
    while (n-- > 0u) {
      if (i == *len || (*name)[i] < lo || (*name)[i] > hi)
        return r_fail(r, WASM_ERR_SECTION, "invalid UTF-8 name");
      i++; lo = 0x80u; hi = 0xBFu;
    }
  }
  return 1;
}

static void *grow_buf(void *ptr, uint32_t *cap, uint32_t need, size_t esz,
                      uint32_t init, Reader *r, const char *msg) {
  uint32_t nc; void *nb;
  if (need <= *cap) return ptr;
  nc = *cap == 0u ? init : *cap;
  while (nc < need) {
    if (nc > UINT32_MAX / 2u) { r_fail(r, WASM_ERR_OOM, msg); return NULL; }
    nc *= 2u;
  }
  if ((size_t)nc > SIZE_MAX / esz) { r_fail(r, WASM_ERR_OOM, msg); return NULL; }
  if ((nb = realloc(ptr, (size_t)nc * esz)) == NULL) { r_fail(r, WASM_ERR_OOM, msg); return NULL; }
  *cap = nc; return nb;
}

#define GROW_AT(arr, cap, need, init, r, msg) do { \
  if ((need) > (cap)) { \
    void *nb_ = grow_buf((arr), &(cap), (need), sizeof *(arr), (init), (r), (msg)); \
    if (nb_ == NULL) return 0; \
    (arr) = nb_; \
  } \
} while (0)

static int parse_type_section(Reader *r, WasmModule *m) {
  uint32_t count = 0u, i;
  if (!get_uleb32(r, &count)) return 0;
  if (count > (r->end - r->pos) / 3u) return r_fail(r, WASM_ERR_TRUNCATED, "truncated type section");
  if (count > 0u && (m->types = calloc(count, sizeof *m->types)) == NULL)
    return r_fail(r, WASM_ERR_OOM, "no memory for types");
  for (i = 0u; i < count; i++) {
    uint8_t form = 0u, vt = 0u; uint32_t pcnt = 0u, rcnt = 0u, k;
    m->type_count = i + 1u;
    if (!get_u8(r, &form) || form != 0x60u) return r_fail(r, WASM_ERR_TYPE, "expected 0x60");
    if (!get_uleb32(r, &pcnt)) return 0;
    if (pcnt > 1024u) return r_fail(r, WASM_ERR_TYPE, "too many function params");
    if (pcnt > r->end - r->pos) return r_fail(r, WASM_ERR_TRUNCATED, "truncated param list");
    if (pcnt > 0u && (m->types[i].params = malloc(pcnt)) == NULL)
      return r_fail(r, WASM_ERR_OOM, "no memory for params");
    m->types[i].param_count = pcnt;
    for (k = 0u; k < pcnt; k++) {
      if (!get_u8(r, &vt) || !(vt == WASM_VAL_I64 || (i == 0u && vt == WASM_VAL_I32)))
        return r_fail(r, WASM_ERR_TYPE, "bad param type");
      m->types[i].params[k] = vt;
    }
    if (!get_uleb32(r, &rcnt)) return 0;
    if (rcnt > 1u) return r_fail(r, WASM_ERR_TYPE, "multi-value returns not supported");
    m->types[i].result_count = rcnt; m->types[i].result_type = WASM_VAL_EMPTY;
    if (rcnt == 1u) {
      if (!get_u8(r, &vt) || vt != WASM_VAL_I64) return r_fail(r, WASM_ERR_TYPE, "bad result type");
      m->types[i].result_type = vt;
    }
  }
  return 1;
}

static int parse_func_section(Reader *r, WasmModule *m) {
  uint32_t count = 0u, i, tidx = 0u;
  if (!get_uleb32(r, &count)) return 0;
  if (count > r->end - r->pos) return r_fail(r, WASM_ERR_TRUNCATED, "truncated function section");
  if (count > 0u && (m->funcs = calloc(count, sizeof *m->funcs)) == NULL)
    return r_fail(r, WASM_ERR_OOM, "no memory for functions");
  for (i = 0u; i < count; i++) {
    if (!get_uleb32(r, &tidx)) return 0;
    if (tidx >= m->type_count) return r_fail(r, WASM_ERR_TYPE, "func type OOB");
    m->funcs[i].type_idx = tidx; m->funcs[i].param_count = m->types[tidx].param_count;
    m->funcs[i].result_count = m->types[tidx].result_count;
  }
  m->func_count = count;
  return 1;
}

static int parse_memory_section(Reader *r, WasmModule *m) {
  uint32_t count = 0u, min_p = 0u, max_p = 0u; uint8_t flags = 0u;
  if (!get_uleb32(r, &count)) return 0;
  if (count != 1u) return r_fail(r, WASM_ERR_MEMORY_LIMIT, "memory count must be 1");
  if (!get_u8(r, &flags) || !get_uleb32(r, &min_p)) return 0;
  if (flags != 0x01u) return r_fail(r, WASM_ERR_MEMORY_LIMIT, "memory must declare max == min");
  if (!get_uleb32(r, &max_p)) return 0;
  if (max_p != min_p) return r_fail(r, WASM_ERR_MEMORY_LIMIT, "memory max != min");
  if (min_p > WASM_PAGES_MAX) return r_fail(r, WASM_ERR_MEMORY_LIMIT, "memory exceeds page cap");
  m->has_memory = 1; m->mem_pages = min_p;
  return 1;
}

static int parse_global_section(Reader *r, WasmModule *m) {
  uint32_t count = 0u, i;
  if (!get_uleb32(r, &count)) return 0;
  if (count != 1u) return r_fail(r, WASM_ERR_GLOBAL, "global count must be 1");
  if (count > (r->end - r->pos) / 5u) return r_fail(r, WASM_ERR_TRUNCATED, "truncated global section");
  if ((m->globals = calloc(count, sizeof *m->globals)) == NULL)
    return r_fail(r, WASM_ERR_OOM, "no memory for globals");
  for (i = 0u; i < count; i++) {
    uint8_t vt = 0u, mut = 0u, op = 0u, end_op = 0u; uint64_t init_v = 0u;
    if (!get_u8(r, &vt) || vt != WASM_VAL_I64) return r_fail(r, WASM_ERR_GLOBAL, "global must be i64");
    if (!get_u8(r, &mut) || mut != 1u) return r_fail(r, WASM_ERR_GLOBAL, "global must be mutable");
    if (!get_u8(r, &op)) return 0;
    if (op == (uint8_t)WI_OP_I64_CONST) { if (!get_sleb(r, 64u, &init_v)) return 0; }
    else return r_fail(r, WASM_ERR_GLOBAL, "unsupported global init expr");
    if (!get_u8(r, &end_op) || end_op != (uint8_t)WI_OP_END)
      return r_fail(r, WASM_ERR_GLOBAL, "global init missing end");
    m->globals[i].val_type = vt; m->globals[i].mut = mut; m->globals[i].init = init_v;
  }
  m->global_count = count;
  return 1;
}

static int parse_export_section(Reader *r, WasmModule *m) {
  uint32_t count = 0u, i;
  if (!get_uleb32(r, &count)) return 0;
  if (count > (r->end - r->pos) / 3u) return r_fail(r, WASM_ERR_TRUNCATED, "truncated export section");
  if (count > 0u && (m->exports = calloc(count, sizeof *m->exports)) == NULL)
    return r_fail(r, WASM_ERR_OOM, "no memory for exports");
  for (i = 0u; i < count; i++) {
    const unsigned char *name;
    uint32_t nlen = 0u, idx = 0u, j; uint8_t kind = 0u;
    if (!get_name(r, &name, &nlen)) return 0;
    m->exports[i].name = name;
    m->exports[i].name_len = nlen;
    for (j = 0u; j < i; j++)
      if (m->exports[j].name_len == nlen && memcmp(m->exports[j].name, name, nlen) == 0)
        return r_fail(r, WASM_ERR_EXPORT, "duplicate export name");
    if (!get_u8(r, &kind) || !get_uleb32(r, &idx)) return 0;
    m->exports[i].kind = kind; m->exports[i].idx = idx;
    if (kind == 0u) { if (idx >= m->func_count) return r_fail(r, WASM_ERR_EXPORT, "export func OOB"); }
    else if (kind == 2u) {
      if (!m->has_memory || idx != 0u) return r_fail(r, WASM_ERR_EXPORT, "bad memory export");
      m->memory_exported = 1;
    } else if (kind == 3u) { if (idx >= m->global_count) return r_fail(r, WASM_ERR_EXPORT, "export global OOB"); }
    else return r_fail(r, WASM_ERR_EXPORT, "unsupported export kind");
  }
  m->export_count = count;
  return 1;
}

static int parse_code_section(Reader *r, WasmModule *m) {
  uint32_t count = 0u, i, bsize = 0u;
  if (!get_uleb32(r, &count)) return 0;
  if (count != m->func_count) return r_fail(r, WASM_ERR_SECTION, "code/func count mismatch");
  for (i = 0u; i < count; i++) {
    if (!get_uleb32(r, &bsize)) return 0;
    if (bsize > r->end - r->pos) return r_fail(r, WASM_ERR_TRUNCATED, "truncated function body");
    m->funcs[i].body_off = r->pos; m->funcs[i].body_len = (size_t)bsize; r->pos += (size_t)bsize;
  }
  return 1;
}

static void free_func_code(WasmFunc *fn) {
  free(fn->code); fn->code = NULL; fn->code_len = fn->code_cap = 0u;
  free(fn->u64_pool); fn->u64_pool = NULL; fn->u64_len = fn->u64_cap = 0u;
  free(fn->br_targets); fn->br_targets = NULL; fn->br_tlen = fn->br_tcap = 0u;
  free(fn->br_tables); fn->br_tables = NULL; fn->br_tablen = fn->br_tabcap = 0u;
}

void wasm_module_free(WasmModule *m) {
  uint32_t i;
  if (m == NULL) return;
  for (i = 0u; i < m->type_count; i++) free(m->types[i].params);
  free(m->types);
  for (i = 0u; i < m->func_count; i++) free_func_code(&m->funcs[i]);
  free(m->funcs); free(m->globals);
  free(m->exports); free(m->raw); free(m);
}

WasmErr wasm_module_load(const unsigned char *bytes, size_t len, WasmModule **out,
                         char *errbuf, size_t errcap) {
  static const unsigned char hdr[8] = {0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00};
  WasmModule *m; Reader r; uint8_t prev_sec = 0u; int saw_code = 0;
  init_op_table(); *out = NULL;
  if (len < sizeof hdr) { set_err(errbuf, errcap, "short wasm header"); return WASM_ERR_TRUNCATED; }
  if (memcmp(bytes, hdr, sizeof hdr) != 0) { set_err(errbuf, errcap, "bad magic"); return WASM_ERR_MAGIC; }
  m = calloc(1u, sizeof *m);
  if (m == NULL || (m->raw = malloc(len)) == NULL) {
    free(m); set_err(errbuf, errcap, "out of memory"); return WASM_ERR_OOM;
  }
  memcpy(m->raw, bytes, len); m->raw_len = len;
  r.buf = m->raw; r.pos = sizeof hdr; r.end = len; r.err = WASM_OK; r.errbuf = errbuf; r.errcap = errcap;
  while (r.pos < r.end) {
    uint8_t id = 0u; uint32_t ssize = 0u; size_t outer_end = r.end; int ok = 1;
    if (!get_u8(&r, &id) || !get_uleb32(&r, &ssize)) { wasm_module_free(m); return r.err; }
    if (ssize > r.end - r.pos) { r_fail(&r, WASM_ERR_TRUNCATED, "section OOB"); wasm_module_free(m); return r.err; }
    if (id == 0u) { r_fail(&r, WASM_ERR_SECTION, "unsupported section id"); wasm_module_free(m); return r.err; }
    if (id <= prev_sec) { r_fail(&r, WASM_ERR_SECTION, "section order"); wasm_module_free(m); return r.err; }
    prev_sec = id;
    r.end = r.pos + (size_t)ssize;
    if (id == 1u) ok = parse_type_section(&r, m);
    else if (id == 2u) ok = r_fail(&r, WASM_ERR_IMPORT_REFUSED, "import section is forbidden");
    else if (id == 3u) ok = parse_func_section(&r, m);
    else if (id == 5u) ok = parse_memory_section(&r, m);
    else if (id == 6u) ok = parse_global_section(&r, m);
    else if (id == 7u) ok = parse_export_section(&r, m);
    else if (id == 10u) { saw_code = 1; ok = parse_code_section(&r, m); }
    else ok = r_fail(&r, WASM_ERR_SECTION, "unsupported section id");
    if (!ok || r.pos != r.end) {
      if (ok) r_fail(&r, WASM_ERR_SECTION, "section length mismatch");
      wasm_module_free(m); return r.err;
    }
    r.end = outer_end;
  }
  if (!m->has_memory) {
    set_err(errbuf, errcap, "missing memory section"); wasm_module_free(m); return WASM_ERR_MEMORY_LIMIT;
  }
  if (m->global_count != 1u) {
    set_err(errbuf, errcap, "missing global section"); wasm_module_free(m); return WASM_ERR_GLOBAL;
  }
  if (m->func_count > 0u && !saw_code) {
    set_err(errbuf, errcap, "missing code section"); wasm_module_free(m); return WASM_ERR_SECTION;
  }
  *out = m; return WASM_OK;
}

static int emit_insn(WasmFunc *fn, Reader *r, BcOp op, uint8_t aux, uint16_t sp_to,
                     uint32_t imm, uint32_t *pc_out) {
  GROW_AT(fn->code, fn->code_cap, fn->code_len + 1u, 64u, r, "OOM bytecode");
  if (pc_out != NULL) *pc_out = fn->code_len;
  fn->code[fn->code_len].op = (uint8_t)op; fn->code[fn->code_len].aux = aux;
  fn->code[fn->code_len].sp_to = sp_to; fn->code[fn->code_len].imm = imm;
  fn->code_len++; return 1;
}

static int add_u64_const(WasmFunc *fn, Reader *r, uint64_t val, uint32_t *idx_out) {
  GROW_AT(fn->u64_pool, fn->u64_cap, fn->u64_len + 1u, 16u, r, "OOM const pool");
  *idx_out = fn->u64_len; fn->u64_pool[fn->u64_len++] = val; return 1;
}

static int add_br_target(WasmFunc *fn, Reader *r, uint32_t pc, uint16_t sp_to,
                         uint8_t is_ret, uint32_t *idx_out) {
  GROW_AT(fn->br_targets, fn->br_tcap, fn->br_tlen + 1u, 32u, r, "OOM br targets");
  *idx_out = fn->br_tlen; fn->br_targets[fn->br_tlen].pc = pc; fn->br_targets[fn->br_tlen].sp_to = sp_to;
  fn->br_targets[fn->br_tlen].is_ret = is_ret; fn->br_targets[fn->br_tlen].pad = 0u;
  fn->br_tlen++; return 1;
}

static int add_br_table(WasmFunc *fn, Reader *r, uint32_t start, uint32_t count, uint32_t *idx_out) {
  GROW_AT(fn->br_tables, fn->br_tabcap, fn->br_tablen + 1u, 8u, r, "OOM br tables");
  *idx_out = fn->br_tablen; fn->br_tables[fn->br_tablen].start = start;
  fn->br_tables[fn->br_tablen].count = count; fn->br_tablen++; return 1;
}

static int ts_push(TypeStack *ts, Reader *r, uint8_t vt) {
  if (ts->sp >= WASM_VSTACK_CAP) return r_fail(r, WASM_ERR_VALIDATE, "static stack too deep");
  GROW_AT(ts->types, ts->cap, ts->sp + 1u, 64u, r, "OOM type stack");
  ts->types[ts->sp++] = vt;
  return 1;
}

/* At the floor of an unreachable block, a missing operand has unknown type. */
static int ts_pop_type(TypeStack *ts, Reader *r, const CtrlFrame *cf, uint8_t *type) {
  if (ts->sp == cf->start_sp) {
    if (!cf->unreachable) return r_fail(r, WASM_ERR_VALIDATE, "value stack underflow");
    *type = WASM_VAL_EMPTY;
  } else *type = ts->types[--ts->sp];
  return 1;
}

static int ts_pop(TypeStack *ts, Reader *r, const CtrlFrame *cf, uint8_t expect) {
  uint8_t type;
  if (!ts_pop_type(ts, r, cf, &type)) return 0;
  if (type != WASM_VAL_EMPTY && type != expect)
    return r_fail(r, WASM_ERR_VALIDATE, "operand type mismatch");
  return 1;
}

static void ts_unreachable(TypeStack *ts, CtrlFrame *cf) {
  ts->sp = cf->start_sp;
  cf->unreachable = 1u;
}

static uint8_t target_arity(const CtrlFrame *cf) { return cf->kind == CTRL_LOOP ? 0u : cf->arity; }

static int read_blocktype(Reader *r, uint8_t *ar, uint8_t *rt) {
  uint8_t bt = 0u;
  if (!get_u8(r, &bt)) return 0;
  if (bt == WASM_VAL_EMPTY) { *ar = 0u; *rt = WASM_VAL_EMPTY; return 1; }
  return r_fail(r, WASM_ERR_TYPE, "unsupported block type");
}

static int push_ctrl(CtrlFrame *ctrl, uint32_t *cd, uint32_t *mcd, uint8_t kind, uint8_t ar,
                     uint8_t rt, uint8_t outer_dead, uint32_t sp, uint32_t pc, uint32_t if_pc, Reader *r) {
  CtrlFrame *nf;
  if (*cd >= WASM_CTRL_DEPTH_MAX) return r_fail(r, WASM_ERR_VALIDATE, "control too deep");
  if (sp > UINT16_MAX) return r_fail(r, WASM_ERR_VALIDATE, "static stack too deep");
  nf = &ctrl[(*cd)++];
  nf->kind = kind; nf->arity = ar; nf->res_type = rt; nf->unreachable = 0u; nf->outer_dead = outer_dead;
  nf->has_else = 0u; nf->start_sp = sp; nf->start_pc = pc; nf->if_pc = if_pc;
  nf->else_pc = nf->patch_head = nf->bt_head = PATCH_NONE;
  if (*cd > *mcd) *mcd = *cd;
  return 1;
}

static int emit_branch(WasmFunc *fn, Reader *r, CtrlFrame *tf, uint32_t sp, int cond, uint8_t tar) {
  uint32_t bpc = 0u; BcOp bop;
  if (tf->kind == CTRL_FUNC)
    return emit_insn(fn, r, cond ? BC_BR_IF : BC_RETURN,
                     cond ? (uint8_t)(tar | BR_AUX_RET) : tar, 0u, 0u, NULL);
  bop = cond ? BC_BR_IF : ((tar == 0u && sp == tf->start_sp) ? BC_JMP : BC_BR);
  if (tf->kind == CTRL_LOOP) return emit_insn(fn, r, bop, tar, (uint16_t)tf->start_sp, tf->start_pc, NULL);
  if (!emit_insn(fn, r, bop, tar, (uint16_t)tf->start_sp, tf->patch_head, &bpc)) return 0;
  tf->patch_head = bpc; return 1;
}

static int decode_un_op(WasmFunc *fn, TypeStack *ts, Reader *r, const CtrlFrame *cf,
                        int reach, uint8_t pt, uint8_t rt, BcOp bop) {
  return ts_pop(ts, r, cf, pt) && ts_push(ts, r, rt) &&
         (!reach || emit_insn(fn, r, bop, 0u, 0u, 0u, NULL));
}

static int decode_bin_i64(WasmFunc *fn, TypeStack *ts, Reader *r, const CtrlFrame *cf,
                          int reach, uint8_t rt, BcOp bop) {
  return ts_pop(ts, r, cf, WASM_VAL_I64) && ts_pop(ts, r, cf, WASM_VAL_I64) &&
         ts_push(ts, r, rt) && (!reach || emit_insn(fn, r, bop, 0u, 0u, 0u, NULL));
}

static int parse_func_locals(Reader *r, const FuncType *ft, uint32_t *tot_out, uint8_t **lt_out) {
  uint32_t ng = 0u, g, total = ft->param_count, pos = ft->param_count;
  size_t save; uint8_t *lt = NULL;
  if (!get_uleb32(r, &ng)) return 0;
  save = r->pos;
  for (g = 0u; g < ng; g++) {
    uint32_t cnt = 0u; uint8_t vt = 0u;
    if (!get_uleb32(r, &cnt) || !get_u8(r, &vt)) return 0;
    if (vt != WASM_VAL_I64) return r_fail(r, WASM_ERR_TYPE, "unsupported local type");
    if (cnt > WASM_LOCALS_CAP || total > WASM_LOCALS_CAP - cnt)
      return r_fail(r, WASM_ERR_VALIDATE, "too many locals");
    total += cnt;
  }
  if (total > 0u && (lt = malloc(total)) == NULL) return r_fail(r, WASM_ERR_OOM, "OOM locals");
  if (ft->param_count > 0u) memcpy(lt, ft->params, ft->param_count);
  r->pos = save;
  for (g = 0u; g < ng; g++) {
    uint32_t cnt = 0u; uint8_t vt = 0u;
    if (!get_uleb32(r, &cnt) || !get_u8(r, &vt)) { free(lt); return 0; }
    if (cnt > 0u) { memset(lt + pos, vt, cnt); pos += cnt; }
  }
  *tot_out = total; *lt_out = lt; return 1;
}

static int decode_br_table(WasmFunc *fn, Reader *r, CtrlFrame *ctrl, uint32_t cdepth, int reach,
                           TypeStack *ts, uint32_t **lbl_buf, uint32_t *lbl_cap) {
  CtrlFrame *cf = &ctrl[cdepth - 1u], *def_tf;
  uint32_t cnt = 0u, k; uint8_t tar0, rt0;
  if (!get_uleb32(r, &cnt)) return 0;
  if (cnt > 65535u) return r_fail(r, WASM_ERR_VALIDATE, "br_table too large");
  GROW_AT(*lbl_buf, *lbl_cap, cnt + 1u, 16u, r, "OOM br_table labels");
  for (k = 0u; k <= cnt; k++) {
    if (!get_uleb32(r, &(*lbl_buf)[k])) return 0;
    if ((*lbl_buf)[k] >= cdepth) return r_fail(r, WASM_ERR_VALIDATE, "br_table label OOB");
  }
  def_tf = &ctrl[cdepth - 1u - (*lbl_buf)[cnt]]; tar0 = target_arity(def_tf); rt0 = def_tf->res_type;
  for (k = 0u; k < cnt; k++) {
    CtrlFrame *tk = &ctrl[cdepth - 1u - (*lbl_buf)[k]];
    if (target_arity(tk) != tar0 || (tar0 == 1u && tk->res_type != rt0))
      return r_fail(r, WASM_ERR_VALIDATE, "br_table type mismatch");
  }
  if (!ts_pop(ts, r, cf, WASM_VAL_I32)) return 0;
  if (tar0 == 1u && !ts_pop(ts, r, cf, rt0)) return 0;
  if (reach) {
    uint32_t start_ti = fn->br_tlen, tab_idx = 0u;
    for (k = 0u; k <= cnt; k++) {
      CtrlFrame *tk = &ctrl[cdepth - 1u - (*lbl_buf)[k]]; uint32_t ti = 0u;
      if (tk->kind == CTRL_FUNC) { if (!add_br_target(fn, r, 0u, 0u, 1u, &ti)) return 0; }
      else if (tk->kind == CTRL_LOOP) {
        if (!add_br_target(fn, r, tk->start_pc, (uint16_t)tk->start_sp, 0u, &ti)) return 0;
      } else {
        if (!add_br_target(fn, r, tk->bt_head, (uint16_t)tk->start_sp, 0u, &ti)) return 0;
        tk->bt_head = ti;
      }
    }
    if (!add_br_table(fn, r, start_ti, cnt, &tab_idx) ||
        !emit_insn(fn, r, BC_BR_TABLE, tar0, 0u, tab_idx, NULL)) return 0;
  }
  ts_unreachable(ts, cf);
  return 1;
}

static WasmErr decode_func(WasmModule *m, uint32_t fidx, char *errbuf, size_t errcap) {
  WasmFunc *fn = &m->funcs[fidx];
  const FuncType *ft = &m->types[fn->type_idx];
  Reader r;
  uint32_t total_locals = 0u, cdepth = 0u, max_cd = 0u, lbl_cap = 0u;
  uint8_t *lt = NULL; CtrlFrame *ctrl = NULL;
  TypeStack ts = {NULL, 0u, 0u, 0u}; uint32_t *lbl_buf = NULL; int ok;

  if (fn->decoded) return WASM_OK;
  r.buf = m->raw; r.pos = fn->body_off; r.end = fn->body_off + fn->body_len;
  r.err = WASM_OK; r.errbuf = errbuf; r.errcap = errcap;
  ok = parse_func_locals(&r, ft, &total_locals, &lt);
  if (ok && (ctrl = calloc(WASM_CTRL_DEPTH_MAX, sizeof *ctrl)) == NULL)
    ok = r_fail(&r, WASM_ERR_OOM, "OOM control stack");
  if (ok) ok = push_ctrl(ctrl, &cdepth, &max_cd, CTRL_FUNC, (uint8_t)ft->result_count,
                         ft->result_type, 0u, 0u, 0u, PATCH_NONE, &r);

  while (ok && cdepth > 0u) {
    uint8_t rb = 0u; RawOp op; CtrlFrame *cf = &ctrl[cdepth - 1u];
    int reach = !cf->unreachable && !cf->outer_dead;
    if (!get_u8(&r, &rb)) { ok = 0; break; }
    if (!op_known[rb]) {
      char msg[64]; snprintf(msg, sizeof msg, "opcode 0x%02X outside subset", (unsigned)rb);
      ok = r_fail(&r, WASM_ERR_OPCODE, msg); break;
    }
    op = (RawOp)rb;

    switch (op) {
      case WI_OP_BLOCK: case WI_OP_LOOP: case WI_OP_IF: {
        uint8_t ar = 0u, rt = WASM_VAL_EMPTY, kind; uint32_t jz_pc = PATCH_NONE;
        ok = read_blocktype(&r, &ar, &rt);
        if (ok && op == WI_OP_IF)
          ok = ts_pop(&ts, &r, cf, WASM_VAL_I32) &&
               (!reach || emit_insn(fn, &r, BC_JZ, 0u, 0u, PATCH_NONE, &jz_pc));
        kind = op == WI_OP_LOOP ? CTRL_LOOP : (op == WI_OP_IF ? CTRL_IF : CTRL_BLOCK);
        if (ok) ok = push_ctrl(ctrl, &cdepth, &max_cd, kind, ar, rt, (uint8_t)!reach,
                               ts.sp, fn->code_len, jz_pc, &r);
        break;
      }
      case WI_OP_ELSE:
        if (cf->kind != CTRL_IF || cf->has_else) { ok = r_fail(&r, WASM_ERR_VALIDATE, "bad else"); break; }
        if (cf->arity == 1u) ok = ts_pop(&ts, &r, cf, cf->res_type);
        if (ok && ts.sp != cf->start_sp) ok = r_fail(&r, WASM_ERR_VALIDATE, "stack mismatch else");
        if (ok && reach) ok = emit_insn(fn, &r, BC_JMP, 0u, 0u, PATCH_NONE, &cf->else_pc);
        if (ok) {
          if (cf->if_pc != PATCH_NONE) fn->code[cf->if_pc].imm = fn->code_len;
          cf->has_else = 1u; cf->unreachable = 0u;
        }
        break;
      case WI_OP_END: {
        uint32_t end_pc, p;
        if (cf->kind == CTRL_IF && !cf->has_else && cf->arity != 0u) {
          ok = r_fail(&r, WASM_ERR_VALIDATE, "if without else must be empty"); break;
        }
        if (cf->arity == 1u) ok = ts_pop(&ts, &r, cf, cf->res_type);
        if (ok && ts.sp != cf->start_sp) ok = r_fail(&r, WASM_ERR_VALIDATE, "stack mismatch end");
        if (ok && reach && cf->kind == CTRL_FUNC) ok = emit_insn(fn, &r, BC_RETURN, cf->arity, 0u, 0u, NULL);
        if (!ok) break;
        end_pc = fn->code_len;
        if (cf->kind == CTRL_IF) {
          if (!cf->has_else && cf->if_pc != PATCH_NONE) fn->code[cf->if_pc].imm = end_pc;
          if (cf->else_pc != PATCH_NONE) fn->code[cf->else_pc].imm = end_pc;
        }
        for (p = cf->patch_head; p != PATCH_NONE; ) { uint32_t nx = fn->code[p].imm; fn->code[p].imm = end_pc; p = nx; }
        for (p = cf->bt_head; p != PATCH_NONE; ) { uint32_t nx = fn->br_targets[p].pc; fn->br_targets[p].pc = end_pc; p = nx; }
        if (cf->kind != CTRL_FUNC && cf->arity == 1u) ok = ts_push(&ts, &r, cf->res_type);
        cdepth--; break;
      }
      case WI_OP_BR: case WI_OP_BR_IF: {
        uint32_t lbl = 0u; CtrlFrame *tf; uint8_t tar; int cond = (op == WI_OP_BR_IF);
        if (!get_uleb32(&r, &lbl)) { ok = 0; break; }
        if (lbl >= cdepth) { ok = r_fail(&r, WASM_ERR_VALIDATE, "branch label OOB"); break; }
        tf = &ctrl[cdepth - 1u - lbl]; tar = target_arity(tf);
        if (cond) ok = ts_pop(&ts, &r, cf, WASM_VAL_I32);
        if (ok && tar == 1u) {
          ok = ts_pop(&ts, &r, cf, tf->res_type);
          if (ok && cond) ok = ts_push(&ts, &r, tf->res_type);
        }
        if (ok && reach) ok = emit_branch(fn, &r, tf, ts.sp, cond, tar);
        if (!cond) ts_unreachable(&ts, cf);
        break;
      }
      case WI_OP_BR_TABLE: ok = decode_br_table(fn, &r, ctrl, cdepth, reach, &ts, &lbl_buf, &lbl_cap); break;
      case WI_OP_RETURN:
        if (ft->result_count == 1u) ok = ts_pop(&ts, &r, cf, ft->result_type);
        if (ok && reach) ok = emit_insn(fn, &r, BC_RETURN, (uint8_t)ft->result_count, 0u, 0u, NULL);
        ts_unreachable(&ts, cf);
        break;
      case WI_OP_CALL: {
        uint32_t cidx = 0u, k; const FuncType *ct;
        if (!get_uleb32(&r, &cidx)) { ok = 0; break; }
        if (cidx >= m->func_count) { ok = r_fail(&r, WASM_ERR_VALIDATE, "call idx OOB"); break; }
        ct = &m->types[m->funcs[cidx].type_idx];
        for (k = ct->param_count; k > 0u && ok; k--) ok = ts_pop(&ts, &r, cf, ct->params[k - 1u]);
        if (ok && ct->result_count == 1u) ok = ts_push(&ts, &r, ct->result_type);
        if (ok && reach) ok = emit_insn(fn, &r, BC_CALL, 0u, 0u, cidx, NULL);
        break;
      }
      case WI_OP_SELECT: {
        uint8_t t2, t1;
        ok = ts_pop(&ts, &r, cf, WASM_VAL_I32) &&
             ts_pop_type(&ts, &r, cf, &t2) && ts_pop_type(&ts, &r, cf, &t1);
        if (ok && t1 != t2 && t1 != WASM_VAL_EMPTY && t2 != WASM_VAL_EMPTY)
          ok = r_fail(&r, WASM_ERR_VALIDATE, "select type mismatch");
        if (ok) ok = ts_push(&ts, &r, t1 != WASM_VAL_EMPTY ? t1 : t2);
        if (ok && reach) ok = emit_insn(fn, &r, BC_SELECT, 0u, 0u, 0u, NULL);
        break;
      }
      case WI_OP_LOCAL_GET: case WI_OP_LOCAL_SET: case WI_OP_LOCAL_TEE: {
        uint32_t li = 0u; BcOp bc;
        if (!get_uleb32(&r, &li)) { ok = 0; break; }
        if (li >= total_locals) { ok = r_fail(&r, WASM_ERR_VALIDATE, "local idx OOB"); break; }
        if (op != WI_OP_LOCAL_GET) ok = ts_pop(&ts, &r, cf, lt[li]);
        if (ok && op != WI_OP_LOCAL_SET) ok = ts_push(&ts, &r, lt[li]);
        bc = op == WI_OP_LOCAL_GET ? BC_LOCAL_GET : (op == WI_OP_LOCAL_SET ? BC_LOCAL_SET : BC_LOCAL_TEE);
        if (ok && reach) ok = emit_insn(fn, &r, bc, 0u, 0u, li, NULL);
        break;
      }
      case WI_OP_GLOBAL_GET: case WI_OP_GLOBAL_SET: {
        uint32_t gi = 0u;
        if (!get_uleb32(&r, &gi)) { ok = 0; break; }
        if (gi >= m->global_count || (op == WI_OP_GLOBAL_SET && !m->globals[gi].mut)) {
          ok = r_fail(&r, WASM_ERR_VALIDATE, "bad global index"); break;
        }
        if (op == WI_OP_GLOBAL_GET) ok = ts_push(&ts, &r, m->globals[gi].val_type);
        else ok = ts_pop(&ts, &r, cf, m->globals[gi].val_type);
        if (ok && reach)
          ok = emit_insn(fn, &r, op == WI_OP_GLOBAL_GET ? BC_GLOBAL_GET : BC_GLOBAL_SET, 0u, 0u, gi, NULL);
        break;
      }
      case WI_OP_I64_LOAD: case WI_OP_I64_STORE: {
        uint32_t al = 0u, off = 0u;
        if (!get_uleb32(&r, &al) || !get_uleb32(&r, &off)) { ok = 0; break; }
        if (!m->has_memory || al > 3u) { ok = r_fail(&r, WASM_ERR_VALIDATE, "bad memory access"); break; }
        if (op == WI_OP_I64_STORE) ok = ts_pop(&ts, &r, cf, WASM_VAL_I64);
        if (ok) ok = ts_pop(&ts, &r, cf, WASM_VAL_I32);
        if (ok && op == WI_OP_I64_LOAD) ok = ts_push(&ts, &r, WASM_VAL_I64);
        if (ok && reach)
          ok = emit_insn(fn, &r, op == WI_OP_I64_LOAD ? BC_I64_LOAD : BC_I64_STORE, 0u, 0u, off, NULL);
        break;
      }
      case WI_OP_I32_CONST: {
        uint64_t v = 0u; ok = get_sleb(&r, 32u, &v);
        if (ok) ok = ts_push(&ts, &r, WASM_VAL_I32);
        if (ok && reach) ok = emit_insn(fn, &r, BC_I32_CONST, 0u, 0u, (uint32_t)v, NULL);
        break;
      }
      case WI_OP_I64_CONST: {
        uint64_t v = 0u; ok = get_sleb(&r, 64u, &v);
        if (ok) ok = ts_push(&ts, &r, WASM_VAL_I64);
        if (ok && reach) {
          if (v <= 0xFFFFFFFFull) ok = emit_insn(fn, &r, BC_I64_CONST32, 0u, 0u, (uint32_t)v, NULL);
          else {
            uint32_t pi = 0u;
            ok = add_u64_const(fn, &r, v, &pi) && emit_insn(fn, &r, BC_I64_CONST64, 0u, 0u, pi, NULL);
          }
        }
        break;
      }
      case WI_OP_I64_EQZ:
        ok = decode_un_op(fn, &ts, &r, cf, reach, WASM_VAL_I64, WASM_VAL_I32, BC_I64_EQZ);
        break;
      case WI_OP_I64_EQ: case WI_OP_I64_LT_U: case WI_OP_I64_LE_U: case WI_OP_I64_GE_U:
        ok = decode_bin_i64(fn, &ts, &r, cf, reach, WASM_VAL_I32, (BcOp)op_bin_bc[rb]);
        break;
      case WI_OP_I64_ADD: case WI_OP_I64_SUB: case WI_OP_I64_MUL: case WI_OP_I64_DIV_U:
      case WI_OP_I64_REM_U: case WI_OP_I64_AND: case WI_OP_I64_OR: case WI_OP_I64_XOR:
      case WI_OP_I64_SHL: case WI_OP_I64_SHR_U:
        ok = decode_bin_i64(fn, &ts, &r, cf, reach, WASM_VAL_I64, (BcOp)op_bin_bc[rb]);
        break;
      case WI_OP_I32_WRAP_I64:
        ok = decode_un_op(fn, &ts, &r, cf, reach, WASM_VAL_I64, WASM_VAL_I32, BC_I32_WRAP_I64);
        break;
      case WI_OP_I64_EXTEND_I32_U:
        ok = decode_un_op(fn, &ts, &r, cf, reach, WASM_VAL_I32, WASM_VAL_I64, BC_I64_EXTEND_I32_U);
        break;
    }
    if (reach && ts.sp > ts.max_sp) ts.max_sp = ts.sp;
  }

  if (ok && r.pos != r.end) ok = r_fail(&r, WASM_ERR_VALIDATE, "trailing bytes in body");
  free(lt); free(ctrl); free(ts.types); free(lbl_buf);
  if (!ok) { free_func_code(fn); return r.err; }
  fn->total_locals = total_locals; fn->max_stack = ts.max_sp; fn->max_ctrl = max_cd;
  fn->decoded = 1; return WASM_OK;
}

WasmErr wasm_module_validate_all(WasmModule *m, uint32_t *mc_out, char *eb, size_t ec) {
  uint32_t i, mc = 0u;
  for (i = 0u; i < m->func_count; i++) {
    WasmErr err = decode_func(m, i, eb, ec);
    if (err != WASM_OK) return err;
    if (m->funcs[i].max_ctrl > mc) mc = m->funcs[i].max_ctrl;
  }
  m->validated = 1;
  if (mc_out != NULL) *mc_out = mc;
  return WASM_OK;
}

void wasm_module_info(const WasmModule *m, WasmInfo *info) {
  info->type_count = m->type_count; info->func_count = m->func_count;
  info->export_count = m->export_count; info->global_count = m->global_count;
  info->mem_pages = m->mem_pages; info->has_memory = m->has_memory;
  info->memory_exported = m->memory_exported;
}

WasmErr wasm_instance_new(WasmModule *m, WasmInstance **out) {
  WasmInstance *inst; uint32_t i;
  *out = NULL;
  if (!m->validated) {
    WasmErr verr = wasm_module_validate_all(m, NULL, NULL, 0u);
    if (verr != WASM_OK) return verr;
  }
  if ((inst = calloc(1u, sizeof *inst)) == NULL) return WASM_ERR_OOM;
  inst->mod = m; inst->host_le = detect_little_endian();
  if (m->has_memory && m->mem_pages > 0u) {
    inst->mem = calloc((size_t)m->mem_pages * (WASM_PAGE_BYTES / 8u), sizeof(uint64_t));
    if (inst->mem == NULL) { free(inst); return WASM_ERR_OOM; }
    inst->mem_bytes = (size_t)m->mem_pages * WASM_PAGE_BYTES;
  }
  inst->vstack = malloc((size_t)WASM_VSTACK_CAP * sizeof(uint64_t));
  inst->lstack = malloc((size_t)WASM_LSTACK_CAP * sizeof(uint64_t));
  inst->frames = malloc((size_t)WASM_CALL_DEPTH_MAX * sizeof(CallFrame));
  if (inst->vstack == NULL || inst->lstack == NULL || inst->frames == NULL) {
    wasm_instance_free(inst); return WASM_ERR_OOM;
  }
  for (i = 0u; i < m->global_count; i++) inst->globals[i] = m->globals[i].init;
  *out = inst; return WASM_OK;
}

void wasm_instance_free(WasmInstance *inst) {
  if (inst == NULL) return;
  free(inst->mem); free(inst->vstack); free(inst->lstack); free(inst->frames); free(inst);
}

static void erase_bytes(void *p, size_t n) {
  volatile unsigned char *b = p;
  while (n) { *b++ = 0; n--; }
}

void wasm_instance_dispose(WasmInstance *inst) {
  if (inst == NULL) return;
  erase_bytes(inst->mem, inst->mem_bytes);
  erase_bytes(inst->vstack, WASM_VSTACK_CAP * sizeof *inst->vstack);
  erase_bytes(inst->lstack, WASM_LSTACK_CAP * sizeof *inst->lstack);
  erase_bytes(inst->frames, WASM_CALL_DEPTH_MAX * sizeof *inst->frames);
  free(inst->mem); free(inst->vstack); free(inst->lstack); free(inst->frames);
  erase_bytes(inst, sizeof *inst);
  free(inst);
}

static uint64_t load_u64_le(const uint64_t *mem, size_t mb, uint64_t ea, int le, int *ok) {
  const unsigned char *p; uint64_t v = 0u; unsigned k;
  if (mb < 8u || ea > (uint64_t)mb - 8u) { *ok = 0; return 0u; }
  *ok = 1;
  if (le && (ea & 7u) == 0u) return mem[ea >> 3u];
  p = (const unsigned char *)mem + (size_t)ea;
  for (k = 0u; k < 8u; k++) v |= (uint64_t)p[k] << (8u * k);
  return v;
}

static int store_u64_le(uint64_t *mem, size_t mb, uint64_t ea, uint64_t v, int le) {
  unsigned char *p; unsigned k;
  if (mb < 8u || ea > (uint64_t)mb - 8u) return 0;
  if (le && (ea & 7u) == 0u) { mem[ea >> 3u] = v; return 1; }
  p = (unsigned char *)mem + (size_t)ea;
  for (k = 0u; k < 8u; k++) p[k] = (unsigned char)((v >> (8u * k)) & 0xFFu);
  return 1;
}

WasmErr wasm_mem_write_u64s(WasmInstance *inst, uint64_t off, const uint64_t *w, size_t n) {
  size_t i;
  if (n > inst->mem_bytes / 8u || off > (uint64_t)inst->mem_bytes - 8u * (uint64_t)n) return WASM_TRAP_OOB;
  for (i = 0u; i < n; i++)
    if (!store_u64_le(inst->mem, inst->mem_bytes, off + 8u * (uint64_t)i, w[i], inst->host_le))
      return WASM_TRAP_OOB;
  return WASM_OK;
}

WasmErr wasm_mem_read_u64s(const WasmInstance *inst, uint64_t off, uint64_t *w, size_t n) {
  size_t i;
  if (n > inst->mem_bytes / 8u || off > (uint64_t)inst->mem_bytes - 8u * (uint64_t)n) return WASM_TRAP_OOB;
  for (i = 0u; i < n; i++) {
    int ok = 0;
    w[i] = load_u64_le(inst->mem, inst->mem_bytes, off + 8u * (uint64_t)i, inst->host_le, &ok);
    if (!ok) return WASM_TRAP_OOB;
  }
  return WASM_OK;
}

size_t wasm_mem_bytes(const WasmInstance *inst) { return inst->mem_bytes; }

void wasm_mem_zero(WasmInstance *inst) {
  uint32_t i;
  if (inst->mem != NULL && inst->mem_bytes > 0u) memset(inst->mem, 0, inst->mem_bytes);
  for (i = 0u; i < inst->mod->global_count; i++) inst->globals[i] = inst->mod->globals[i].init;
}

int wasm_find_export_func(const WasmModule *m, const char *name,
                          uint32_t *fi_out, uint32_t *pc_out, uint32_t *rc_out) {
  uint32_t i; size_t name_len = strlen(name);
  for (i = 0u; i < m->export_count; i++) {
    if (m->exports[i].kind == 0u && m->exports[i].name_len == name_len &&
        memcmp(m->exports[i].name, name, name_len) == 0) {
      uint32_t fi = m->exports[i].idx;
      if (fi_out != NULL) *fi_out = fi;
      if (pc_out != NULL) *pc_out = m->funcs[fi].param_count;
      if (rc_out != NULL) *rc_out = m->funcs[fi].result_count;
      return 1;
    }
  }
  return 0;
}

#define DO_UNWIND(ar, sp_t, pc_t) do { \
  if ((ar) != 0u) { uint64_t rv_ = vp[-1]; vp = fbase + (size_t)(sp_t); *vp++ = rv_; } \
  else { vp = fbase + (size_t)(sp_t); } \
  ip = code + (pc_t); \
} while (0)

static WasmErr execute(WasmInstance *inst, uint32_t func_idx, const uint64_t *argv,
                       uint32_t argc, uint64_t step_limit, uint64_t *result_out,
                       WasmStats *stats, char *errbuf, size_t errcap,
                       WasmPoll poll, void *context, int *cancel) {
  WasmModule *m = inst->mod; WasmFunc *fn; const BcInsn *code, *ip;
  uint64_t *vstack = inst->vstack, *vp = vstack, *fbase = vstack;
  uint64_t *lstack = inst->lstack, *globals = inst->globals, *mem = inst->mem, *locals;
  size_t mem_bytes = inst->mem_bytes, lbase = 0u, ltop = 0u;
  int host_le = inst->host_le; CallFrame *frames = inst->frames;
  uint32_t depth = 1u, max_depth = 1u, max_vstack = 0u, max_lstack = 0u, max_ctrl = 0u;
  uint32_t i;
  uint64_t start_rem = step_limit == 0u ? ~(uint64_t)0u : step_limit, rem = start_rem;
  WasmErr err = WASM_OK;

  if (func_idx >= m->func_count) { set_err(errbuf, errcap, "func OOB"); return WASM_ERR_NO_EXPORT; }
  fn = &m->funcs[func_idx];
  if (argc != fn->param_count) { set_err(errbuf, errcap, "wrong arity"); return WASM_ERR_ARITY; }
  if ((err = decode_func(m, func_idx, errbuf, errcap)) != WASM_OK) return err;
  if (fn->max_stack > WASM_VSTACK_CAP) return WASM_TRAP_STACK_OVERFLOW;
  if (fn->total_locals > WASM_LSTACK_CAP) return WASM_TRAP_LOCALS_OVERFLOW;

  locals = lstack;
  for (i = 0u; i < argc; i++)
    locals[i] = m->types[fn->type_idx].params[i] == WASM_VAL_I32 ? (uint32_t)argv[i] : argv[i];
  if (fn->total_locals > argc)
    memset(locals + argc, 0, (size_t)(fn->total_locals - argc) * sizeof(uint64_t));
  ltop = fn->total_locals; max_vstack = fn->max_stack;
  max_lstack = fn->total_locals; max_ctrl = fn->max_ctrl;
  code = ip = fn->code;

  for (;;) {
    BcInsn in;
    if (poll && rem != start_rem && ((start_rem - rem) & 16383u) == 0u &&
        (*cancel = poll(context)) != 0) goto exit_call;
    if (rem == 0u) { err = WASM_TRAP_STEP_LIMIT; goto exit_call; }
    rem--; in = *ip++;
    switch ((BcOp)in.op) {
      case BC_JZ: if ((uint32_t)*--vp == 0u) ip = code + in.imm; break;
      case BC_JMP: ip = code + in.imm; break;
      case BC_BR:
        if ((in.aux & BR_AUX_RET) != 0u) goto do_return;
        DO_UNWIND(in.aux & BR_AUX_ARITY, in.sp_to, in.imm); break;
      case BC_BR_IF:
        if ((uint32_t)*--vp != 0u) {
          if ((in.aux & BR_AUX_RET) != 0u) goto do_return;
          DO_UNWIND(in.aux & BR_AUX_ARITY, in.sp_to, in.imm);
        }
        break;
      case BC_BR_TABLE: {
        uint32_t idx = (uint32_t)*--vp; const BrTable *bt = &fn->br_tables[in.imm];
        const BrTarget *tg = &fn->br_targets[bt->start + (idx < bt->count ? idx : bt->count)];
        if (tg->is_ret != 0u) goto do_return;
        DO_UNWIND(in.aux & BR_AUX_ARITY, tg->sp_to, tg->pc); break;
      }
      case BC_RETURN:
      do_return: {
        uint64_t rv = fn->result_count != 0u ? vp[-1] : 0u;
        if (depth == 1u) {
          if (fn->result_count != 0u && result_out != NULL) *result_out = rv;
          err = WASM_OK; goto exit_call;
        }
        vp = fbase; if (fn->result_count != 0u) *vp++ = rv;
        ltop = lbase; depth--;
        fn = frames[depth].fn; ip = frames[depth].ip; fbase = frames[depth].fbase;
        lbase = frames[depth].lbase; locals = lstack + lbase; code = fn->code;
        break;
      }
      case BC_CALL: {
        WasmFunc *callee = &m->funcs[in.imm]; uint32_t np, nl;
        uint64_t *new_fbase, *new_locals; size_t new_sp_idx;
        if (!callee->decoded && (err = decode_func(m, in.imm, errbuf, errcap)) != WASM_OK) goto exit_call;
        if (depth >= WASM_CALL_DEPTH_MAX) { err = WASM_TRAP_CALL_DEPTH; goto exit_call; }
        np = callee->param_count; nl = callee->total_locals;
        new_fbase = vp - (size_t)np; new_sp_idx = (size_t)(new_fbase - vstack);
        if (new_sp_idx + (size_t)callee->max_stack > WASM_VSTACK_CAP) { err = WASM_TRAP_STACK_OVERFLOW; goto exit_call; }
        if (ltop + (size_t)nl > WASM_LSTACK_CAP) { err = WASM_TRAP_LOCALS_OVERFLOW; goto exit_call; }
        frames[depth].fn = fn; frames[depth].ip = ip; frames[depth].fbase = fbase; frames[depth].lbase = lbase;
        if (++depth > max_depth) max_depth = depth;
        new_locals = lstack + ltop;
        if (np == 1u) new_locals[0] = new_fbase[0];
        else if (np > 1u) memcpy(new_locals, new_fbase, (size_t)np * sizeof(uint64_t));
        if (nl > np) memset(new_locals + np, 0, (size_t)(nl - np) * sizeof(uint64_t));
        lbase = ltop; ltop += (size_t)nl;
        if ((uint32_t)ltop > max_lstack) max_lstack = (uint32_t)ltop;
        if ((uint32_t)(new_sp_idx + (size_t)callee->max_stack) > max_vstack)
          max_vstack = (uint32_t)(new_sp_idx + (size_t)callee->max_stack);
        if (callee->max_ctrl > max_ctrl) max_ctrl = callee->max_ctrl;
        vp = fbase = new_fbase; fn = callee; locals = new_locals; code = ip = callee->code;
        break;
      }
      case BC_SELECT: vp[-3] = ((uint32_t)vp[-1] != 0u) ? vp[-3] : vp[-2]; vp -= 2; break;
      case BC_LOCAL_GET: *vp++ = locals[in.imm]; break;
      case BC_LOCAL_SET: locals[in.imm] = *--vp; break;
      case BC_LOCAL_TEE: locals[in.imm] = vp[-1]; break;
      case BC_GLOBAL_GET: *vp++ = globals[in.imm]; break;
      case BC_GLOBAL_SET: globals[in.imm] = *--vp; break;
      case BC_I64_LOAD: {
        uint64_t ea = (uint64_t)(uint32_t)vp[-1] + (uint64_t)in.imm;
        if (host_le && (ea & 7u) == 0u && ea + 8u <= mem_bytes) vp[-1] = mem[ea >> 3u];
        else {
          int ok = 0; uint64_t v = load_u64_le(mem, mem_bytes, ea, host_le, &ok);
          if (!ok) { err = WASM_TRAP_OOB; goto exit_call; }
          vp[-1] = v;
        }
        break;
      }
      case BC_I64_STORE: {
        uint64_t val = vp[-1], ea = (uint64_t)(uint32_t)vp[-2] + (uint64_t)in.imm;
        vp -= 2;
        if (host_le && (ea & 7u) == 0u && ea + 8u <= mem_bytes) mem[ea >> 3u] = val;
        else if (!store_u64_le(mem, mem_bytes, ea, val, host_le)) { err = WASM_TRAP_OOB; goto exit_call; }
        break;
      }
      case BC_I32_CONST: case BC_I64_CONST32: *vp++ = (uint64_t)in.imm; break;
      case BC_I64_CONST64: *vp++ = fn->u64_pool[in.imm]; break;
      case BC_I64_EQZ: vp[-1] = (vp[-1] == 0u) ? 1u : 0u; break;
      case BC_I64_EQ: vp[-2] = (vp[-2] == vp[-1]) ? 1u : 0u; vp--; break;
      case BC_I64_LT_U: vp[-2] = (vp[-2] < vp[-1]) ? 1u : 0u; vp--; break;
      case BC_I64_LE_U: vp[-2] = (vp[-2] <= vp[-1]) ? 1u : 0u; vp--; break;
      case BC_I64_GE_U: vp[-2] = (vp[-2] >= vp[-1]) ? 1u : 0u; vp--; break;
      case BC_I64_ADD: vp[-2] += vp[-1]; vp--; break;
      case BC_I64_SUB: vp[-2] -= vp[-1]; vp--; break;
      case BC_I64_MUL: vp[-2] *= vp[-1]; vp--; break;
      case BC_I64_DIV_U: if (vp[-1] == 0u) { err = WASM_TRAP_DIV_ZERO; goto exit_call; } vp[-2] /= vp[-1]; vp--; break;
      case BC_I64_REM_U: if (vp[-1] == 0u) { err = WASM_TRAP_DIV_ZERO; goto exit_call; } vp[-2] %= vp[-1]; vp--; break;
      case BC_I64_AND: vp[-2] &= vp[-1]; vp--; break;
      case BC_I64_OR: vp[-2] |= vp[-1]; vp--; break;
      case BC_I64_XOR: vp[-2] ^= vp[-1]; vp--; break;
      case BC_I64_SHL: vp[-2] <<= (vp[-1] & 63u); vp--; break;
      case BC_I64_SHR_U: vp[-2] >>= (vp[-1] & 63u); vp--; break;
      case BC_I32_WRAP_I64: case BC_I64_EXTEND_I32_U: vp[-1] = (uint64_t)(uint32_t)vp[-1]; break;
    }
  }
exit_call:
  if (stats != NULL) {
    stats->steps = start_rem - rem; stats->max_call_depth = max_depth;
    stats->max_vstack = max_vstack; stats->max_lstack = max_lstack; stats->max_ctrl_depth = max_ctrl;
  }
  return err;
}

WasmErr wasm_call(WasmInstance *inst, uint32_t func_idx, const uint64_t *argv,
                  uint32_t argc, uint64_t step_limit, uint64_t *result_out,
                  WasmStats *stats, char *errbuf, size_t errcap) {
  return execute(inst, func_idx, argv, argc, step_limit, result_out, stats,
                 errbuf, errcap, NULL, NULL, NULL);
}

WasmErr wasm_call_cancel(WasmInstance *inst, uint32_t func_idx, const uint64_t *argv,
                         uint32_t argc, uint64_t step_limit, uint64_t *result_out,
                         WasmStats *stats, char *errbuf, size_t errcap,
                         WasmPoll poll, void *context, int *cancel) {
  uint64_t result = 0;
  WasmErr err;
  if (!cancel) return WASM_ERR_ARITY;
  *cancel = poll ? poll(context) : 0;
  if (*cancel) {
    if (stats) memset(stats, 0, sizeof *stats);
    return WASM_OK;
  }
  err = execute(inst, func_idx, argv, argc, step_limit, &result, stats,
                errbuf, errcap, poll, context, cancel);
  if (poll && !*cancel) *cancel = poll(context);
  if (!*cancel && err == WASM_OK && result_out && inst->mod->funcs[func_idx].result_count)
    *result_out = result;
  erase_bytes(&result, sizeof result);
  return err;
}
