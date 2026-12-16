/* Portable C99 Wasm 1.0 (MVP) interpreter for barter-lang (barterd).
 * Supports the exact 37-opcode subset of src/wasmop.h with no host imports
 * (Import section 2 is unconditionally refused at module decode time). */
#ifndef BARTER_WASM_INTERP_H
#define BARTER_WASM_INTERP_H

#include <stddef.h>
#include <stdint.h>

/* Default per-call step limit (50 billion steps; 0 means unlimited). */
#define WASM_STEP_LIMIT_DEFAULT 50000000000ULL

/* Safety limits for module loading and execution. */
enum {
  WASM_PAGE_BYTES = 65536u,
  WASM_PAGES_MAX = 16384u,     /* 1 GiB max linear memory */
  WASM_LOCALS_CAP = 50000u,    /* max locals per function */
  WASM_GLOBALS_MAX = 64u,      /* max globals per module */
  WASM_CTRL_DEPTH_MAX = 4096u, /* max static block nesting depth */
  WASM_CALL_DEPTH_MAX = 256u,  /* max call frame depth */
  WASM_VSTACK_CAP = 65536u,    /* max operand stack slots */
  WASM_LSTACK_CAP = 262144u,   /* max live local slots across call chain */
  WASM_VAL_I32 = 0x7Fu,
  WASM_VAL_I64 = 0x7Eu,
  WASM_VAL_EMPTY = 0x40u
};

/* Error and trap status codes returned by loader and interpreter. */
typedef enum {
  WASM_OK = 0,
  WASM_ERR_OOM,
  WASM_ERR_TRUNCATED,
  WASM_ERR_MAGIC,
  WASM_ERR_SECTION,
  WASM_ERR_IMPORT_REFUSED,
  WASM_ERR_LEB,
  WASM_ERR_TYPE,
  WASM_ERR_MEMORY_LIMIT,
  WASM_ERR_GLOBAL,
  WASM_ERR_EXPORT,
  WASM_ERR_OPCODE,
  WASM_ERR_VALIDATE,
  WASM_ERR_NO_EXPORT,
  WASM_ERR_ARITY,
  WASM_TRAP_DIV_ZERO,
  WASM_TRAP_OOB,
  WASM_TRAP_CALL_DEPTH,
  WASM_TRAP_STACK_OVERFLOW,
  WASM_TRAP_LOCALS_OVERFLOW,
  WASM_TRAP_STEP_LIMIT
} WasmErr;

typedef struct WasmModule WasmModule;
typedef struct WasmInstance WasmInstance;

/* Execution metrics collected for a single invocation. */
typedef struct {
  uint64_t steps;
  uint32_t max_call_depth, max_vstack, max_lstack, max_ctrl_depth;
} WasmStats;

/* Summary metadata of a loaded module. */
typedef struct {
  uint32_t type_count, func_count, export_count, global_count, mem_pages;
  int has_memory, memory_exported;
} WasmInfo;

const char *wasm_err_str(WasmErr err);
int wasm_err_is_trap(WasmErr err);

/* Loads and structurally validates a Wasm binary buffer (copies raw bytes). */
WasmErr wasm_module_load(const unsigned char *bytes, size_t len, WasmModule **out,
                         char *errbuf, size_t errcap);
/* Eagerly decodes and statically validates all function bodies in M. */
WasmErr wasm_module_validate_all(WasmModule *m, uint32_t *max_ctrl_out,
                                 char *errbuf, size_t errcap);
void wasm_module_info(const WasmModule *m, WasmInfo *info);
void wasm_module_free(WasmModule *m);

/* Creates and frees a live instance of M with zeroed memory and init globals. */
WasmErr wasm_instance_new(WasmModule *m, WasmInstance **out);
void wasm_instance_free(WasmInstance *inst);
/* Erase the complete live instance (including unused stack capacity)
   and free it. The caller still owns the public module. */
void wasm_instance_dispose(WasmInstance *inst);

/* Reads and writes COUNT little-endian u64 words at BYTE_OFF in memory. */
WasmErr wasm_mem_write_u64s(WasmInstance *inst, uint64_t byte_off,
                            const uint64_t *words, size_t count);
WasmErr wasm_mem_read_u64s(const WasmInstance *inst, uint64_t byte_off,
                           uint64_t *words, size_t count);
size_t wasm_mem_bytes(const WasmInstance *inst);
/* Zeroes linear memory and resets globals to their initial values. */
void wasm_mem_zero(WasmInstance *inst);

/* Finds exported function index by NAME; returns 1 if found, 0 otherwise. */
int wasm_find_export_func(const WasmModule *m, const char *name,
                          uint32_t *func_idx, uint32_t *param_count,
                          uint32_t *result_count);

/* Calls FUNC_IDX with ARGC arguments. STEP_LIMIT == 0 means unlimited. */
WasmErr wasm_call(WasmInstance *inst, uint32_t func_idx, const uint64_t *argv,
                  uint32_t argc, uint64_t step_limit, uint64_t *result_out,
                  WasmStats *stats, char *errbuf, size_t errcap);

/* A nonzero poll result takes precedence over the Wasm status. In that
   case *cancel contains the cause and result_out is left untouched.
   Poll before and after execution and every 16384 instructions. */
typedef int (*WasmPoll)(void *);
WasmErr wasm_call_cancel(WasmInstance *inst, uint32_t func_idx, const uint64_t *argv,
                         uint32_t argc, uint64_t step_limit, uint64_t *result_out,
                         WasmStats *stats, char *errbuf, size_t errcap,
                         WasmPoll poll, void *context, int *cancel);

#endif
