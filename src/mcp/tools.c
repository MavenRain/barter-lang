/* A source is always a guest program in memory. No CLI, file lookup,
   kit option, evaluator command or access to an execution host. */
#define _POSIX_C_SOURCE 200809L
#include "mcp/tools.h"

#include "front/fmt.h"
#include "front/front.h"
#include "front/json.h"

#include <string.h>

#define SNIPPET "snippet.lang"
/* The embedded domain alone exhausts 1 GiB during checking. Formatting
   never loads it. These are arena parameters, not process RSS limits. */
#define CHECK_ARENA_BYTES ((size_t)2560 << 20)
#define FMT_ARENA_BYTES ((size_t)1 << 30)

static int internal_code(const char *code) {
  return code && (strcmp(code, "OOM") == 0 || strncmp(code, "IO", 2) == 0 ||
                  strcmp(code, "INTERNAL") == 0);
}

/* Share the command's exact field emission and UTF-8 repair. The stream
   is backed solely by the bounded result buffer and owns no descriptor. */
static McpOutcome diagnostics(McpWriter *out, const Diag *diag,
                              const CheckProgress *progress) {
  if ((diag->set && (!diag->code || internal_code(diag->code) ||
                     internal_code(diag->kernel))) || out->failed || out->len || !out->cap)
    return MCP_INTERNAL;
  FILE *stream = fmemopen(out->data, out->cap, "w");
  if (!stream) return MCP_INTERNAL;
  json_check_object(stream, SNIPPET, diag, progress);
  int ok = !fflush(stream) && !ferror(stream);
  long n = ftell(stream);
  if (fclose(stream) || !ok || n <= 0 || (size_t)n >= out->cap) return MCP_INTERNAL;
  out->len = (size_t)n;
  return diag->set ? MCP_TOOL_ERROR : MCP_SUCCESS;
}

static McpOutcome check_guest(Arena *arena, McpSpan input, McpWriter *out) {
  Diag diag;
  DeclList decls;
  Machine machine;
  CheckProgress progress = {0};
  diag_init(&diag);
  if (!front_load(arena, SNIPPET, input.data, input.len, &decls, &diag)) {
    /* Parser errors include their origin. Never blame the guest for a
       failure loading the fixed domain or a compiler-supplied declaration. */
    if (!diag.set || strncmp(diag.msg, SNIPPET ":", sizeof SNIPPET)) return MCP_INTERNAL;
  } else if (!check_program_progress(arena, &decls, &machine, &diag, CHECK_GUEST, &progress)) {
    /* Only a failing program declaration has a source position here. */
    if (!diag.set || progress.fail_line <= 0) return MCP_INTERNAL;
  } else if (diag.set) {
    return MCP_INTERNAL;
  }
  return diagnostics(out, &diag, &progress);
}

static McpOutcome format_guest(Arena *arena, McpSpan input, McpWriter *out) {
  Diag diag;
  FmtText text;
  diag_init(&diag);
  FmtStatus status = fmt_source(arena, SNIPPET, input.data, input.len, &text, &diag);
  if (status != FMT_OK)
    return status == FMT_REFUSED && diag.set ? diagnostics(out, &diag, NULL) : MCP_INTERNAL;
  size_t line = fmt_first_diff_line(input.data, input.len, &text);
  mcp_put(out, "{\"text\":");
  mcp_quote(out, (McpSpan){text.data ? text.data : "", text.len});
  if (line) {
    char number[32];
    int n = snprintf(number, sizeof number, "%zu", line);
    if (n < 1 || (size_t)n >= sizeof number) return MCP_INTERNAL;
    mcp_put(out, ",\"changed\":true,\"firstDifferenceLine\":");
    mcp_put(out, number);
    mcp_put(out, "}");
  } else {
    mcp_put(out, ",\"changed\":false,\"firstDifferenceLine\":null}");
  }
  return out->failed ? MCP_INTERNAL : MCP_SUCCESS;
}

McpOutcome mcp_dispatch(const McpCall *call, McpWriter *object) {
#ifdef BARTER_MCP_WORKER_TEST
  if (mcp_test_result(call, object)) return object->failed ? MCP_INTERNAL : MCP_SUCCESS;
#endif
  if (call->tool != MCP_CHECK && call->tool != MCP_FMT)
    return mcp_reference(call, object);
  if (call->input.len > SOURCE_MAX_BYTES || !call->input.data) return MCP_INTERNAL;
  Arena arena;
  arena_init(&arena, call->tool == MCP_CHECK ? CHECK_ARENA_BYTES : FMT_ARENA_BYTES);
  McpOutcome result = MCP_INTERNAL;
  if (call->tool == MCP_CHECK) result = check_guest(&arena, call->input, object);
  if (call->tool == MCP_FMT) result = format_guest(&arena, call->input, object);
  arena_release(&arena);
  return result;
}
