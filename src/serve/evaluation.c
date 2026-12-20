#include "serve/response.h"
#include <limits.h>
#include <string.h>

/* A worker result is a private typed object. Check every field before
   making either a billing decision or a public response. Parsing uses a
   copy so both transport representations keep the original bytes. */
static int members(const McpValue *v, unsigned count) {
  if (!v || v->kind != MCP_OBJECT) return 0;
  for (v = v->child; v; v = v->next) {
    if (!count) return 0;
    --count;
  }
  return count == 0;
}

static int is_text(const McpValue *v) {
  return v && v->kind == MCP_STRING && v->text.len &&
         !memchr(v->text.data,0,v->text.len);
}

static int optional_text(const McpValue *v) {
  return v && (v->kind == MCP_NULL || is_text(v));
}

static int boolean(const McpValue *v) {
  return v && (v->kind == MCP_TRUE || v->kind == MCP_FALSE);
}

static int count_number(const McpValue *v, unsigned *out) {
  unsigned n = 0;
  if (!v || v->kind != MCP_INTEGER || !v->text.len) return 0;
  for (size_t i = 0; i < v->text.len; ++i) {
    unsigned d = (unsigned)(v->text.data[i]-'0');
    if (d > 9 || n > ((unsigned)INT_MAX-d)/10) return 0;
    n = n*10+d;
  }
  *out = n;
  return 1;
}

static int positive(const McpValue *v) {
  unsigned value;
  return count_number(v,&value) && value;
}

static int position(const McpValue *v) {
  return v && (v->kind == MCP_NULL || positive(v));
}

static int guest_code(const McpValue *v) {
  return is_text(v) && !mcp_is(v,"OOM") && !mcp_is(v,"INTERNAL") &&
         (v->text.len < 2 || memcmp(v->text.data,"IO",2));
}

static int diagnostics(const McpValue *v, int refused) {
  const McpValue *d, *kernel;
  if (!v || v->kind != MCP_ARRAY) return 0;
  d = v->child;
  if (!refused) return !d;
  if (!members(d,8) || d->next) return 0;
  kernel = mcp_get(d,"kernel");
  return guest_code(mcp_get(d,"code")) && kernel &&
         (kernel->kind == MCP_NULL || guest_code(kernel)) &&
         mcp_is(mcp_get(d,"file"),"snippet.lang") &&
         position(mcp_get(d,"line")) && position(mcp_get(d,"col")) &&
         optional_text(mcp_get(d,"def")) && is_text(mcp_get(d,"message")) &&
         optional_text(mcp_get(d,"hint"));
}

static int progress(const McpValue *v, int refused) {
  unsigned parsed, typed, proved, total;
  if (!members(v,4) || !count_number(mcp_get(v,"parsed"),&parsed) ||
      !count_number(mcp_get(v,"typed"),&typed) ||
      !count_number(mcp_get(v,"laws_discharged"),&proved) ||
      !count_number(mcp_get(v,"laws_total"),&total)) return 0;
  if (typed > parsed || proved > typed || total < proved || total > parsed) return 0;
  if (refused) return total-proved <= 1 && (!parsed || typed < parsed);
  return typed == parsed && total == proved;
}

static int formatting(const McpValue *v) {
  const McpValue *text = mcp_get(v,"text");
  const McpValue *change = mcp_get(v,"changed");
  const McpValue *line = mcp_get(v,"firstDifferenceLine");
  return members(v,3) && text && text->kind == MCP_STRING && boolean(change) &&
         line && (change->kind == MCP_TRUE ? positive(line) : line->kind == MCP_NULL);
}

static int text_list(const McpValue *v, int allow_empty) {
  if (!v || v->kind != MCP_ARRAY || (!allow_empty && !v->child)) return 0;
  for (v = v->child; v; v = v->next)
    if (!is_text(v)) return 0;
  return 1;
}

static int entries(const McpValue *v, int operation) {
  if (!v || v->kind != MCP_ARRAY || !v->child) return 0;
  for (v = v->child; v; v = v->next) {
    if (!members(v,5) || !is_text(mcp_get(v,"name")) ||
        !is_text(mcp_get(v,"signature")) || !positive(mcp_get(v,"line")) ||
        !text_list(mcp_get(v,"restrictions"),0)) return 0;
    if (operation) {
      if (!boolean(mcp_get(v,"lawOnly"))) return 0;
    } else {
      const McpValue *guard = mcp_get(v,"protectedRead");
      if (!guard || (guard->kind != MCP_NULL && !mcp_is(guard,"REFUSE_DIV") &&
                     !mcp_is(guard,"REFUSE_UNSEAL"))) return 0;
    }
  }
  return 1;
}

static int law(const McpValue *v) {
  const McpValue *kind = mcp_get(v,"kind");
  const McpValue *bucket = mcp_get(v,"bucket");
  if (!members(v,5) || !is_text(mcp_get(v,"name"))) return 0;
  if (mcp_is(kind,"definition"))
    return is_text(mcp_get(v,"group")) && positive(mcp_get(v,"line")) &&
           is_text(mcp_get(v,"declaration"));
  return mcp_is(kind,"obligation") &&
         (mcp_is(bucket,"DISCHARGED") || mcp_is(bucket,"ASSUMED") ||
          mcp_is(bucket,"AT TARGET") || mcp_is(bucket,"EXTERNAL")) &&
         is_text(mcp_get(v,"summary")) && text_list(mcp_get(v,"definitions"),1);
}

static int lookup_miss(const McpValue *v, const char *kind) {
  const McpValue *e = mcp_get(v,"error");
  return members(v,1) && members(e,2) && mcp_is(mcp_get(e,"kind"),kind) &&
         is_text(mcp_get(e,"message"));
}

ServeEvaluation serve_evaluation(McpTool tool, McpOutcome outcome, McpSpan object,
                                 McpScratch *scratch) {
  const ServeEvaluation bad = {MCP_INTERNAL,SERVE_MALFORMED_RESULT};
  const McpValue *v;
  int error = outcome == MCP_TOOL_ERROR;
  ServeResultKind result = SERVE_ANSWER;
  if (!scratch || !object.data || !object.len || object.len > MCP_OBJECT_MAX ||
      (!error && outcome != MCP_SUCCESS)) return bad;
  memcpy(scratch->wire,object.data,object.len);
  if (mcp_parse(&scratch->document,scratch->wire,object.len) != MCP_PARSED) return bad;
  v = scratch->document.nodes;
  switch (tool) {
    case MCP_CHECK:
      if (!members(v,2) || !diagnostics(mcp_get(v,"diagnostics"),error) ||
          !progress(mcp_get(v,"progress"),error)) return bad;
      if (error) result = SERVE_CHECK_DIAGNOSTIC;
      break;
    case MCP_FMT:
      if (!error) {
        if (!formatting(v)) return bad;
      } else {
        if (!members(v,1) || !diagnostics(mcp_get(v,"diagnostics"),1)) return bad;
        result = SERVE_FMT_DIAGNOSTIC;
      }
      break;
    case MCP_EXPLAIN:
    case MCP_SHOW_LAW:
      if (error) {
        if (!lookup_miss(v,tool == MCP_EXPLAIN ? "no_hint" : "unknown_name")) return bad;
        result = SERVE_LOOKUP_MISS;
      } else if (tool == MCP_EXPLAIN) {
        if (!members(v,2) || !is_text(mcp_get(v,"code")) ||
            !is_text(mcp_get(v,"hint"))) return bad;
      } else if (!law(v)) return bad;
      break;
    case MCP_LIST_BASE:
      if (error || !members(v,2) || !entries(mcp_get(v,"types"),0) ||
          !entries(mcp_get(v,"operations"),1)) return bad;
      break;
    default:
      return bad;
  }
  return (ServeEvaluation){outcome,result};
}
