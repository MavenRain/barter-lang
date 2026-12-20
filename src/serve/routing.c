/* HTTP routing reuses the S15 JSON-RPC implementation. No transport I/O,
   price lookup, facilitator contact or worker is performed in this unit. */
#define _DARWIN_C_SOURCE
#include "serve/routing.h"
#include "serve/field.h"
#include "payment_bytes.h"
#include <stdlib.h>
#include <string.h>

#define CURRENT "2026-07-28"
#define PREVIOUS "2025-11-25"
#define NS "io.modelcontextprotocol/"

static ServeRoute reject(ServeMessage *out, unsigned status) {
  CountTransport via = out->transport;
  memset(out,0,sizeof *out);
  out->status = status;
  out->transport = via;
  return ROUTE_ERROR;
}

#include "route_input.h"
#include "route_state.h"

static ServeRoute envelope_error(ServeMessage *out, McpScratch *scratch,
                                 const McpValue *id, const char *fault) {
  McpWriter w = {scratch->control,0,sizeof scratch->control,0};
  reject(out,400);
  mcp_put(&w,"{\"jsonrpc\":\"2.0\",");
  if (id && (id->kind == MCP_INTEGER || id->kind == MCP_STRING) &&
      id->text.len <= MCP_ID_MAX) {
    mcp_put(&w,"\"id\":");
    if (id->kind == MCP_STRING) mcp_quote(&w,id->text);
    else mcp_append(&w,id->text);
    mcp_put(&w,",");
  }
  mcp_put(&w,"\"error\":");
  mcp_put(&w,fault);
  mcp_put(&w,"}");
  if (w.failed) return reject(out,500);
  out->body = (McpSpan){w.data,w.len};
  return ROUTE_ERROR;
}

static ServeRoute invalid_request(ServeMessage *out, McpScratch *scratch,
                                  const McpValue *id) {
  return envelope_error(out,scratch,id,"{\"code\":-32600,\"message\":\"Invalid Request\"}");
}

/* An RPC call receives exactly the current decision, without a second
   persistent bucket. The same validator is used on both carriers. */
static McpAction dispatch(McpSession *s, McpScratch *scratch, size_t n,
                          int authorized, McpSpan *reply) {
  McpAction action;
  s->last_ms = 1;
  s->credit_ms = authorized ? 250 : 0;
  action = mcp_rpc(s,scratch,scratch->wire,n,1,reply);
  s->last_ms = 0;
  s->credit_ms = 0;
  return action;
}

static const McpValue *reply_object(McpScratch *scratch, McpSpan reply) {
  if (!reply.len || reply.len > sizeof scratch->object) return NULL;
  if (!payment_parse(&scratch->document,scratch->object,reply)) return NULL;
  return scratch->document.nodes;
}

static ServeRoute direct(ServeRouter *r, McpScratch *scratch, const FrameRequest *f,
                         ServeMoment now, ServeMessage *out) {
  static const char *const paths[] = {"check","fmt","explain","list-base","show-law"};
  McpSession local = {0};
  McpSpan reply = {0};
  size_t len;
  McpAction action;
  const McpValue *root, *object;
  if (f->route < FRAME_CHECK || f->route > FRAME_LAW) return reject(out,404);
  out->transport = COUNT_DIRECT;
  if (f->method != FRAME_BODY || f->rpc_method.data || f->protocol.data ||
      f->session.data || f->tool.data) return reject(out,400);
  if (!tool_credit(r)) return reject(out,429);
  if (!direct_payment(f,now,out)) return reject(out,400);
  if (!payment_parse(&scratch->document,scratch->wire,f->body) ||
      scratch->document.nodes[0].kind != MCP_OBJECT) return reject(out,400);
  len = direct_rpc(scratch->wire,paths[f->route-FRAME_CHECK],f->body);
  if (!len) return reject(out,413);
  local.legacy = MCP_READY;
  action = dispatch(&local,scratch,len,1,&reply);
  if (action == MCP_START) return own(r,out,&scratch->call,&local,0);
  if (action != MCP_SEND) return reject(out,action == MCP_FATAL ? 500 : 400);
  root = reply_object(scratch,reply);
  if (!root) return reject(out,500);
  object = mcp_get(mcp_get(root,"result"),"structuredContent");
  return reject(out,mcp_is(mcp_get(mcp_get(object,"error"),"kind"),"source_limit") ? 413 : 400);
}

static ServeRoute deleted(ServeRouter *r, const FrameRequest *f, ServeMessage *out) {
  unsigned index;
  ServeSession *s;
  out->transport = COUNT_LEGACY;
  if (!control_credit(r)) return reject(out,429);
  if (!mcp_equal(f->protocol,PREVIOUS) || !f->session.data || f->tool.data ||
      f->rpc_method.data || f->body.len || f->payment.data) return reject(out,400);
  index = find_session(r,f->session);
  if (!index || r->slots[index-1].closing) return reject(out,404);
  s = &r->slots[index-1];
  out->status = 204;
  if (r->active && r->owner == index) {
    s->closing = 1;
    out->job = r->active;
    return ROUTE_CANCEL;
  }
  memset(s,0,sizeof *s);
  return ROUTE_CONTROL;
}

#include "route_rpc.h"

ServeRoute serve_route(ServeRouter *r, McpScratch *scratch, const FrameRequest *f,
                       ServeMoment now, ServeMessage *out) {
  if (!out) return ROUTE_ERROR;
  memset(out,0,sizeof *out);
  if (!r || !scratch || !f || !advance_time(r,now.monotonic_ms))
    return reject(out,503);
  if (f->body.len > HTTP_BODY) return reject(out,413);
  if (f->body.len && !f->body.data) return reject(out,400);
  if (f->route != FRAME_RPC) return direct(r,scratch,f,now,out);
  if (f->method == FRAME_DELETE) return deleted(r,f,out);
  if (f->method != FRAME_BODY || f->payment.data) return reject(out,400);
  return native(r,scratch,f,now,out);
}
