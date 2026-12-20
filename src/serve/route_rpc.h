/* Transport dispatch for one JSON-RPC 2.0 message. Parse on a private
   copy for selection and again in the unchanged S15 implementation. */
static int has_modern_selector(const FrameRequest *f, const McpValue *method,
                               const McpValue *meta) {
  return f->rpc_method.data || f->tool.data ||
         (f->protocol.data && !mcp_equal(f->protocol,PREVIOUS)) ||
         mcp_is(method,"server/discover") || mcp_get(meta,NS "protocolVersion") ||
         mcp_get(meta,NS "clientCapabilities") || mcp_get(meta,NS "clientInfo") ||
         mcp_get(meta,NS "logLevel");
}

static int valid_headers(const FrameRequest *f, const McpValue *method,
                         const McpValue *params, const McpValue *meta) {
  const McpValue *v = mcp_get(meta,NS "protocolVersion");
  if (!v || v->kind != MCP_STRING || !v->text.len ||
      !payment_same(f->protocol,v->text) ||
      !payment_same(f->rpc_method,method->text)) return 0;
  if (mcp_is(method,"tools/call")) return name_header(f->tool,mcp_get(params,"name"));
  return !f->tool.data;
}

static ServeRoute send_rpc(ServeRouter *r, McpScratch *scratch, ServeMessage *out,
                           McpSpan reply, const McpSession *local, int opening) {
  const McpValue *msg = reply_object(scratch,reply);
  const McpValue *error = mcp_get(msg,"error");
  const McpValue *code = mcp_get(error,"code");
  const McpValue *result = mcp_get(msg,"result");
  unsigned status = 200;
  if (!msg || (!result && !code)) return reject(out,500);
  if (code) {
    if (mcp_equal(code->text,"-32022") || mcp_equal(code->text,"-32600") ||
        mcp_equal(code->text,"-32700")) status = 400;
    if (mcp_equal(code->text,"-32601") && out->transport == COUNT_MODERN) status = 404;
  }
  if (code || mcp_get(result,"isError")) {
    reject(out,status);
    out->body = reply;
    return ROUTE_ERROR;
  }
  if (opening && (local->legacy != MCP_WAITING || !create_session(r,local,out)))
    return reject(out,503);
  out->body = reply;
  out->status = status;
  return ROUTE_CONTROL;
}

static ServeRoute occupied(McpScratch *scratch, ServeMessage *out, const McpPending *id) {
  static const char busy[] =
    "{\"error\":{\"kind\":\"busy\",\"message\":\"A tool is already running\"}}";
  McpSpan reply = {0};
  memcpy(scratch->object,busy,sizeof busy-1);
  if (mcp_complete(id,scratch,MCP_TOOL_ERROR,sizeof busy-1,0,&reply) != MCP_SEND)
    return reject(out,500);
  reject(out,200);
  out->body = reply;
  return ROUTE_ERROR;
}

static ServeRoute native(ServeRouter *r, McpScratch *scratch, const FrameRequest *f,
                         ServeMoment now, ServeMessage *out) {
  McpParse parsed;
  const McpValue *root, *method, *id, *params, *meta, *pay;
  McpSession local = {0};
  McpAction action;
  McpSpan reply = {0};
  int opening = 0, call, granted;
  unsigned slot = 0;
  if (!route_copy(scratch->wire,f->body)) parsed = MCP_MALFORMED;
  else parsed = mcp_parse(&scratch->document,scratch->wire,f->body.len);
  if (parsed == MCP_LIMIT) return reject(out,413);
  if (parsed == MCP_MALFORMED)
    return envelope_error(out,scratch,NULL,"{\"code\":-32700,\"message\":\"Parse error\"}");
  root = scratch->document.nodes;
  method = mcp_get(root,"method");
  id = mcp_get(root,"id");
  if (parsed == MCP_DUPLICATE) {
    unsigned ids = 0;
    if (root->kind == MCP_OBJECT)
      for (const McpValue *v = root->child; v; v = v->next)
        if (mcp_equal(v->key,"id")) ++ids;
    return invalid_request(out,scratch,ids == 1 ? id : NULL);
  }
  if (!mcp_is(mcp_get(root,"jsonrpc"),"2.0") || !method || method->kind != MCP_STRING ||
      mcp_get(root,"result") || mcp_get(root,"error") ||
      (id && id->kind != MCP_INTEGER && id->kind != MCP_STRING))
    return invalid_request(out,scratch,id);
  if (id && id->text.len > MCP_ID_MAX) return reject(out,413);
  params = mcp_get(root,"params");
  meta = mcp_get(params,"_meta");
  pay = mcp_get(meta,"x402/payment");
  call = id && mcp_is(method,"tools/call");
  if (has_modern_selector(f,method,meta)) {
    out->transport = COUNT_MODERN;
    if (!valid_headers(f,method,params,meta))
      return envelope_error(out,scratch,id,
        "{\"code\":-32020,\"message\":\"Missing or mismatched MCP headers\"}");
  } else {
    out->transport = COUNT_LEGACY;
    opening = !f->protocol.data && !f->session.data && mcp_is(method,"initialize");
    if (opening) {
      if (!mcp_is(mcp_get(params,"protocolVersion"),PREVIOUS))
        return envelope_error(out,scratch,id,"{\"code\":-32602,\"message\":\"Invalid params\"}");
    } else {
      if (!f->session.data || !mcp_equal(f->protocol,PREVIOUS)) return reject(out,400);
      slot = find_session(r,f->session);
      if (!slot || r->slots[slot-1].closing) return reject(out,404);
      local = r->slots[slot-1].session;
    }
  }
  if (!call && !control_credit(r)) return reject(out,429);
  granted = call && tool_credit(r);
  if (pay) {
    McpSpan raw;
    if (!call || !native_object(f->body,scratch->wire,pay,&raw) ||
        !route_payment(raw,now.wall_seconds,out)) return reject(out,400);
  }
  if (!route_copy(scratch->wire,f->body)) return reject(out,500);
  action = dispatch(&local,scratch,f->body.len,granted,&reply);
  if (slot) r->slots[slot-1].touched = r->high_ms;
  switch (action) {
    case MCP_FATAL: return reject(out,500);
    case MCP_OVER_LIMIT: return reject(out,413);
    case MCP_COLLISION:
      return invalid_request(out,scratch,mcp_get(scratch->document.nodes,"id"));
    case MCP_SEND: return send_rpc(r,scratch,out,reply,&local,opening);
    case MCP_SILENT:
      if (slot) r->slots[slot-1].session = local;
      out->status = 202;
      return ROUTE_CONTROL;
    case MCP_CANCEL:
      if (!slot || !r->active || slot != r->owner) return reject(out,400);
      out->job = r->active;
      out->status = 202;
      return ROUTE_CANCEL;
    case MCP_START:
      if (!call || !granted) return reject(out,500);
      if (r->active) return occupied(scratch,out,&local.pending);
      return own(r,out,&scratch->call,&local,slot);
  }
  return reject(out,500);
}
