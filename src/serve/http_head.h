typedef struct {
  McpSpan length, media, method;
  HttpAccept accept;
  unsigned status;
} HttpHead;

static FrameRoute http_route(McpSpan target) {
  if (http_equal(target, "/check")) return FRAME_CHECK;
  if (http_equal(target, "/fmt")) return FRAME_FMT;
  if (http_equal(target, "/explain")) return FRAME_EXPLAIN;
  if (http_equal(target, "/list-base")) return FRAME_LIST;
  if (http_equal(target, "/show-law")) return FRAME_LAW;
  if (http_equal(target, "/mcp")) return FRAME_RPC;
  return FRAME_UNKNOWN;
}

static int request_line(McpSpan line, HttpHead *head, FrameRequest *v) {
  McpSpan target;
  head->method = http_take(&line, ' ');
  target = http_take(&line, ' ');
  if (!http_token(head->method) || !target.len || target.data[0] != '/' ||
      memchr(target.data, '\t', target.len) || !http_equal(line, "HTTP/1.1")) return 0;
  v->route = http_route(target);
  return 1;
}

static unsigned http_set(McpSpan *slot, McpSpan value) {
  if (slot->data || !value.len) return 400;
  *slot = value;
  return 0;
}

static unsigned header_field(HttpHead *head, FrameRequest *v, McpSpan key, McpSpan val) {
  if (header_is(key, "host")) return http_set(&v->host, val);
  if (header_is(key, "origin")) return http_set(&v->origin, val) ? 403 : 0;
  if (header_is(key, "content-type")) return http_set(&head->media, val);
  if (header_is(key, "content-length")) return http_set(&head->length, val);
  if (header_is(key, "transfer-encoding") || header_is(key, "trailer") ||
      header_is(key, "upgrade")) return 400;
  if (header_is(key, "expect")) return 417;
  if (header_is(key, "content-encoding")) return 415;
  if (header_is(key, "accept")) return http_accept(&head->accept, val) ? 0 : 406;
  if (header_is(key, "payment-signature")) {
    if (val.len > SERVE_FIELD_WIRE) return 431;
    return http_set(&v->payment, val);
  }
  if (header_is(key, "x-payment") || header_is(key, "x-payment-response") ||
      header_is(key, "payment-response") || header_is(key, "payment-required"))
    return 400;
  if (header_is(key, "mcp-protocol-version")) return http_set(&v->protocol, val);
  if (header_is(key, "mcp-session-id")) return http_set(&v->session, val);
  if (header_is(key, "mcp-method")) return http_set(&v->rpc_method, val);
  if (header_is(key, "mcp-name")) return http_set(&v->tool, val);
  return 0;
}

static unsigned request_fields(McpSpan raw, HttpHead *head, FrameRequest *v) {
  unsigned count = 0;
  McpSpan line = http_take(&raw, '\n');
  if (line.len < 2) return 400;
  --line.len;
  if (!request_line(line, head, v)) return 400;
  while (raw.len) {
    unsigned status;
    McpSpan key;
    line = http_take(&raw, '\n');
    if (line.len == 1) return raw.len ? 400 : 0;
    if (!line.len) return 400;
    --line.len;
    if (++count > HTTP_HEADER_COUNT) return 431;
    key = http_take(&line, ':');
    if (!line.data || !http_token(key)) return 400;
    status = header_field(head, v, key, http_trim(line));
    if (status == 403) return 403;
    if (status && !head->status) head->status = status;
  }
  return 400;
}

static unsigned body_length(McpSpan digits, size_t *wanted) {
  size_t i, value = 0;
  if (!digits.len) return 411;
  for (i = 0; i < digits.len; ++i) {
    unsigned d = (unsigned char)digits.data[i] - (unsigned)'0';
    if (d > 9) return 400;
    if (value > (HTTP_BODY - d) / 10) return 413;
    value = value * 10 + d;
  }
  *wanted = value;
  return 0;
}

static unsigned http_head(ServeFrame *frame, McpSpan configured) {
  HttpHead head = {0};
  FrameRequest *v = &frame->partial;
  McpSpan authority = configured;
  unsigned status = request_fields((McpSpan){frame->base, frame->headers}, &head, v);
  if (status) return status;
  if (v->origin.data && (!configured.data || v->origin.len != configured.len ||
                         memcmp(v->origin.data, configured.data, configured.len)))
    return 403;
  if (head.status) return head.status;
  if (!configured.data || configured.len <= 8 ||
      memcmp(configured.data, "https://", 8)) return 400;
  authority.data += 8;
  authority.len -= 8;
  if (!folded_equal(v->host, authority)) return 400;
  if (v->route == FRAME_UNKNOWN) return 404;
  if (v->route == FRAME_RPC) {
    if (v->payment.data) return 400;
    if (http_equal(head.method, "DELETE")) {
      v->method = FRAME_DELETE;
      frame->wanted = 0;
      return head.length.data && !http_equal(head.length, "0") ? 400 : 0;
    }
  } else if (v->session.data || v->protocol.data || v->rpc_method.data || v->tool.data) {
    return 400;
  }
  if (!http_equal(head.method, "POST")) return 405;
  status = body_length(head.length, &frame->wanted);
  if (status) return status;
  if (!json_content(head.media)) return 415;
  if ((head.accept.present && !head.accept.json.allowed) ||
      (v->route == FRAME_RPC && !head.accept.events.allowed)) return 406;
  v->method = FRAME_BODY;
  return 0;
}
