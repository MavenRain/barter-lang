#include "serve/response.h"
#include "serve/field.h"
#include <stdio.h>
#include <string.h>

/* The direct receipt is outside the body. Even the largest possible
   receipt plus the fixed 200 headers must fit before submission. */
typedef char DirectReceiptFits[
  4*((SERVE_RECEIPT_CAP+2)/3)+256 <= HTTP_HEADERS ? 1 : -1
];

static const char *status_name(unsigned status) {
  switch (status) {
    case 200: return "200 OK";
    case 202: return "202 Accepted";
    case 204: return "204 No Content";
    case 400: return "400 Bad Request";
    case 402: return "402 Payment Required";
    case 403: return "403 Forbidden";
    case 404: return "404 Not Found";
    case 405: return "405 Method Not Allowed";
    case 406: return "406 Not Acceptable";
    case 408: return "408 Request Timeout";
    case 409: return "409 Conflict";
    case 411: return "411 Length Required";
    case 413: return "413 Content Too Large";
    case 414: return "414 URI Too Long";
    case 415: return "415 Unsupported Media Type";
    case 417: return "417 Expectation Failed";
    case 429: return "429 Too Many Requests";
    case 431: return "431 Request Header Fields Too Large";
    case 500: return "500 Internal Server Error";
    case 502: return "502 Bad Gateway";
    case 503: return "503 Service Unavailable";
    case 504: return "504 Gateway Timeout";
    case 505: return "505 HTTP Version Not Supported";
    default: return NULL;
  }
}

static void payment_header(McpWriter *w, const char *name, McpSpan raw) {
  McpSpan field;
  mcp_put(w,name);
  if (w->failed || !serve_field_encode(raw,w->data+w->len,w->cap-w->len,&field)) {
    w->failed = 1;
    return;
  }
  w->len += field.len;
  mcp_put(w,"\r\n");
}

static int envelope(unsigned status, FrameRoute route, McpSpan body,
                    McpSpan session, McpSpan proof, ServeResponse *out) {
  const char *phrase = status_name(status);
  McpWriter w = {out->head,0,sizeof out->head,0};
  if (!phrase || body.len > MCP_REPLY_MAX || (body.len && !body.data) ||
      ((status == 202 || status == 204) && body.len)) return 0;
  if (session.len) {
    if (!session.data || status != 200 || route != FRAME_RPC || session.len != 32)
      return 0;
    for (size_t i = 0; i < session.len; ++i)
      if ((unsigned char)session.data[i] < 33 || (unsigned char)session.data[i] > 126)
        return 0;
  }
  mcp_put(&w,"HTTP/1.1 ");
  mcp_put(&w,phrase);
  mcp_put(&w,"\r\nConnection: close\r\nCache-Control: no-store\r\n");
  if (body.len) mcp_put(&w,"Content-Type: application/json\r\n");
  if (status != 204) {
    char line[64];
    int n = snprintf(line,sizeof line,"Content-Length: %zu\r\n",body.len);
    if (n <= 0 || (size_t)n >= sizeof line) return 0;
    mcp_put(&w,line);
  }
  if (status == 405)
    mcp_put(&w,route == FRAME_RPC ? "Allow: POST, DELETE\r\n" : "Allow: POST\r\n");
  if (session.len) {
    mcp_put(&w,"MCP-Session-Id: ");
    mcp_append(&w,session);
    mcp_put(&w,"\r\n");
  }
  if (status == 402) payment_header(&w,"PAYMENT-REQUIRED: ",body);
  if (proof.len) payment_header(&w,"PAYMENT-RESPONSE: ",proof);
  mcp_put(&w,"\r\n");
  if (w.failed) {
    memset(out,0,sizeof *out);
    return 0;
  }
  out->length = w.len;
  out->body = body;
  return 1;
}

int serve_control_response(unsigned status, FrameRoute route, McpSpan body,
                           McpSpan session, ServeResponse *out) {
  if (!out) return 0;
  memset(out,0,sizeof *out);
  return status != 402 && envelope(status,route,body,session,(McpSpan){0},out);
}

static int correlation(CountTransport via, const McpPending *p) {
  size_t i;
  if (via == COUNT_DIRECT) return !p || !p->active;
  if ((via != COUNT_MODERN && via != COUNT_LEGACY) || !p || !p->active ||
      p->modern != (via == COUNT_MODERN) || p->len > sizeof p->id) return 0;
  if (p->string_id) return 1;
  i = p->len && p->id[0] == '-';
  if (i >= p->len || (p->id[i] == '0' && p->len-i > 1)) return 0;
  for (; i < p->len; ++i) if (p->id[i] < '0' || p->id[i] > '9') return 0;
  return 1;
}

static void prefix(McpWriter *w, const McpPending *p) {
  McpSpan id = {p->id,p->len};
  mcp_put(w,"{\"jsonrpc\":\"2.0\",\"id\":");
  if (p->string_id) mcp_quote(w,id);
  else mcp_append(w,id);
}

static void result_body(McpWriter *w, CountTransport via, const McpPending *p,
                        McpSpan object, int error, McpSpan proof, int reserve) {
  int modern = via == COUNT_MODERN;
  if (via != COUNT_DIRECT) {
    prefix(w,p);
    mcp_put(w,",\"result\":");
  }
  mcp_put(w,"{");
  if (modern) mcp_put(w,"\"resultType\":\"complete\",");
  mcp_put(w,error ? "\"isError\":true," : "\"isError\":false,");
  mcp_put(w,"\"structuredContent\":");
  mcp_append(w,object);
  if (via != COUNT_DIRECT) {
    mcp_put(w,",\"content\":[{\"type\":\"text\",\"text\":");
    mcp_quote(w,object);
    mcp_put(w,"}]");
    if (modern || proof.len || reserve) {
      mcp_put(w,",\"_meta\":{");
      if (modern)
        mcp_put(w,"\"io.modelcontextprotocol/serverInfo\":"
                  "{\"name\":\"barter-lang\",\"version\":\"0.1.0\"}");
      if (proof.len || reserve) {
        if (modern) mcp_put(w,",");
        mcp_put(w,"\"x402/payment-response\":");
        if (reserve) {
          /* Only the private size check takes this branch. */
          if (w->cap-w->len < SERVE_RECEIPT_CAP) w->failed = 1;
          else w->len += SERVE_RECEIPT_CAP;
        } else mcp_append(w,proof);
      }
      mcp_put(w,"}");
    }
    mcp_put(w,"}");
  }
  mcp_put(w,"}");
}

static McpWriter writer(char *bytes, size_t cap) {
  return (McpWriter){bytes,0,cap < MCP_REPLY_MAX ? cap : MCP_REPLY_MAX,0};
}

int serve_answer_room(const ServeFlow *f, const McpPending *p, McpSpan object,
                      char *scratch, size_t capacity) {
  McpWriter w = writer(scratch,capacity);
  if (!f || !scratch || !object.data || !object.len || object.len > MCP_OBJECT_MAX ||
      f->step.op != FLOW_READY || f->output != FLOW_HIDDEN || !f->paid ||
      f->submitted || f->confirmed || f->receipt.len ||
      !correlation(f->record.transport,p) || !serve_billable(f->tool,f->evaluation))
    return 0;
  result_body(&w,f->record.transport,p,object,f->evaluation.outcome == MCP_TOOL_ERROR,
              (McpSpan){0},1);
  return !w.failed;
}

#include "response_output.h"
