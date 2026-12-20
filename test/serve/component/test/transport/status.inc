typedef struct {
  McpSpan wire;
  unsigned status;
} Rejection;
#define FAIL(s,n) {{s,sizeof(s)-1},n}
static const Rejection refuses[] = {
  FAIL(POST MEDIA LENGTH OK_BODY,400),
  FAIL(POST HOST HOST MEDIA LENGTH OK_BODY,400),
  FAIL(POST "Host: other.invalid\r\n" MEDIA LENGTH OK_BODY,400),
  FAIL(POST "Host: author.invalid:444\r\n" MEDIA LENGTH OK_BODY,400),
  FAIL(POST "Host:\r\n" MEDIA LENGTH OK_BODY,400),
  FAIL(POST "Host: author.invalid,other.invalid\r\n" MEDIA LENGTH OK_BODY,400),
  FAIL(POST "Host : author.invalid\r\n" MEDIA LENGTH OK_BODY,400),
  FAIL(POST HOST "hOsT: author.invalid\r\n" MEDIA LENGTH OK_BODY,400),
  FAIL(STANDARD "Origin: https://author.invalid.evil\r\n" OK_BODY,403),
  FAIL(STANDARD "Origin: null\r\n" OK_BODY,403),
  FAIL(STANDARD "Origin: http://author.invalid\r\n" OK_BODY,403),
  FAIL(STANDARD "Origin: https://author.invalid/\r\n" OK_BODY,403),
  FAIL(STANDARD "Origin: https://author.invalid\r\nOrigin: https://author.invalid\r\n" OK_BODY,403),
  FAIL(RPC HOST MEDIA BOTH LENGTH "Origin: https://bad.invalid\r\n" OK_BODY,403),
  FAIL("GET /mcp HTTP/1.1\r\n" HOST "Origin: null\r\n\r\n",403),
  FAIL("GET /mcp HTTP/1.1\r\n" HOST "\r\n",405),
  FAIL("PUT /check HTTP/1.1\r\n" HOST "\r\n",405),
  FAIL("DELETE /check HTTP/1.1\r\n" HOST "\r\n",405),
  FAIL("POST /check?kit HTTP/1.1\r\n" HOST MEDIA LENGTH OK_BODY,404),
  FAIL("POST /execute HTTP/1.1\r\n" HOST MEDIA LENGTH OK_BODY,404),
  FAIL("POST /Check HTTP/1.1\r\n" HOST MEDIA LENGTH OK_BODY,404),
  FAIL("POST /build HTTP/1.1\r\n" HOST MEDIA LENGTH OK_BODY,404),
  FAIL("POST /check HTTP/1.0\r\n" HOST MEDIA LENGTH OK_BODY,400),
  FAIL("POST  /check HTTP/1.1\r\n" HOST MEDIA LENGTH OK_BODY,400),
  FAIL("PO	ST /check HTTP/1.1\r\n" HOST MEDIA LENGTH OK_BODY,400),
  FAIL("POST /check HTTP/1.1\n" HOST MEDIA LENGTH OK_BODY,400),
  FAIL(POST HOST MEDIA OK_BODY,411),
  FAIL(STANDARD LENGTH OK_BODY,400),
  FAIL(STANDARD "Content-Length: 3\r\n" OK_BODY,400),
  FAIL(POST HOST MEDIA "Content-Length: -2\r\n" OK_BODY,400),
  FAIL(POST HOST MEDIA "Content-Length: +2\r\n" OK_BODY,400),
  FAIL(POST HOST MEDIA "Content-Length: 2, 2\r\n" OK_BODY,400),
  FAIL(POST HOST MEDIA "Content-Length: 2x\r\n" OK_BODY,400),
  FAIL(POST HOST MEDIA "Content-Length:\r\n" OK_BODY,400),
  FAIL(POST HOST MEDIA "Content-Length: 18446744073709551616\r\n" OK_BODY,413),
  FAIL(STANDARD "Transfer-Encoding: chunked\r\n" OK_BODY,400),
  FAIL(POST HOST MEDIA "Transfer-Encoding: identity\r\n" OK_BODY,400),
  FAIL(STANDARD "Content-Encoding: gzip\r\n" OK_BODY,415),
  FAIL(POST HOST LENGTH OK_BODY,415),
  FAIL(POST HOST "Content-Type: text/plain\r\n" LENGTH OK_BODY,415),
  FAIL(POST HOST "Content-Type: application/json; charset=latin1\r\n" LENGTH OK_BODY,415),
  FAIL(STANDARD MEDIA OK_BODY,400),
  FAIL(STANDARD "Expect: 100-continue\r\n" OK_BODY,417),
  FAIL(STANDARD "Accept: text/plain\r\n" OK_BODY,406),
  FAIL(STANDARD "Accept: application/json;q=0, */*;q=1\r\n" OK_BODY,406),
  FAIL(RPC HOST MEDIA LENGTH OK_BODY,406),
  FAIL(RPC HOST MEDIA LENGTH "Accept: application/json\r\n" OK_BODY,406),
  FAIL(RPC HOST MEDIA LENGTH "Accept: text/event-stream\r\n" OK_BODY,406),
  FAIL(RPC HOST MEDIA LENGTH "Accept: application/json, text/event-stream;q=0\r\n" OK_BODY,406),
  FAIL(STANDARD "X-Test: allowed\r\n continued\r\n" OK_BODY,400),
  FAIL(STANDARD "bad name: 1\r\n" OK_BODY,400),
  FAIL(STANDARD ": x\r\n" OK_BODY,400),
  FAIL(STANDARD "X-Test: x\0y\r\n" OK_BODY,400),
  FAIL(STANDARD "X-Test: x\177y\r\n" OK_BODY,400),
  FAIL(STANDARD "X-Test: x\001y\r\n" OK_BODY,400),
  FAIL(STANDARD "X-Test: x\377y\r\n" OK_BODY,400),
  FAIL(STANDARD "PAYMENT-SIGNATURE: YQ==\r\nPayment-Signature: YQ==\r\n" OK_BODY,400),
  FAIL(STANDARD "Payment-Signature: \r\n" OK_BODY,400),
  FAIL(STANDARD "X-PAYMENT: YQ==\r\n" OK_BODY,400),
  FAIL(STANDARD "PAYMENT-REQUIRED: YQ==\r\n" OK_BODY,400),
  FAIL(STANDARD "PAYMENT-RESPONSE: YQ==\r\n" OK_BODY,400),
  FAIL(RPC HOST MEDIA BOTH LENGTH "PAYMENT-SIGNATURE: YQ==\r\n" OK_BODY,400),
  FAIL(STANDARD "Mcp-Session-Id: X\r\n" OK_BODY,400),
  FAIL(RPC HOST MEDIA BOTH LENGTH LEGACY "MCP-SESSION-ID: second\r\n" OK_BODY,400),
  FAIL("DELETE /mcp HTTP/1.1\r\n" HOST LEGACY LENGTH OK_BODY,400),
  FAIL(SIMPLE "x",400),
  FAIL(SIMPLE SIMPLE,400)
};
#undef FAIL

static void refusal(McpSpan raw, unsigned status) {
  ServeFrame f = {0};
  FrameRequest v;
  CHECK(feed(&f,raw,FRAME_BOUNDARY,&v) == FRAME_REJECT && f.status == status);
  ++rejected;
}

static FrameRequest complete(McpSpan raw, FrameRoute route, FrameAction method) {
  ServeFrame f = {0};
  FrameRequest v;
  CHECK(feed(&f,raw,FRAME_BOUNDARY,&v) == FRAME_ACCEPT &&
        v.route == route && v.method == method && f.consumed == raw.len &&
        f.headers <= HEADERS && f.headers+v.body.len == raw.len &&
        (v.body.len == 0 || v.body.data == raw.data+f.headers));
  ++accepted;
  return v;
}

static void request_status(void) {
  size_t i;
  FrameRequest v;
  for (i=0; i<ITEMS(refuses); ++i) refusal(refuses[i].wire,refuses[i].status);
  v = complete(TEXT(SIMPLE),FRAME_CHECK,FRAME_BODY);
  CHECK(equals(v.host,AUTHORITY) && empty(v.origin) && empty(v.payment) &&
        empty(v.session) && empty(v.protocol) && equals(v.body,"{}"));
  v = complete(TEXT("POST /fmt HTTP/1.1\r\nhOsT: author.invalid\r\n"
                    "Content-Type: application/json; charset=utf-8\r\n"
                    "Origin: " HEAD "\r\nAccept: application/json\r\n"
                    "PaYmEnT-SiGnAtUrE: YQ==\r\n" LENGTH OK_BODY),FRAME_FMT,FRAME_BODY);
  CHECK(equals(v.origin,HEAD) && equals(v.payment,"YQ=="));
  complete(TEXT("POST /explain HTTP/1.1\r\n" HOST MEDIA LENGTH OK_BODY),FRAME_EXPLAIN,FRAME_BODY);
  complete(TEXT("POST /list-base HTTP/1.1\r\n" HOST MEDIA LENGTH OK_BODY),FRAME_LIST,FRAME_BODY);
  complete(TEXT("POST /show-law HTTP/1.1\r\n" HOST MEDIA LENGTH OK_BODY),FRAME_LAW,FRAME_BODY);
  v = complete(TEXT(RPC HOST MEDIA BOTH LENGTH LEGACY OK_BODY),FRAME_RPC,FRAME_BODY);
  CHECK(equals(v.session,"ABCD") && equals(v.protocol,"2025-11-25"));
  v = complete(TEXT("DELETE /mcp HTTP/1.1\r\n" HOST LEGACY "\r\n"),FRAME_RPC,FRAME_DELETE);
  CHECK(equals(v.session,"ABCD") && !v.body.len);
  v = complete(TEXT(RPC HOST MEDIA BOTH LENGTH "mcp-protocol-version: 2026-07-28\r\n"
    "Mcp-Method: tools/call\r\nMcp-Name: =?base64?Y2hlY2s=?=\r\n" OK_BODY),
    FRAME_RPC,FRAME_BODY);
  CHECK(equals(v.rpc_method,"tools/call") && equals(v.tool,"=?base64?Y2hlY2s=?=") &&
        equals(v.protocol,"2026-07-28") && empty(v.session));
}
