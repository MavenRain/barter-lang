static void bad_control(unsigned code, FrameRoute path, McpSpan body, McpSpan token) {
  memset(&response,0xca,sizeof response);
  CHECK(!serve_control_response(code,path,body,token,&response));
  CHECK(!response.length && !response.body.data && !response.body.len);
  ++breaks;
}

static void status_cases(void) {
  static const struct { unsigned code; const char *status; } status[] = {
    {200,"200 OK"}, {202,"202 Accepted"}, {204,"204 No Content"},
    {400,"400 Bad Request"}, {403,"403 Forbidden"}, {404,"404 Not Found"},
    {405,"405 Method Not Allowed"}, {406,"406 Not Acceptable"}, {408,"408 Request Timeout"},
    {409,"409 Conflict"}, {411,"411 Length Required"}, {413,"413 Content Too Large"},
    {414,"414 URI Too Long"}, {415,"415 Unsupported Media Type"},
    {417,"417 Expectation Failed"}, {429,"429 Too Many Requests"},
    {431,"431 Request Header Fields Too Large"}, {500,"500 Internal Server Error"},
    {502,"502 Bad Gateway"}, {503,"503 Service Unavailable"}, {504,"504 Gateway Timeout"},
    {505,"505 HTTP Version Not Supported"}
  };
  const McpSpan body = LITERAL("{\"jsonrpc\":\"2.0\",\"id\":0,\"result\":{}}");
  const McpSpan empty = {0};
  const McpSpan token = LITERAL("1234567890abcdef1234567890abcdef");
  for (unsigned i=0; i<ITEMS(status); ++i) {
    unsigned rc = status[i].code;
    McpSpan detail = rc == 202 || rc == 204 ? empty : body;
    CHECK(serve_control_response(rc,FRAME_RPC,detail,rc == 200 ? token : empty,&response));
    CHECK(response.body.data == detail.data && response.body.len == detail.len);
    CHECK(head_matches(status[i].status,NULL,NULL,rc == 200 ? token.data : NULL,
                       rc == 405 ? "POST, DELETE" : NULL));
    ++breaks;
  }
  CHECK(serve_control_response(405,FRAME_CHECK,body,empty,&response));
  CHECK(head_matches("405 Method Not Allowed",NULL,NULL,NULL,"POST"));
  ++breaks;
  bad_control(402,FRAME_CHECK,body,empty);
  bad_control(204,FRAME_RPC,body,empty);
  bad_control(202,FRAME_RPC,body,empty);
  bad_control(200,FRAME_CHECK,body,token);
  bad_control(400,FRAME_RPC,body,token);
  bad_control(200,FRAME_RPC,body,LITERAL("1234567890abcde\r1234567890abcdef"));
  bad_control(200,FRAME_RPC,body,LITERAL("with spaces"));
  bad_control(600,FRAME_RPC,body,empty);
  bad_control(200,FRAME_RPC,(McpSpan){NULL,4},empty);
  bad_control(200,FRAME_RPC,(McpSpan){scratch.wire,MCP_REPLY_MAX+1},empty);
  CHECK(breaks == 39);
}
