/* A response status does not identify the accounting branch. Some RPC
   refusals have HTTP 200, including the still-waiting legacy session. */
static Verdict rpc_turn(PublicRead *x, int second, const char *method, unsigned code,
                        const char *marker, const char *via, int error, unsigned age) {
  Reader *r = &x->r;
  Span head, body;
  READ(pair_request(r,method ? "POST /mcp " : "DELETE /mcp ",&head,&body));
  if (method) NEED(has(body,method),REQUEST);
  else NEED(!body.n,REQUEST);
  if (second==1) {
    NEED(x->other.n==32 && offset_of(head,x->other.p,32)<head.n &&
         !has_session(r,head),SESSION);
  } else if (!second) {
    NEED(has_session(r,head),SESSION);
  } else NEED(!has_session(r,head),SESSION);
  if (age) READ(step(r,WATCH_AGE,age));
  READ(public_reply(r,code,&head,&body));
  NEED(!has(head,"PAYMENT-REQUIRED:") && (marker ? has(body,marker) : !body.n),ANSWER_BYTES);
  READ(delivered(r));
  READ(three_rows(x,via,error ? "malformed" : "control"));
  return no_activity(x);
}

static Verdict second_access(PublicRead *x, unsigned n) {
  Reader *r = &x->r;
  Span mine = r->session;
  r->session = x->other;
  READ(control_request(r,n));
  x->other = r->session;
  NEED(!same(x->other,mine),SESSION);
  r->session = r->sites.session = mine;
  READ(delivered(r));
  READ(three_rows(x,"legacy","control"));
  READ(public_book(x,0));
  return no_activity(x);
}

static Verdict legacy_controls(PublicRead *x) {
  static const char ping[] = "\"method\":\"ping\"";
  static const char pong[] = "\"result\":{}";
  if (x->which==SESSION_AGE) {
    READ(second_access(x,0));
    READ(second_access(x,1));
    READ(rpc_turn(x,0,ping,200,pong,"legacy",0,399999));
    READ(rpc_turn(x,1,ping,404,NULL,"legacy",1,400000));
    return rpc_turn(x,0,ping,200,pong,"legacy",0,400000);
  }
  READ(rpc_turn(x,0,ping,200,pong,"legacy",0,0));
  READ(rpc_turn(x,0,"tools/list",200,"\"tools\":[","legacy",0,0));
  READ(rpc_turn(x,2,ping,400,NULL,"legacy",1,0));
  READ(rpc_turn(x,2,ping,404,NULL,"legacy",1,0));
  READ(rpc_turn(x,0,"initialize",200,"Already initialized","legacy",1,0));
  READ(rpc_turn(x,0,"x402/payment",400,NULL,"legacy",1,0));
  READ(rpc_turn(x,0,"tools/call",400,"-32020","modern",1,0));
  READ(rpc_turn(x,0,"notifications/unknown",202,NULL,"legacy",0,0));
  READ(second_access(x,0));
  READ(rpc_turn(x,1,"tools/list",200,"Send initialize then","legacy",1,0));
  READ(second_access(x,1));
  READ(rpc_turn(x,1,ping,200,pong,"legacy",0,0));
  READ(rpc_turn(x,1,"tools/list",200,"\"tools\":[","legacy",0,0));
  READ(second_access(x,2));
  READ(rpc_turn(x,1,ping,404,NULL,"legacy",1,0));
  READ(rpc_turn(x,1,NULL,404,NULL,"legacy",1,0));
  return rpc_turn(x,0,ping,200,pong,"legacy",0,0);
}

static Verdict modern_quote(PublicRead *x, int encoded) {
  Span h, b;
  READ(pair_request(&x->r,"POST /mcp ",&h,&b));
  NEED(has(h,"Mcp-Method: tools/call\r\n") &&
       has(h,encoded ? "Mcp-Name: =?base64?bGlzdC1iYXNl?=" : "Mcp-Name: list-base") &&
       !!has(h,"MCP-Session-Id: ignored-by-modern")==encoded &&
       has(b,"\"name\":\"list-base\",\"arguments\":{}"),REQUEST);
  READ(decided(x,MODERN));
  return no_activity(x);
}

static Verdict modern_controls(PublicRead *x) {
  READ(modern_quote(x,0));
  READ(rpc_turn(x,2,"server/discover",200,"\"supportedVersions\"","modern",0,0));
  READ(rpc_turn(x,2,"tools/list",200,"\"tools\":[","modern",0,0));
  READ(modern_quote(x,1));
  for (unsigned i=0;i<10;++i)
    READ(rpc_turn(x,2,"tools/call",400,"-32020","modern",1,0));
  READ(rpc_turn(x,2,"tools/list",400,"-32020","modern",1,0));
  READ(rpc_turn(x,2,"tools/list",200,"-32602","modern",1,0));
  READ(rpc_turn(x,2,"2024-01-01",400,"-32022","modern",1,0));
  READ(rpc_turn(x,2,"ping",404,"-32601","modern",1,0));
  READ(rpc_turn(x,2,"cursor",200,"-32602","modern",1,0));
  READ(rpc_turn(x,2,"missing",200,"-32602","modern",1,0));
  READ(rpc_turn(x,2,"again",400,"-32600","unknown",1,0));
  READ(rpc_turn(x,2,"{",400,"-32700","unknown",1,0));
  return rpc_turn(x,2,"tools/call",202,NULL,"modern",0,0);
}
