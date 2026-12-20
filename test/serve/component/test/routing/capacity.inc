static void capacity_cases(void) {
  Client ids[SERVE_SESSIONS+1];
  unsigned start = checks, begun = starts;
  reset();
  for (unsigned i=0; i<32; ++i) {
    open_session(ids[i]);
    for (unsigned j=0; j<i; ++j) CHECK(strcmp(ids[i],ids[j]));
    now += 100;
  }
  route(request(FRAME_RPC,INIT),ROUTE_ERROR,503);
  CHECK(!message.session[0]);
  route(remove_session(ids[7]),ROUTE_CONTROL,204);
  open_session(ids[32]);
  for (unsigned j=0; j<32; ++j) CHECK(strcmp(ids[32],ids[j]));
  route(legacy(ids[7],PING),ROUTE_ERROR,404);
  route(legacy(ids[6],PING),ROUTE_CONTROL,200);
  CHECK(checks-start == 37);
  reset();
  for (unsigned i=0; i<8; ++i) {
    if (i%2) route(modern("tools/call","list-base",BASE_CALL),ROUTE_TOOL,0);
    else route(request(FRAME_LIST,"{}"),ROUTE_TOOL,0);
    retire(message.job);
  }
  route(request(FRAME_LIST,"{}"),ROUTE_ERROR,429);
  discover();
  now += 249;
  route(request(FRAME_LIST,"{}"),ROUTE_ERROR,429);
  ++now;
  route(request(FRAME_LIST,"{}"),ROUTE_TOOL,0);
  retire(message.job);
  route(modern("tools/call","list-base",BASE_CALL),ROUTE_ERROR,200);
  CHECK(strstr(result,"rate_limit"));
  now += 250;
  route(request(FRAME_CHECK,"{}"),ROUTE_ERROR,400);
  route(request(FRAME_LIST,"{}"),ROUTE_ERROR,429);
  now += 250;
  route(request(FRAME_LIST,"{}"),ROUTE_TOOL,0);
  {
    uint64_t job = message.job;
    now += 250;
    route(request(FRAME_EXPLAIN,args[2]),ROUTE_ERROR,503);
    discover();
    retire(job);
  }
  route(request(FRAME_LIST,"{}"),ROUTE_ERROR,429);
  CHECK(checks-start == 56 && starts-begun == 10);
  reset();
  for (unsigned i=0; i<64; ++i) discover();
  route(modern("server/discover",NULL,DISCOVER),ROUTE_ERROR,429);
  now += 99;
  route(modern("server/discover",NULL,DISCOVER),ROUTE_ERROR,429);
  ++now;
  discover();
  route(request(FRAME_LIST,"{}"),ROUTE_TOOL,0);
  retire(message.job);
  CHECK(checks-start == 124 && starts-begun == 11);
}
