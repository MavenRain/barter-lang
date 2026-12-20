/* Responses on connections other than the active tool must survive
   immediate reuse of the RPC decoder. Count only the closed vocabulary. */
static CountSubject subject_for_tool(McpTool tool) {
  switch (tool) {
    case MCP_CHECK: return COUNT_CHECK;
    case MCP_FMT: return COUNT_FMT;
    case MCP_EXPLAIN: return COUNT_EXPLAIN;
    case MCP_LIST_BASE: return COUNT_LIST_BASE;
    case MCP_SHOW_LAW: return COUNT_SHOW_LAW;
  }
  return COUNT_NONE;
}

/* The router deliberately clears rejected calls. Derive attribution
   only from an actual busy or rate refusal, never a substring of user
   text. A reply and the raw request remain separate during both parses. */
static CountSubject limited_call(ServeLoop *s, const FrameRequest *f,
                                 const ServeMessage *m) {
  static const char *const names[] = {"check","fmt","explain","list-base","show-law"};
  static const CountSubject kinds[] = {
    COUNT_CHECK, COUNT_FMT, COUNT_EXPLAIN, COUNT_LIST_BASE, COUNT_SHOW_LAW
  };
  McpDocument *doc = &s->scratch.document;
  const McpValue *value;
  if (m->transport == COUNT_DIRECT && (m->status == 429 || m->status == 503) &&
      f->route >= FRAME_CHECK && f->route <= FRAME_LAW) return kinds[f->route-FRAME_CHECK];
  if (f->route != FRAME_RPC || m->status != 200 || !m->body.len ||
      m->body.len > LOOP_CONTROL ||
      !payment_parse(doc,s->scratch.object,m->body)) return COUNT_NONE;
  value = mcp_get(mcp_get(doc->nodes,"result"),"structuredContent");
  value = mcp_get(mcp_get(value,"error"),"kind");
  if (!mcp_is(value,"busy") && !mcp_is(value,"rate_limit")) return COUNT_NONE;
  if (!payment_parse(doc,s->scratch.wire,f->body) ||
      !mcp_is(mcp_get(doc->nodes,"method"),"tools/call")) return COUNT_NONE;
  value = mcp_get(mcp_get(doc->nodes,"params"),"name");
  for (size_t i = 0; i < sizeof kinds/sizeof kinds[0]; ++i)
    if (mcp_is(value,names[i])) return kinds[i];
  return COUNT_NONE;
}

static void write_control(ServeLoop *s, LoopPeer *p, FrameRoute path,
                          const ServeMessage *m, CountSubject subject, CountEvent event) {
  McpSpan session = {m->session,strlen(m->session)};
  McpSpan body = m->body;
  unsigned status = m->status;
  CountRecord row = {m->transport,subject,COUNT_RECEIVED,0,0};
  int counted = log_control(s,row);
  row.event = event;
  if (!counted || !log_control(s,row) || body.len > LOOP_CONTROL) {
    status = 503;
    session = body = (McpSpan){0};
    s->failed = 1;
  }
  if (body.len) {
    memmove(p->input,body.data,body.len);
    body.data = p->input;
  }
  if (!serve_control_response(status,path,body,session,&p->response)) {
    p->lost = 1;
    s->failed = 1;
  }
  p->count = row;
  p->state = PEER_WRITE;
  p->until = loop_time(s).monotonic_ms + LOOP_IDLE;
}

static void rejected_frame(ServeLoop *s, LoopPeer *p) {
  ServeMessage m = {0};
  FrameRoute path = FRAME_UNKNOWN;
  m.status = p->parser.status;
  /* Rejection clears all borrowed spans. The method error needs only
     the already validated request target to select the Allow header. */
  if (m.status == 405) {
    const char *space = memchr(p->input,' ',p->used);
    if (space && p->used-(size_t)(space-p->input) >= 6 &&
        !memcmp(space," /mcp ",6)) path = FRAME_RPC;
  }
  write_control(s,p,path,&m,COUNT_NONE,COUNT_MALFORMED);
}

static void refused_tool(ServeLoop *s, LoopPeer *p, ServeMessage *m, int expired) {
  static const char busy[] =
    "{\"error\":{\"kind\":\"busy\",\"message\":\"A tool is already running\"}}";
  static const char late[] =
    "{\"error\":{\"kind\":\"payment_expired\",\"message\":\"Payment expired\"}}";
  const char *error = expired ? late : busy;
  size_t n = strlen(error);
  m->body = (McpSpan){0};
  m->status = 503;
  if (m->transport != COUNT_DIRECT) {
    memcpy(s->scratch.object,error,n);
    if (mcp_complete(&m->id,&s->scratch,MCP_TOOL_ERROR,n,0,&m->body) == MCP_SEND)
      m->status = 200;
    else s->failed = 1;
  } else if (expired) m->body = (McpSpan){error,n};
  if (!serve_retire(&s->router,m->job,loop_time(s).monotonic_ms)) s->failed = 1;
  write_control(s,p,m->transport == COUNT_DIRECT ? FRAME_UNKNOWN : FRAME_RPC,
                m,subject_for_tool(m->call.tool),COUNT_UNAVAILABLE);
}

static void route_request(ServeLoop *s, LoopPeer *p, const FrameRequest *f) {
  ServeMessage m;
  ServeMoment now = loop_time(s);
  ServeRoute action = serve_route(&s->router,&s->scratch,f,now,&m);
  if (action == ROUTE_TOOL) {
    LoopTool *t = &s->tool;
    ServeNotice n = {0};
    size_t used = 0;
    for (size_t i = 0; i < LOOP_PEERS; ++i) used += s->peers[i].state != PEER_FREE;
    if (t->owner || m.call.input.len > HTTP_BODY || !m.job) {
      s->failed = 1;
      release_peer(s,p);
      return;
    }
    if (used == LOOP_PEERS || m.authorization == AUTH_EXPIRED || draining(s)) {
      refused_tool(s,p,&m,m.authorization == AUTH_EXPIRED);
      return;
    }
    t->owner = p;
    p->state = PEER_TOOL;
    t->id = m.id;
    t->call = m.call;
    if (t->call.input.len) {
      memcpy(p->input,t->call.input.data,t->call.input.len);
      t->call.input.data = p->input;
    } else t->call.input.data = NULL;
    n.completed.job = m.job;
    n.config = s->cfg;
    n.payment = m.authorization == AUTH_PRESENT ? &m.payment : NULL;
    n.transport = m.transport;
    n.tool = m.call.tool;
    n.now = now;
    n.ok = 1;
    if (serve_advance(&t->flow,&s->reservations,&n) != FLOW_RECORD) s->failed = 1;
    return;
  }
  if (action == ROUTE_ERROR) {
    char copy[LOOP_CONTROL];
    if (m.body.len && m.body.len <= sizeof copy) {
      memcpy(copy,m.body.data,m.body.len);
      m.body.data = copy;
    }
    CountSubject subject = limited_call(s,f,&m);
    write_control(s,p,f->route,&m,subject,
                  subject != COUNT_NONE ? COUNT_UNAVAILABLE : COUNT_MALFORMED);
  } else {
    if (action == ROUTE_CANCEL && s->tool.owner && m.job == s->tool.flow.step.job &&
        !s->tool.flow.submitted) s->tool.cancelled = 1;
    write_control(s,p,f->route,&m,COUNT_NONE,COUNT_CONTROL);
  }
}
