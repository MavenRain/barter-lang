static Verdict notice(Reader *r, WatchKind kind, WatchEvent *event, Span *raw) {
  READ(take(r,JOURNAL_LIFECYCLE,raw));
  NEED(raw->n == sizeof *event,WATCH);
  memcpy(event,raw->p,sizeof *event);
  NEED(event->kind == (uint32_t)kind && event->order == ++r->watch &&
       event->bytes <= sizeof event->data,WATCH);
  for (size_t i = event->bytes; i < sizeof event->data; ++i)
    NEED(!event->data[i],WATCH);
  return GOOD;
}

static Verdict step(Reader *r, WatchKind kind, unsigned value) {
  WatchEvent e;
  Span f;
  READ(notice(r,kind,&e,&f));
  NEED(e.value == value && !e.bytes,WATCH);
  return GOOD;
}

static Verdict delivered(Reader *r) {
  READ(step(r,WATCH_FIRST_WRITE,1));
  return step(r,WATCH_FINISH,1);
}

static Verdict launch(Reader *r) {
  LocalSetup setup;
  WatchEvent e;
  Span f;
  READ(take(r,JOURNAL_GATE,&f));
  NEED(f.n == sizeof setup,CHANNEL);
  memcpy(&setup,f.p,sizeof setup);
  NEED(setup.size == sizeof setup && setup.assigned_port == r->peer,CHANNEL);
  READ(step(r,WATCH_CURL,1));
  READ(step(r,WATCH_BOOK,1));
  READ(notice(r,WATCH_BIND,&e,&f));
  r->port = e.value;
  NEED(!e.bytes && r->port >= 1024 && r->port <= 65535 && r->port != r->peer,WATCH);
  return step(r,WATCH_READY,r->port);
}

static Verdict price(Reader *r, unsigned index) {
  Span f;
  READ(take(r,JOURNAL_PRICE,&f));
  NEED(literal(f,"price\n"),PRICE);
  READ(take(r,JOURNAL_PRICE,&f));
  NEED(index < 3 && index == r->totals.prices && literal(f,heads[index]),PRICE);
  if (!index) r->sites.price = f;
  ++r->totals.prices;
  return GOOD;
}

static Verdict price_event(Reader *r, unsigned index) {
  WatchEvent e;
  Span f;
  READ(notice(r,WATCH_PRICE,&e,&f));
  if (!index) r->source = e.value;
  NEED(index < 3 && e.bytes == strlen(heads[index]) &&
       !memcmp(e.data,heads[index],e.bytes) && e.value == r->source &&
       r->source >= 1024 && r->source <= 65535 &&
       r->source != r->peer && r->source != r->port,PRICE);
  return GOOD;
}

static Verdict worker(Reader *r) {
  WatchEvent e;
  uint32_t status;
  Span f, copy;
  READ(notice(r,WATCH_START,&e,&f));
  NEED(e.value && !e.bytes,WORKER);
  r->worker = e.value;
  READ(notice(r,WATCH_REAP,&e,&f));
  NEED(e.value == r->worker && e.bytes == sizeof status,WORKER);
  memcpy(&status,e.data,sizeof status);
  NEED(!status,WORKER);
  r->sites.worker = f;
  READ(take(r,JOURNAL_WORKER,&copy));
  NEED(same(copy,f),WORKER);
  ++r->totals.workers;
  return GOOD;
}

static Verdict reaped(Reader *r, unsigned slot, unsigned port) {
  Span f;
  READ(take(r,JOURNAL_REAP,&f));
  NEED(f.n == 16 && read_be(f.p) == slot && read_be(f.p+4) &&
       read_be(f.p+8) == port && !read_be(f.p+12),REAP);
  if (slot) {
    r->child = read_be(f.p+4);
    r->sites.child = f;
  } else {
    NEED(r->child && r->child != read_be(f.p+4),REAP);
  }
  return GOOD;
}

static Verdict control_request(Reader *r, unsigned number) {
  static const char label[] = "\r\nMCP-Session-Id: ";
  static const char *const statuses[] = {
    "HTTP/1.1 200 OK\r\n", "HTTP/1.1 202 Accepted\r\n", "HTTP/1.1 204 No Content\r\n"
  };
  Span h, body, reply;
  READ(take(r,JOURNAL_REQUEST,&h));
  READ(take(r,JOURNAL_REQUEST,&body));
  NEED(number < 3 && begins(h,number == 2 ? "DELETE /mcp HTTP/1.1\r\n" :
                                            "POST /mcp HTTP/1.1\r\n"),REQUEST);
  if (number) NEED(has(h,label) && has_session(r,h),SESSION);
  else NEED(!has(h,label),SESSION);
  if (number == 2) NEED(!body.n,REQUEST);
  else NEED(has(body,number ? "\"method\":\"notifications/initialized\"" :
                              "\"method\":\"initialize\""),REQUEST);
  READ(take(r,JOURNAL_RESPONSE,&reply));
  NEED(begins(reply,statuses[number]),ANSWER_BYTES);
  if (!number) {
    size_t at = offset_of(reply,label,sizeof label-1);
    NEED(at < reply.n && reply.n-at >= sizeof label-1+36,SESSION);
    r->session.p = reply.p+at+sizeof label-1;
    r->session.n = 32;
    NEED(!memcmp(r->session.p+32,"\r\n\r\n",4),SESSION);
    for (unsigned i = 0; i < 32; ++i)
      NEED(r->session.p[i] >= 33 && r->session.p[i] <= 126,SESSION);
    r->sites.session = r->session;
  }
  return GOOD;
}
