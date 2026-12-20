static int listen_local(Peer *p) {
  struct sockaddr_un owner;
  struct sockaddr_in addr;
  int kind = 0;
  socklen_t n = sizeof owner, m = sizeof kind;
  if (getpeername(p->control,(struct sockaddr *)&owner,&n) ||
      owner.sun_family != AF_UNIX ||
      getsockopt(p->control,SOL_SOCKET,SO_TYPE,&kind,&m) ||
      kind != SOCK_STREAM || !nonblocking(p->control)) return 0;
  memset(&addr,0,sizeof addr);
  addr.sin_len = sizeof addr;
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  p->listener = socket(AF_INET,SOCK_STREAM,0);
  n = sizeof addr;
  if (p->listener < 0 || !nonblocking(p->listener) ||
      bind(p->listener,(struct sockaddr *)&addr,n) ||
      getsockname(p->listener,(struct sockaddr *)&addr,&n) ||
      n != sizeof addr || addr.sin_family != AF_INET ||
      addr.sin_addr.s_addr != htonl(INADDR_LOOPBACK) || ntohs(addr.sin_port) < 1024 ||
      listen(p->listener,2)) return 0;
  p->port = ntohs(addr.sin_port);
  return 1;
}

static int quiet(Peer *p) {
  struct pollfd q = {p->listener,POLLIN,0};
  int n;
  do { n = poll(&q,1,0); } while (n < 0 && errno == EINTR);
  return !n && !q.revents;
}

static int accept_one(Peer *p) {
  struct sockaddr_in remote;
  socklen_t n;
  int fd;
  for (;;) {
    if (!wait_for(p->listener,POLLIN,p->until)) return -1;
    n = sizeof remote;
    fd = accept(p->listener,(struct sockaddr *)&remote,&n);
    if (fd >= 0 || !again()) break;
  }
  if (fd >= 0 && (n != sizeof remote || remote.sin_family != AF_INET ||
      remote.sin_addr.s_addr != htonl(INADDR_LOOPBACK) || !nonblocking(fd))) {
    (void)close(fd);
    return -1;
  }
  return fd;
}

static int same_subject(const Ticket *a, const Ticket *b) {
  return !memcmp(a->payer,b->payer,sizeof a->payer) &&
         !memcmp(a->nonce,b->nonce,sizeof a->nonce);
}

static int same_ticket(const Ticket *a, const Ticket *b) {
  return same_subject(a,b) && a->tool == b->tool && a->carrier == b->carrier &&
         a->height == b->height && a->after == b->after && a->before == b->before &&
         a->cents == b->cents && a->omit_resource == b->omit_resource &&
         a->omit_method == b->omit_method && a->omit_flow == b->omit_flow &&
         !memcmp(a->payee,b->payee,sizeof a->payee) &&
         !memcmp(a->dummy,b->dummy,sizeof a->dummy);
}

static int select_ticket(Peer *p) {
  const StubMessage *m = &p->command;
  unsigned i;
  Stub *s;
  if (!m->serial || m->serial > TICKETS || m->serial > p->issued+1) return 0;
  s = accounts+m->serial-1;
  if (!s->serial) {
    for (i=0; i<p->issued; ++i)
      if (same_subject(&accounts[i].expected,&m->ticket)) return 0;
    if (!stub_enroll(s,&m->ticket,m->now,m->serial)) return 0;
    ++p->issued;
  } else if (!same_ticket(&s->expected,&m->ticket)) return 0;
  if (!stub_arm(s,m->step,m->mode,m->now)) return 0;
  p->active = s;
  return 1;
}
