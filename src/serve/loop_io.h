/* One connection, one bounded HTTP exchange. The input base never moves.
   At a full frame a final nonblocking read distinguishes queued surplus
   from a request that can be processed without waiting for EOF. */
static void receive_peer(ServeLoop *s, LoopPeer *p, uint64_t now) {
  FrameRequest request;
  McpSpan origin = {s->cfg->origin.bytes,s->cfg->origin.len};
  size_t had_header = p->parser.headers;
  FrameState state;
  for (;;) {
    FrameInput signal_in = FRAME_MORE;
    if (now >= p->until) signal_in = FRAME_EXPIRED;
    else {
      size_t limit = HTTP_BUFFER-p->used;
      ssize_t n;
      if (limit > LOOP_SLICE) limit = LOOP_SLICE;
      if (p->parser.state == FRAME_FULL) limit = 1;
      n = recv(p->fd,p->input+p->used,limit,0);
      if (n < 0) {
        if (errno == EINTR) return;
        if (!loop_later()) {
          release_peer(s,p);
          return;
        }
        if (p->parser.state != FRAME_FULL) return;
        signal_in = FRAME_BOUNDARY;
      } else if (!n) signal_in = FRAME_EOF;
      else p->used += (size_t)n;
    }
    state = serve_http_frame(&p->parser,origin,(McpSpan){p->input,p->used},
                             signal_in,&request);
    if (state != FRAME_FULL) break;
  }
  if (state == FRAME_REJECT) rejected_frame(s,p);
  else if (state == FRAME_ACCEPT) route_request(s,p,&request);
  else if (!had_header && p->parser.headers) p->until = now+LOOP_IDLE;
}

static void write_peer(ServeLoop *s, LoopPeer *p, uint64_t now) {
  const ServeResponse *r = &p->response;
  const size_t total = r->length+r->body.len;
  size_t budget = LOOP_SLICE;
  while (p->sent < total && budget) {
    size_t length;
    const char *data;
    ssize_t n;
    if (p->lost || now >= p->until) {
      delivered(s,p,0);
      return;
    }
    if (p->sent < r->length) {
      data = r->head+p->sent;
      length = r->length-p->sent;
    } else {
      data = r->body.data+(p->sent-r->length);
      length = total-p->sent;
    }
    if (length > budget) length = budget;
    n = send(p->fd,data,length,0);
    if (n < 0 && loop_later()) return;
    if (n <= 0) {
      delivered(s,p,0);
      return;
    }
    p->sent += (size_t)n;
    budget -= (size_t)n;
    now = loop_time(s).monotonic_ms;
    p->until = now+LOOP_IDLE;
  }
  if (p->sent == total) delivered(s,p,!p->lost && r->length != 0);
}

static void accept_peer(ServeLoop *s, LoopPeer *p) {
  struct sockaddr_in addr;
  socklen_t n = sizeof addr;
  int one = 1;
  int fd = accept(s->listener,(struct sockaddr *)&addr,&n);
  if (fd < 0) {
    if (!loop_later() && errno != ECONNABORTED) s->failed = 1;
    return;
  }
  p->fd = fd;
  if (n != sizeof addr || addr.sin_family != AF_INET ||
      addr.sin_addr.s_addr != htonl(INADDR_LOOPBACK)) {
    release_peer(s,p);
    return;
  }
  p->input = malloc(HTTP_BUFFER);
  if (!p->input || fcntl(fd,F_SETFD,FD_CLOEXEC) < 0 ||
      fcntl(fd,F_SETFL,O_NONBLOCK) < 0 ||
      setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof one)) {
    s->failed = 1;
    release_peer(s,p);
    return;
  }
  p->state = PEER_INPUT;
  p->until = loop_time(s).monotonic_ms+LOOP_IDLE;
}
