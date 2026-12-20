static int accepted(int listener) {
  struct sockaddr_in a;
  socklen_t len = sizeof a;
  int fd = accept(listener,(struct sockaddr *)&a,&len);
  if (fd < 0) {
    CHECK(temporary_error());
    return -1;
  }
  CHECK(len == sizeof a && a.sin_family == AF_INET &&
        a.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
  protect(fd);
  return fd;
}

static void yield_io(int fd, short events) {
  struct pollfd p = {fd,events,0};
  int r = poll(&p,1,1);
  CHECK((r < 0 && errno == EINTR) || (r >= 0 && !(p.revents & POLLNVAL)));
}

/* Calibrate the listener checked for unwanted proxy or redirect traffic.
   No product is active and no HTTP request is sent during this exercise. */
static void witness(uint64_t end) {
  struct sockaddr_in a;
  int fd, control = socket(AF_INET,SOCK_STREAM,0);
  struct pollfd q = {other,POLLIN,0};
  protect(control);
  memset(&a,0,sizeof a);
  a.sin_len = sizeof a;
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  a.sin_port = htons(trap);
  CHECK(!connect(control,(struct sockaddr *)&a,sizeof a) || errno == EINPROGRESS);
  do {
    CHECK(clock_ms() < end);
    yield_io(other,POLLIN);
  } while (poll(&q,1,0) == 0);
  CHECK(q.revents == POLLIN);
  fd = accepted(other);
  CHECK(fd >= 3 && !close(fd) && !close(control));
  quiet(other);
}

static int no_more(int fd, uint64_t end) {
  unsigned char extra;
  for (;;) {
    ssize_t n;
    CHECK(clock_ms() < end);
    n = recv(fd,&extra,1,0);
    if (!n) return 1;
    if (n < 0 && errno == ECONNRESET) return 2;
    CHECK(n < 0 && temporary_error());
    yield_io(fd,POLLIN);
  }
}

static void exchange(ServePostOp op, const Trial *t, uint64_t end) {
  const size_t length = t->how == BODY_LIMIT ? t->size : sizeof entity-1;
  const McpSpan block = {payload,length};
  size_t head, extent = make_reply(t,&head), used = 0, sent = 0, cut = 0;
  int fd = -1, arrived = 0, shut = 0, cancel = 0, eof;
  ServePostStatus status;
  uint64_t start = clock_ms();
  uint64_t until = start+(t->how == STALLED ? 300u : 1500u);
  ServeConfig prior;
  ServeTransfer *first;
  CHECK(start < end && !transfer.active);
  memcpy(&prior,&config,sizeof prior);
  CHECK(serve_post_begin(&transfer,&config,&loopback,op,block,until));
  first = transfer.active;
  CHECK(first && !transfer.received && !transfer.code && !transfer.body[0]);
  CHECK(!serve_post_begin(&transfer,&config,&loopback,op,block,until) &&
        transfer.active == first);
  do {
    CHECK(clock_ms() < end);
    quiet(other);
    status = serve_post_step(&transfer,cancel);
    if (status != POST_ACTIVE) break;
    CHECK(transfer.active && !transfer.code && !transfer.received && !transfer.body[0]);
    if (fd < 0) {
      fd = accepted(peer);
      if (fd < 0) {
        yield_io(peer,POLLIN);
        continue;
      }
    }
    quiet(peer);
    if (!arrived) {
      ssize_t n;
      CHECK(used < sizeof incoming);
      n = recv(fd,incoming+used,sizeof incoming-used,0);
      if (n < 0 && temporary_error()) {
        yield_io(fd,POLLIN);
        continue;
      }
      CHECK(n > 0 && (size_t)n <= sizeof incoming-used);
      used += (size_t)n;
      if (!cut) cut = found_header(used);
      if (!cut || used < cut+length) continue;
      CHECK(used == cut+length);
      request_check(op,cut,length);
      arrived = 1;
      if (t->how == ABORTED) cancel = 1;
    }
    if (cancel) continue;
    if (t->how == STALLED || shut) {
      yield_io(fd,POLLIN);
      continue;
    }
    if (sent < extent) {
      size_t room = extent-sent;
      ssize_t n;
      if (t->how == SPLIT) room = 1;
      n = send(fd,reply+sent,room,0);
      if (n < 0 && temporary_error()) {
        yield_io(fd,POLLOUT);
        continue;
      }
      CHECK(n > 0 && (size_t)n <= room);
      sent += (size_t)n;
      if (sent != extent) continue;
    }
    CHECK(!shutdown(fd,SHUT_WR));
    shut = 1;
  } while (1);
  CHECK(arrived && fd >= 3);
  uint64_t elapsed = clock_ms()-start;
  eof = no_more(fd,end);
  CHECK(!close(fd));
  preserve(op,status,used,sent,extent,(unsigned)elapsed,eof);
  quiet(peer);
  quiet(other);
  CHECK(status == t->want && !transfer.active && !memcmp(&config,&prior,sizeof prior));
  CHECK(sent == extent);
  if (t->how == STALLED) CHECK(elapsed >= 295 && elapsed < 500);
  if (status == POST_RECEIVED) {
    CHECK(eof == 1 && transfer.code == (t->how == STATUS_FALSE ? 503u : 200u));
    CHECK(transfer.received == extent-head &&
          !memcmp(transfer.body,reply+head,transfer.received) &&
          !transfer.body[transfer.received]);
  } else CHECK(!transfer.code && !transfer.received && !transfer.body[0]);
}
