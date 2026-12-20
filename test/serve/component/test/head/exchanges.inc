static void send_reply(const char *src, size_t n) {
  while (n) {
    ssize_t wrote;
    wait_for(peer,POLLOUT);
    wrote = send(peer,src,n,0);
    CHECK(wrote > 0 && (size_t)wrote <= n);
    n -= (size_t)wrote;
    src += wrote;
  }
}

static void fragment(const char *src, size_t n) {
  size_t target = job.reply.used+n;
  send_reply(src,n);
  while (job.reply.used < target) {
    wait_for(owner,POLLIN);
    waiting();
  }
  CHECK(job.reply.used == target);
  waiting();
}

static void closed(void) {
  char extra;
  wait_for(peer,POLLIN);
  CHECK(recv(peer,&extra,1,0) == 0);
  CHECK(close(peer) == 0);
  peer = -1;
  no_other();
  ++replies;
}

static void finish(ServePriceStatus status) {
  CHECK(shutdown(peer,SHUT_WR) == 0);
  wait_for(owner,POLLIN);
  expect(2999,0,HEAD_RECEIVED,status);
  closed();
}

static void whole(const char *s, ServePriceStatus status) {
  connect_job();
  fragment(s,strlen(s));
  finish(status);
}

static void reject_extra(const char *prefix, size_t n, char last) {
  connect_job();
  fragment(prefix,n);
  send_reply(&last,1);
  wait_for(owner,POLLIN);
  expect(1002,0,HEAD_IO,SERVE_UNAVAILABLE);
  closed();
}

static void decline(ServeLocalEndpoint endpoint, uint64_t now) {
  CHECK(serve_head_begin(&job,endpoint,now) == 0 && !job.active);
  no_other();
}

static void offline(void) {
  /* Hold an assigned port without listening. Never race a free port. */
  struct sockaddr_in a;
  socklen_t size = sizeof a;
  ServeLocalEndpoint down = local;
  int guard = socket(AF_INET,SOCK_STREAM,0);
  setup(guard);
  memset(&a,0,sizeof a);
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  CHECK(bind(guard,(struct sockaddr *)&a,sizeof a) == 0 &&
        getsockname(guard,(struct sockaddr *)&a,&size) == 0 &&
        size == sizeof a && a.sin_port);
  down.port = ntohs(a.sin_port);
  CHECK(down.port != local.port);
  if (serve_head_begin(&job,down,1000)) {
    CHECK(job.active);
    owner = job.fd;
    wait_for(owner,POLLOUT);
    expect(1001,0,HEAD_IO,SERVE_UNAVAILABLE);
  }
  CHECK(!job.active && job.fd == -1 && close(guard) == 0);
  no_other();
}

int main(void) {
  char limit[199];
  size_t i;
  ServeLocalEndpoint invalid;
  bound = millis()+8000;
  open_peer();
  CHECK(SERVE_HEAD_MS == 2000 && sizeof line == 45);
  invalid = local;
  invalid.port = 0;
  decline(invalid,1000);
  invalid = local;
  invalid.ipv4[3] = 2;
  decline(invalid,1000);
  decline(local,UINT64_MAX-1999);
  for (i = 0; i < sizeof line; ++i) {
    connect_job();
    fragment(line,i);
    fragment(line+i,sizeof line-1-i);
    finish(SERVE_PRICE_OK);
  }
  whole("",SERVE_MALFORMED);
  whole("error empty\n",SERVE_EMPTY);
  whole("error badPrice\n",SERVE_BAD_PRICE);
  whole("error io\n",SERVE_IO);
  whole("error limit\n",SERVE_LIMIT);
  whole("error noSuchCode\n",SERVE_REMOTE_ERROR);
  whole("price 0 0 1 2 3 4 5 21\n",SERVE_OUT_OF_RANGE);
  whole("price 0 0 1 2 3 4 5 6",SERVE_MALFORMED);
  connect_job();
  fragment(line,sizeof line-1);
  fragment("x",1);
  finish(SERVE_MALFORMED);
  memset(limit,'a',sizeof limit);
  memcpy(limit,"error ",6);
  limit[198] = '\n';
  connect_job();
  fragment(limit,sizeof limit);
  finish(SERVE_REMOTE_ERROR);
  reject_extra(limit,sizeof limit,'\n');
  reject_extra(line,sizeof line-1,'\0');
  connect_job();
  fragment(line,sizeof line-1);
  expect(2999,0,HEAD_WAIT,SERVE_UNAVAILABLE);
  expect(3000,0,HEAD_TIMEOUT,SERVE_UNAVAILABLE);
  closed();
  connect_job();
  fragment(line,7);
  expect(1002,1,HEAD_CANCELLED,SERVE_UNAVAILABLE);
  closed();
  connect_job();
  fragment(line,sizeof line-1);
  CHECK(shutdown(peer,SHUT_WR) == 0);
  wait_for(owner,POLLIN);
  expect(3000,0,HEAD_TIMEOUT,SERVE_UNAVAILABLE);
  closed();
  offline();
  whole(line,SERVE_PRICE_OK);
  CHECK(requests == 61 && replies == 61 && close(listener) == 0);
  puts("price channel 61 fresh 45 splits 3 refused 3 interrupted offline 1 recovery 1");
  return 0;
}
