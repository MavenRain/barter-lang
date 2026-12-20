static void dial(void) {
  struct sockaddr_in local;
  socklen_t n = sizeof local;
  int rc;
  CHECK(peer < 0 && port > 1023 && port <= 65535);
  peer = socket(AF_INET,SOCK_STREAM,0);
  configure(peer);
  memset(&local,0,sizeof local);
  local.sin_len = sizeof local;
  local.sin_family = AF_INET;
  local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  local.sin_port = htons((uint16_t)port);
  rc = connect(peer,(struct sockaddr *)&local,sizeof local);
  if (rc) {
    int error = -1;
    socklen_t size = sizeof error;
    CHECK(errno == EINPROGRESS);
    ready(peer,POLLOUT);
    CHECK(!getsockopt(peer,SOL_SOCKET,SO_ERROR,&error,&size) &&
          size == sizeof error && !error);
  }
  CHECK(!getpeername(peer,(struct sockaddr *)&local,&n) && n == sizeof local &&
        local.sin_family == AF_INET && local.sin_addr.s_addr == htonl(INADDR_LOOPBACK) &&
        ntohs(local.sin_port) == port);
}

static void tamper(char *json, size_t *n, unsigned change) {
  char *p;
  switch (change) {
    case 1:
      p = strstr(json,"\"x402Version\":2");
      CHECK(p);
      p[14] = '1';
      break;
    case 2:
      p = strstr(json,"\"paymentRequirements\":");
      CHECK(p && (p = strstr(p,"\"amount\":\"")) != NULL);
      p[10] = '0';
      break;
    case 3:
      CHECK(*n+36 < TEST_BODY && json[*n-1] == '}');
      strcpy(json+*n-1,",\"source\":\"no-forward-sentinel\"}");
      *n = strlen(json);
      break;
    case 4:
      p = strstr(json,"\"from\":\"0xb1");
      CHECK(p);
      p[10] = 'c';
      break;
    default: CHECK(0);
  }
}

static void deliver(Step step, unsigned change) {
  char msg[TEST_BODY+TEST_HEADER];
  PaymentText outgoing = body;
  char length[128];
  const char *extra = "";
  const char *path = step == DO_VERIFY ? "/sandbox/verify" : "/sandbox/settle";
  int head, n;
  if (change && change <= 4) tamper(outgoing.data,&outgoing.len,change);
  if (change == 6) path = "/else/verify";
  n = snprintf(length,sizeof length,"Content-Length: %u\r\n",(unsigned)outgoing.len);
  CHECK(n > 0 && (size_t)n < sizeof length);
  if (change == 8) extra = length;
  if (change == 9) extra = "Transfer-Encoding: chunked\r\n";
  if (change == 10) length[0] = 0;
  if (change == 12) extra = "Authorization: no-forward-sentinel\r\n";
  if (change == 13) extra = "x-invalid: a\nb\r\n";
  head = snprintf(msg,sizeof msg,
    "%s %s HTTP/1.1\r\nHost: %s:%u\r\n"
    "Content-Type: %s\r\nAccept: application/json\r\n"
    "Connection: close\r\n%s%s\r\n",change == 5 ? "GET" : "POST",path,
    change == 7 ? "other.invalid" : "127.0.0.1",port,
    change == 11 ? "text/plain" : "application/json",length,extra);
  CHECK(head > 0 && head < TEST_HEADER && outgoing.len && outgoing.len < TEST_BODY);
  if (change == 14) --outgoing.len;
  memcpy(msg+head,outgoing.data,outgoing.len);
  keep(3,msg,(size_t)head+outgoing.len);
  if (!change && exchanges == 0) {
    put_bytes(peer,msg,1);
    put_bytes(peer,msg+1,(size_t)head-2);
    put_bytes(peer,msg+head-1,outgoing.len+1);
  } else put_bytes(peer,msg,(size_t)head+outgoing.len);
  if (change != 15 && change != 16) CHECK(shutdown(peer,SHUT_WR) == 0);
}

static int receive_one(void) {
  ssize_t n;
  CHECK(used < sizeof received-1);
  do {
    ready(peer,POLLIN);
    n = read(peer,received+used,sizeof received-1-used);
  } while (n < 0 && fleeting());
  CHECK(n >= 0);
  used += (size_t)n;
  received[used] = 0;
  return n != 0;
}

static void held(Step step, ReplyMode mode) {
  struct pollfd wait = {peer,POLLIN,0};
  if (mode == HOLD_BODY) {
    const char *separator;
    event(STUB_HEADERS,step,mode);
    while (!(separator = strstr(received,"\r\n\r\n"))) CHECK(receive_one());
    CHECK(separator+4 == received+used);
  }
  CHECK(!poll(&wait,1,0) && !wait.revents);
  command(STUB_CONTINUE,step,mode);
  ++barriers;
}

static void exchange(Step step, ReplyMode mode, unsigned change) {
  command(STUB_PLAN,step,mode);
  event(STUB_ARMED,step,mode);
  dial();
  used = 0;
  received[0] = 0;
  deliver(step,change);
  if (change < 5 || change >= 15) {
    event(STUB_REQUEST,step,mode);
    if (change == 15) {
      CHECK(mode == HOLD_REQUEST && step == DO_SETTLE);
      keep(6,"x",1);
      put_bytes(peer,"x",1);
      CHECK(!shutdown(peer,SHUT_WR));
      command(STUB_TIME,step,mode);
      event(STUB_TIME,step,mode);
      CHECK(!totals.consumed && !totals.submissions);
      ++barriers;
    }
    if (mode == HOLD_BODY || mode == HOLD_REQUEST) held(step,mode);
  }
  while (receive_one()) { }
  CHECK(!close(peer));
  peer = -1;
  keep(4,received,used);
  CHECK(strlen(received) == used);
  event(STUB_FINISHED,step,mode);
  ++exchanges;
}
