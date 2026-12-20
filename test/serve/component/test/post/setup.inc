static int temporary_error(void) {
  return errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK;
}

static void protect(int fd) {
  int on = 1;
  CHECK(fd >= 3 && !fcntl(fd,F_SETFD,FD_CLOEXEC) && !fcntl(fd,F_SETFL,O_NONBLOCK));
  CHECK(!setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&on,sizeof on));
}

static int open_local(unsigned short *assigned) {
  struct sockaddr_in a;
  socklen_t length = sizeof a;
  int fd = socket(AF_INET,SOCK_STREAM,0);
  protect(fd);
  memset(&a,0,sizeof a);
  a.sin_len = sizeof a;
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  CHECK(!bind(fd,(struct sockaddr *)&a,length) && !listen(fd,4));
  CHECK(!getsockname(fd,(struct sockaddr *)&a,&length) && length == sizeof a);
  CHECK(a.sin_family == AF_INET && a.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
  *assigned = ntohs(a.sin_port);
  CHECK(*assigned >= 1024);
  return fd;
}

static void quiet(int fd) {
  struct pollfd f = {fd,POLLIN,0};
  int n;
  do { n = poll(&f,1,0); } while (n < 0 && errno == EINTR);
  CHECK(!n && !f.revents);
}

static void configure(void) {
  char a[20], b[20], base[64], proxy[64], pay[43];
  const char *network = "eip155:84532";
  ServeTokenInput token = {{a,sizeof a},6,{"fixture",7},{"q",1}};
  ServeProfileReference reference = {{network,0},{{b,sizeof b},6,{"fixture",7},{"q",1}}};
  ServeConfigResult result;
  ServeSetting fields[7];
  int n;
  peer = open_local(&port);
  other = open_local(&trap);
  CHECK(other != peer && port != trap);
  n = snprintf(proxy,sizeof proxy,"http://127.0.0.1:%u",(unsigned)trap);
  CHECK(n > 0 && (size_t)n < sizeof proxy);
  CHECK(!setenv("http_proxy",proxy,1) && !setenv("ALL_PROXY",proxy,1) &&
        !setenv("no_proxy","unmatched.invalid",1));
  n = snprintf(base,sizeof base,"http://127.0.0.1:%u",(unsigned)port);
  CHECK(n > 0 && (size_t)n < sizeof base);
  memset(a,55,sizeof a);
  memset(b,55,sizeof b);
  memset(pay,'8',sizeof pay);
  pay[0] = '0';
  pay[1] = 'x';
  pay[42] = 0;
  memset(payload,' ',sizeof payload);
  memcpy(payload,entity,sizeof entity-1);
  reference.network.len = strlen(network);
  loopback = (ServeTransportPolicy){SERVE_TEST_LOOPBACK,port};
  fields[0] = (ServeSetting){SERVE_LISTEN,{port == 10761 ? "10763" : "10761",5},NULL};
  fields[1] = (ServeSetting){SERVE_PRICE_PORT,{port == 10762 ? "10764" : "10762",5},NULL};
  fields[2] = (ServeSetting){SERVE_ORIGIN,{"https://caller.invalid",22},NULL};
  fields[3] = (ServeSetting){SERVE_FACILITATOR,{base,strlen(base)},NULL};
  fields[4] = (ServeSetting){SERVE_PAY_TO,{pay,42},NULL};
  fields[5] = (ServeSetting){SERVE_PROFILE,{network,strlen(network)},&token};
  fields[6] = (ServeSetting){SERVE_COUNTS,{"/fixture/unused",15},NULL};
  result = serve_config_validate(fields,7,&reference,&loopback,&config);
  CHECK(result.field == SERVE_NO_FIELD && result.reason == SERVE_CFG_OK);
  CHECK(config.facilitator.len == strlen(base) && !memcmp(config.facilitator.bytes,base,strlen(base)));
}
