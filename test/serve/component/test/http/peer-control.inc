/* Private test-only child and recording. FDs 0, 1 and 2 stay under
   the meter and fd 3 is the only inherited private channel. */
static void halt(int line) {
  int status;
  if (peer >= 0) (void)close(peer);
  if (controller >= 0) (void)close(controller);
  if (record >= 0) (void)close(record);
  if (child > 0) {
    pid_t n;
    (void)kill(child,SIGKILL);
    do { n = waitpid(child,&status,0); } while (n < 0 && errno == EINTR);
  }
  fprintf(stderr,"peer assertion %d at exchange %u\n",line,exchanges+1);
  exit(1);
}

static uint64_t milliseconds(void) {
  struct timespec t;
  CHECK(clock_gettime(CLOCK_MONOTONIC,&t) == 0 && t.tv_sec >= 0);
  return (uint64_t)t.tv_sec*1000u+(uint64_t)t.tv_nsec/1000000u;
}

static void ready(int fd, short event) {
  struct pollfd p = {fd,event,0};
  int n;
  for (;;) {
    uint64_t now = milliseconds();
    CHECK(now < end && end-now <= 9000);
    n = poll(&p,1,(int)(end-now));
    if (n < 0 && errno == EINTR) continue;
    CHECK(n == 1 && !(p.revents & POLLNVAL) &&
          (p.revents & (event|POLLERR|POLLHUP)));
    return;
  }
}

static void configure(int fd) {
  int one = 1;
  CHECK(fd >= 0 && fcntl(fd,F_SETFL,O_NONBLOCK) == 0 &&
        fcntl(fd,F_SETFD,FD_CLOEXEC) == 0 &&
        setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof one) == 0);
}

static int fleeting(void) {
  return errno == EINTR || errno == EWOULDBLOCK || errno == EAGAIN;
}

static void put_bytes(int fd, const void *src, size_t n) {
  const unsigned char *bytes = src;
  while (n) {
    ssize_t rc;
    if (fd != record) ready(fd,POLLOUT);
    rc = write(fd,bytes,n);
    if (rc < 0 && fleeting()) continue;
    CHECK(rc > 0 && (size_t)rc <= n);
    bytes += rc;
    n -= (size_t)rc;
  }
}

static void keep(unsigned kind, const void *p, size_t n) {
  uint32_t head[3];
  static size_t saved_bytes;
  CHECK(n <= sizeof received && sizeof head+n <= 4*1024*1024-saved_bytes);
  saved_bytes += sizeof head+n;
  head[0] = htonl(exchanges+1);
  head[1] = htonl(kind);
  head[2] = htonl((uint32_t)n);
  put_bytes(record,head,sizeof head);
  put_bytes(record,p,n);
}

static void command(StubAction action, Step step, ReplyMode mode) {
  StubMessage m;
  memset(&m,0,sizeof m);
  m.action = action;
  m.serial = serial;
  m.port = port;
  m.step = step;
  m.mode = mode;
  m.now = tick;
  if (action == STUB_PLAN) m.ticket = subject;
  keep(1,&m,sizeof m);
  put_bytes(controller,&m,sizeof m);
}

static void event(StubAction expected, Step step, ReplyMode mode) {
  StubMessage m;
  size_t n = 0;
  while (n < sizeof m) {
    ssize_t rc;
    ready(controller,POLLIN);
    rc = read(controller,(unsigned char *)&m+n,sizeof m-n);
    if (rc < 0 && fleeting()) continue;
    CHECK(rc > 0 && (size_t)rc <= sizeof m-n);
    n += (size_t)rc;
  }
  keep(2,&m,sizeof m);
  CHECK(m.action == expected && m.serial == serial &&
        m.step == step && m.mode == mode);
  if (expected == STUB_READY) {
    CHECK(m.port > 1023 && m.port <= 65535);
    port = m.port;
  }
  CHECK(m.port == port);
  totals = m.totals;
}

static void start_peer(void) {
  int pair[2];
  struct stat st;
  (void)umask(077);
  end = milliseconds()+9000;
  CHECK(socketpair(AF_UNIX,SOCK_STREAM,0,pair) == 0);
  CHECK(pair[0] >= 3 && pair[1] >= 3);
  configure(pair[0]);
  child = fork();
  CHECK(child >= 0);
  if (!child) {
    char *argv[] = {"build/facilitator",NULL};
    if (close(pair[0]) || (pair[1] != 3 && dup2(pair[1],3) != 3)) _exit(120);
    if (pair[1] != 3 && close(pair[1])) _exit(121);
    if (fcntl(3,F_SETFD,0)) _exit(122);
    execv(argv[0],argv);
    _exit(123);
  }
  controller = pair[0];
  CHECK(close(pair[1]) == 0);
  record = open("../proof/peer.bin",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
  CHECK(record >= 0 && !fstat(record,&st) && S_ISREG(st.st_mode) &&
        st.st_uid == geteuid() && st.st_nlink == 1 && st.st_size == 0 &&
        (st.st_mode & 07777) == 0600);
  event(STUB_READY,(Step)0,PLAIN);
}

static void issue(ExampleTool tool, Carrier via) {
  ++serial;
  CHECK(fixture_ticket(&subject,via,tool,serial+2,1+(serial%20),tick));
  CHECK(fixture_exchange(&subject,&body));
}

static void finish_peer(void) {
  int status;
  struct stat st;
  unsigned char byte;
  pid_t got;
  ssize_t rc;
  command(STUB_STOP,(Step)0,PLAIN);
  event(STUB_CLOSED,(Step)0,PLAIN);
  do {
    ready(controller,POLLIN);
    rc = read(controller,&byte,1);
  } while (rc < 0 && fleeting());
  CHECK(rc == 0 && close(controller) == 0);
  controller = -1;
  do { got = waitpid(child,&status,0); } while (got < 0 && errno == EINTR);
  CHECK(got == child);
  child = -1;
  keep(5,&status,sizeof status);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  CHECK(fsync(record) == 0 && fstat(record,&st) == 0 && st.st_size > 0 &&
        st.st_size <= 4*1024*1024 && close(record) == 0);
  record = -1;
  CHECK(milliseconds() <= end);
}
