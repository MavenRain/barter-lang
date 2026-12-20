#include <netinet/tcp.h>

static void nonblocking(int fd) {
  REQUIRE(fd >= 3 && fcntl(fd,F_SETFL,O_NONBLOCK) == 0 &&
          fcntl(fd,F_SETFD,FD_CLOEXEC) == 0);
}

static void local_socket(int fd) {
  int on = 1;
  nonblocking(fd);
  REQUIRE(!setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&on,sizeof on));
}

void local_pair(int pair[2]) {
  REQUIRE(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
  local_socket(pair[0]);
  REQUIRE(pair[1] > 3 && !fcntl(pair[1],F_SETFD,FD_CLOEXEC));
}

static struct sockaddr_in address(uint16_t port) {
  struct sockaddr_in a;
  memset(&a,0,sizeof a);
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  a.sin_port = htons(port);
  return a;
}

uint16_t assign_local(void) {
  struct sockaddr_in a = address(0);
  socklen_t size = sizeof a;
  int fd = socket(AF_INET,SOCK_STREAM,0);
  local_socket(fd);
  REQUIRE(!bind(fd,(struct sockaddr *)&a,size) &&
          !getsockname(fd,(struct sockaddr *)&a,&size) && size == sizeof a &&
          a.sin_family == AF_INET && a.sin_addr.s_addr == htonl(INADDR_LOOPBACK) &&
          ntohs(a.sin_port) >= 1024 && close(fd) == 0);
  /* The new owner must positively report successful bind before any connect.
     Losing this port race invalidates the run and never causes a retry. */
  return ntohs(a.sin_port);
}

static int connect_width(uint16_t port, int width) {
  struct sockaddr_in a = address(port), got;
  socklen_t n = sizeof got;
  int fd;
  REQUIRE(port >= 1024);
  fd = socket(AF_INET,SOCK_STREAM,0);
  local_socket(fd);
  if (width) {
    int actual, noopt = 1;
    socklen_t size = sizeof actual;
    /* Disable RFC 1323 window scaling so Darwin lo0 (326 KiB rcvbuf) still
       enforces genuine kernel backpressure below the 196 KiB test body. */
    REQUIRE(!setsockopt(fd,IPPROTO_TCP,TCP_NOOPT,&noopt,sizeof noopt) &&
            !setsockopt(fd,SOL_SOCKET,SO_RCVBUF,&width,sizeof width) &&
            !getsockopt(fd,SOL_SOCKET,SO_RCVBUF,&actual,&size) &&
            size == sizeof actual && actual > 0 && actual <= 32768);
  }
  if (connect(fd,(struct sockaddr *)&a,sizeof a)) {
    int error = -1;
    socklen_t length = sizeof error;
    REQUIRE(errno == EINPROGRESS);
    ready_io(fd,POLLOUT);
    REQUIRE(!getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&length) &&
            length == sizeof error && !error);
  }
  REQUIRE(!getpeername(fd,(struct sockaddr *)&got,&n) && n == sizeof got &&
          got.sin_family == AF_INET && got.sin_addr.s_addr == a.sin_addr.s_addr &&
          got.sin_port == a.sin_port);
  return fd;
}

int connect_local(uint16_t port) {
  return connect_width(port,0);
}

int narrow_socket(uint16_t port) {
  return connect_width(port,8192);
}
