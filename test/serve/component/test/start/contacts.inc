/* Client-owned numeric IPv4 listeners. They do not send any bytes. */
#include <poll.h>

static unsigned witnesses, configured, decoys;

static void no_wait(int fd) {
  int flags = fcntl(fd,F_GETFL);
  CHECK(fd >= 3 && flags >= 0 && !fcntl(fd,F_SETFL,flags|O_NONBLOCK) &&
        !fcntl(fd,F_SETFD,FD_CLOEXEC));
}

static void ready_for(int fd, short events) {
  struct pollfd f = {fd,events,0};
  CHECK(poll(&f,1,250) == 1 && (f.revents & events) &&
        !(f.revents & (POLLNVAL|POLLERR)));
}

static void listener_address(int fd, unsigned port, struct sockaddr_in *address) {
  socklen_t n = sizeof *address;
  int value = 0;
  CHECK(!getsockname(fd,(struct sockaddr *)address,&n) && n == sizeof *address &&
        address->sin_family == AF_INET &&
        address->sin_addr.s_addr == htonl(INADDR_LOOPBACK) &&
        ntohs(address->sin_port) == port);
  n = sizeof value;
  if (!getsockopt(fd,SOL_SOCKET,SO_ACCEPTCONN,&value,&n))
    CHECK(n == sizeof value && value);
  else {
    struct pollfd probe = {fd,POLLIN,0};
    int ready;
    CHECK(errno == ENOPROTOOPT);
    ready = poll(&probe,1,0);
    if (!ready) {
      errno = 0;
      CHECK(accept(fd,NULL,NULL) == -1 && (errno == EAGAIN || errno == EWOULDBLOCK));
    } else CHECK(ready == 1 && probe.revents == POLLIN);
  }
}

static int quiet(int fd, unsigned port) {
  struct sockaddr_in a;
  struct pollfd f = {fd,POLLIN,0};
  int n;
  listener_address(fd,port,&a);
  n = poll(&f,1,0);
  CHECK((!n && !f.revents) || (n == 1 && f.revents == POLLIN));
  return n == 0;
}

static void witness(int fd, unsigned port, int other, unsigned other_port) {
  struct sockaddr_in dest, source, seen, actual;
  socklen_t n;
  int client, server, status = -1;
  unsigned char byte;
  CHECK(quiet(fd,port) && quiet(other,other_port));
  listener_address(fd,port,&dest);
  client = socket(AF_INET,SOCK_STREAM,0);
  CHECK(client >= 3);
  no_wait(client);
  status = connect(client,(struct sockaddr *)&dest,sizeof dest);
  CHECK(!status || (status == -1 && errno == EINPROGRESS));
  ready_for(client,POLLOUT);
  n = sizeof status;
  CHECK(!getsockopt(client,SOL_SOCKET,SO_ERROR,&status,&n) && n == sizeof status && !status);
  n = sizeof source;
  CHECK(!getsockname(client,(struct sockaddr *)&source,&n) && n == sizeof source &&
        source.sin_family == AF_INET && source.sin_addr.s_addr == htonl(INADDR_LOOPBACK) &&
        ntohs(source.sin_port) >= 1024);
  ready_for(fd,POLLIN);
  CHECK(!quiet(fd,port) && quiet(other,other_port));
  n = sizeof seen;
  server = accept(fd,(struct sockaddr *)&seen,&n);
  CHECK(server >= 3 && n == sizeof seen && seen.sin_family == AF_INET &&
        seen.sin_addr.s_addr == source.sin_addr.s_addr && seen.sin_port == source.sin_port);
  no_wait(server);
  n = sizeof actual;
  CHECK(!getsockname(server,(struct sockaddr *)&actual,&n) && n == sizeof actual &&
        actual.sin_family == AF_INET && actual.sin_addr.s_addr == dest.sin_addr.s_addr &&
        actual.sin_port == dest.sin_port);
  CHECK(!shutdown(client,SHUT_WR));
  ready_for(server,POLLIN|POLLHUP);
  CHECK(recv(server,&byte,1,0) == 0 && !shutdown(server,SHUT_WR));
  ready_for(client,POLLIN|POLLHUP);
  CHECK(recv(client,&byte,1,0) == 0 && !close(server) && !close(client));
  CHECK(quiet(fd,port) && quiet(other,other_port));
  ++witnesses;
}
