#include "serve/head.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static ServeHeadState close_head(ServeHead *job, ServeHeadState state) {
  int fd = job->fd;
  job->fd = -1;
  job->active = 0;
  if (close(fd) != 0) return HEAD_IO;
  return state;
}

int serve_head_begin(ServeHead *job, ServeLocalEndpoint ep, uint64_t now) {
  static const unsigned char local[] = {127,0,0,1};
  struct sockaddr_in address;
  int on = 1, fd;
  if (!job || job->active) return 0;
  memset(job,0,sizeof *job);
  job->fd = -1;
  if (!ep.port || memcmp(ep.ipv4,local,sizeof local) ||
      now > UINT64_MAX-SERVE_HEAD_MS) return 0;
  memset(&address,0,sizeof address);
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  address.sin_port = htons(ep.port);
  fd = socket(AF_INET,SOCK_STREAM,0);
  if (fd < 0) return 0;
  job->fd = fd;
  if (fcntl(fd,F_SETFD,FD_CLOEXEC) < 0 ||
      fcntl(fd,F_SETFL,O_NONBLOCK) < 0 ||
      setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&on,sizeof on) != 0) {
    close_head(job,HEAD_IO);
    return 0;
  }
  if (connect(fd,(struct sockaddr *)&address,sizeof address) == 0)
    job->connected = 1;
  else if (errno != EINPROGRESS) {
    close_head(job,HEAD_IO);
    return 0;
  }
  job->deadline = now+SERVE_HEAD_MS;
  job->active = 1;
  return 1;
}

static int temporary(void) {
  return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

ServeHeadState serve_head_step(ServeHead *job, uint64_t now, int cancel,
                                ServePrice *price) {
  static const char request[] = "price\n";
  char buffer[sizeof job->reply.bytes];
  ssize_t n;
  if (price) memset(price,0,sizeof *price);
  if (!job || !job->active) return HEAD_IO;
  if (!price) return close_head(job,HEAD_IO);
  if (cancel) return close_head(job,HEAD_CANCELLED);
  if (now >= job->deadline) return close_head(job,HEAD_TIMEOUT);

  if (!job->connected) {
    struct pollfd fd = {job->fd,POLLOUT,0};
    int error = 0, ready = poll(&fd,1,0);
    socklen_t size = sizeof error;
    if (!ready || (ready < 0 && errno == EINTR)) return HEAD_WAIT;
    if (ready < 0 || !(fd.revents & POLLOUT) ||
        getsockopt(job->fd,SOL_SOCKET,SO_ERROR,&error,&size) ||
        size != sizeof error || error) return close_head(job,HEAD_IO);
    job->connected = 1;
  }
  if (job->sent < sizeof request-1) {
    n = send(job->fd,request+job->sent,sizeof request-1-job->sent,0);
    if (n < 0 && temporary()) return HEAD_WAIT;
    if (n <= 0) return close_head(job,HEAD_IO);
    job->sent += (size_t)n;
    if (job->sent < sizeof request-1) return HEAD_WAIT;
  }

  n = recv(job->fd,buffer,sizeof buffer,0);
  if (n < 0 && temporary()) return HEAD_WAIT;
  if (n < 0) return close_head(job,HEAD_IO);
  if (n) {
    serve_price_feed(&job->reply,buffer,(size_t)n);
    if (job->reply.failed) return close_head(job,HEAD_IO);
    return HEAD_WAIT;
  }
  if (close_head(job,HEAD_RECEIVED) != HEAD_RECEIVED) return HEAD_IO;
  /* The parser consumes the final LF. Keep the complete raw observation
     available to the caller independently of that destructive parse. */
  ServePriceReader copy = job->reply;
  job->reply.finished = 1;
  *price = serve_price_finish(&copy,SERVE_CLEAN_EOF);
  return HEAD_RECEIVED;
}
