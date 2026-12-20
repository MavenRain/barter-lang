/* Keep just the header and the number of bytes successfully sent.
   The independent owner receives and validates the full response. */
#ifdef TEST_BOUNDARY_STREAM
#include "request.inc"
#endif
typedef struct {
  int fd, lost, complete;
#ifdef TEST_BOUNDARY_STREAM
  InputTrace input;
#endif
  size_t header, body, expected;
#ifdef TEST_SLOTS
  size_t received;
  char first[12];
#endif
#ifdef TEST_SHORT_WRITES
  uint64_t progress;
#endif
  char prefix[98305];
} WatchedSocket;
static WatchedSocket opened[16];

#ifdef TEST_SHORT_WRITES
#include <poll.h>
#include <time.h>
static uint64_t measured_write_ms(void) {
  struct timespec now;
  OBSERVE(!clock_gettime(CLOCK_MONOTONIC,&now));
  return (uint64_t)now.tv_sec*1000+(uint64_t)now.tv_nsec/1000000;
}
#endif

static WatchedSocket *tracked(int fd) {
  if (fd > 3) {
    for (size_t i = 0; i < sizeof opened/sizeof opened[0]; ++i)
      if (opened[i].fd == fd) return opened+i;
  }
  return NULL;
}

static int watch_accept(int fd, struct sockaddr *addr, socklen_t *len) {
  int got = accept(fd,addr,len);
  if (got >= 0) {
    struct sockaddr_in peer;
    socklen_t size = sizeof peer;
    size_t i = 0;
    OBSERVE(got > 3 && !tracked(got) &&
            !getpeername(got,(struct sockaddr *)&peer,&size) && size == sizeof peer &&
            peer.sin_family == AF_INET && peer.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    while (i < sizeof opened/sizeof opened[0] && opened[i].fd) ++i;
    OBSERVE(i < sizeof opened/sizeof opened[0]);
    opened[i].fd = got;
#ifdef TEST_SHORT_WRITES
    {
      int amount = 8192;
      socklen_t len_out = sizeof amount;
      OBSERVE(!setsockopt(got,SOL_SOCKET,SO_SNDBUF,&amount,sizeof amount) &&
              !getsockopt(got,SOL_SOCKET,SO_SNDBUF,&amount,&len_out) &&
              len_out == sizeof amount && amount > 0 && amount <= 32768);
    }
#endif
  }
  return got;
}

static void watch_length(WatchedSocket *w) {
  const char *key = "\r\nContent-Length: ";
  const char *digits = strstr(w->prefix,key);
  size_t n = 0;
  if (!strncmp(w->prefix,"HTTP/1.1 204 ",13)) {
    OBSERVE(!digits);
  } else {
    OBSERVE(digits);
    digits += strlen(key);
    OBSERVE(!strstr(digits,key) && *digits >= '0' && *digits <= '9');
    do {
      n = n*10+(unsigned)(*digits++-'0');
      OBSERVE(n <= 262144);
    } while (*digits >= '0' && *digits <= '9');
    OBSERVE(!strncmp(digits,"\r\n",2));
  }
  w->expected = n;
  w->complete = 1;
}

static ssize_t watch_send(int fd, const void *bytes, size_t size, int flags) {
  WatchedSocket *w = tracked(fd);
  const char *p = bytes;
  ssize_t sent = send(fd,bytes,size,flags);
  if (w && sent > 0) {
    size_t left = (size_t)sent;
    OBSERVE(!w->lost && left <= size);
    if (!w->header) SIGNAL_EVENT(WATCH_FIRST_WRITE,1);
    while (left && !w->complete) {
      OBSERVE(w->header < sizeof w->prefix-1 && *p);
      w->prefix[w->header++] = *p++;
      --left;
      if (w->header >= 4 && !memcmp(w->prefix+w->header-4,"\r\n\r\n",4))
        watch_length(w);
    }
    OBSERVE(left <= w->expected-w->body);
    w->body += left;
#ifdef TEST_SHORT_WRITES
    w->progress = measured_write_ms();
#endif
  }
  return sent;
}

static ssize_t watch_recv(int fd, void *bytes, size_t size, int flags) {
  WatchedSocket *w = tracked(fd);
  ssize_t got = recv(fd,bytes,size,flags);
#ifdef TEST_BOUNDARY_STREAM
  if (w && got > 0 && !(flags & MSG_PEEK))
    trace_request(&w->input,bytes,(size_t)got);
#endif
#ifdef TEST_SLOTS
  if (w && got > 0 && !(flags & MSG_PEEK) && w->received < sizeof w->first) {
    size_t n = sizeof w->first - w->received;
    if ((size_t)got < n) n = (size_t)got;
    memcpy(w->first+w->received,bytes,n);
    w->received += n;
    if (w->received == sizeof w->first &&
        !memcmp(w->first,"POST /fmt HT",sizeof w->first)) {
      unsigned live = 0;
      for (size_t i=0; i<sizeof opened/sizeof opened[0]; ++i)
        if (opened[i].fd) ++live;
      SIGNAL_EVENT(WATCH_PARTIAL,live);
    }
  }
#endif
  if (w && !w->lost && got < 0 && errno == ECONNRESET) {
    w->lost = 1;
    SIGNAL_EVENT(WATCH_LOST,1);
  }
  return got;
}

static int watch_close(int fd) {
  WatchedSocket *w = tracked(fd);
#ifdef TEST_SHORT_WRITES
  if (w && w->complete && w->body && w->body < w->expected) {
    struct pollfd writable = {fd,POLLOUT,0};
    uint64_t now = measured_write_ms();
    uint64_t span[4] = {w->body,w->expected,w->progress,now};
    OBSERVE(w->progress && now >= w->progress && !w->lost &&
            !poll(&writable,1,0) && !writable.revents);
    observe_event(WATCH_BLOCKED,1,span,sizeof span);
  }
#endif
  int rc = close(fd);
  if (w) {
    OBSERVE(!rc);
    SIGNAL_EVENT(WATCH_FINISH,!w->lost && w->complete && w->body == w->expected);
    memset(w,0,sizeof *w);
  }
  return rc;
}
