/* Standalone local test peer. The parent owns an inherited socketpair.
   There is no environment, port option, path option or network control
   interface. The only network endpoint is a numeric loopback listener. */
#define _DARWIN_C_SOURCE
#include "stub.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

enum { TICKETS = 128, MAX_COMMANDS = 512 };
typedef struct {
  int control, listener;
  unsigned port, issued;
  uint64_t until;
  StubMessage command;
  Stub *active;
} Peer;
static Stub accounts[TICKETS];

/* This integration peer reports the actual request and response over
   the private channel. Preserve original bytes before parsing or edits. */
static unsigned char from_service[TEST_HEADER+TEST_BODY+2];
static unsigned char to_service[110592];
static size_t incoming, outgoing;

static int observe_input(const void *bytes, size_t n) {
  if (n > sizeof from_service-incoming) return 0;
  memcpy(from_service+incoming,bytes,n);
  incoming += n;
  return 1;
}

static uint64_t clock_ms(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC,&ts) || ts.tv_sec < 0) return UINT64_MAX;
  return (uint64_t)ts.tv_sec*1000u+(uint64_t)ts.tv_nsec/1000000u;
}

static int nonblocking(int fd) {
  int yes = 1;
  return fcntl(fd,F_SETFL,O_NONBLOCK) == 0 &&
         fcntl(fd,F_SETFD,FD_CLOEXEC) == 0 &&
         setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&yes,sizeof yes) == 0;
}

static int again(void) {
  return errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK;
}

static int wait_for(int fd, short interest, uint64_t until) {
  struct pollfd p = {fd,interest,0};
  for (;;) {
    uint64_t now = clock_ms();
    int count;
    if (now >= until || until-now > 9000) return 0;
    count = poll(&p,1,(int)(until-now));
    if (count < 0 && errno == EINTR) continue;
    return count == 1 && !(p.revents&POLLNVAL) &&
           (p.revents & (interest|POLLHUP|POLLERR));
  }
}

static int transmit(int fd, const void *bytes, size_t n, uint64_t until) {
  const unsigned char *p = bytes;
  while (n) {
    ssize_t sent;
    if (!wait_for(fd,POLLOUT,until)) return 0;
    sent = write(fd,p,n);
    if (sent < 0 && again()) continue;
    if (sent < 1 || (size_t)sent > n) return 0;
    if (fd != 3) {
      if ((size_t)sent > sizeof to_service-outgoing) return 0;
      memcpy(to_service+outgoing,p,(size_t)sent);
      outgoing += (size_t)sent;
    }
    n -= (size_t)sent;
    p += sent;
  }
  return 1;
}

static int receive_command(Peer *p, StubMessage *cmd) {
  size_t done = 0;
  while (done < sizeof *cmd) {
    ssize_t n;
    if (!wait_for(p->control,POLLIN,p->until)) return 0;
    n = read(p->control,(unsigned char *)cmd+done,sizeof *cmd-done);
    if (n < 0 && again()) continue;
    if (n <= 0 || (size_t)n > sizeof *cmd-done) return 0;
    done += (size_t)n;
  }
  return cmd->port == p->port;
}

static int report(Peer *p, StubAction action) {
  StubMessage event;
  memset(&event,0,sizeof event);
  event.action = action;
  event.serial = p->command.serial;
  event.port = p->port;
  event.mode = p->command.mode;
  event.step = p->command.step;
  if (p->active) event.totals = p->active->totals;
  return transmit(p->control,&event,sizeof event,p->until);
}

static int matching_command(Peer *p, StubMessage *ack) {
  return receive_command(p,ack) && ack->serial == p->command.serial &&
         ack->step == p->command.step && ack->mode == p->command.mode;
}

static int proceed(Peer *p, int fd) {
  StubMessage ack;
  if (!matching_command(p,&ack)) return 0;
  if (ack.action == STUB_TIME && p->command.mode == HOLD_REQUEST) {
    unsigned char byte;
    ssize_t n;
    do {
      if (!wait_for(fd,POLLIN,p->until)) return 0;
      n = recv(fd,&byte,1,MSG_PEEK);
    } while (n < 0 && again());
    if (n != 1 || !report(p,STUB_TIME) || !matching_command(p,&ack)) return 0;
  }
  if (ack.action != STUB_CONTINUE) return 0;
  p->active->now = ack.now;
  return 1;
}

#include "endpoint.inc"
#include "input.inc"
#include "output.inc"

static int refuse_frame(Peer *p, int fd) {
  StubReply refusal = {400,"{}",2,0};
  ++p->active->totals.framing_errors;
  p->active->armed = 0;
  return respond_http(p,fd,&refusal,PLAIN);
}

static int respond(Peer *p, int fd) {
  unsigned char data[TEST_HEADER+TEST_BODY+1];
  unsigned char extra;
  ssize_t queued;
  StubReply answer;
  const unsigned char *entity = NULL;
  size_t n = 0;
  Stub *s = p->active;
  int result = request(p,fd,data,&entity,&n);
  if (result < 0) return 0;
  if (!result) return refuse_frame(p,fd);
  if (!report(p,STUB_REQUEST)) return 0;
  if (s->mode == DISCONNECT_BEFORE) {
    s->armed = 0;
    ++s->totals.dropped;
    return 1;
  }
  if (s->mode == HOLD_REQUEST && !proceed(p,fd)) return 0;
  /* Apply the same final nonblocking check after any decision barrier.
     No EOF prerequisite. More input already queued invalidates the POST. */
  do {
    if (clock_ms() >= p->until) return 0;
    queued = recv(fd,&extra,1,0);
  } while (queued < 0 && errno == EINTR);
  if (queued > 0) return observe_input(&extra,1) && refuse_frame(p,fd);
  if (queued < 0 && errno != EAGAIN && errno != EWOULDBLOCK) return 0;
  if (!stub_decide(s,p->command.step,entity,n,&answer)) return 0;
  if (s->mode == UNTIL_EOF) {
    /* A stalled peer gives no HTTP response. Require the service's own
       deadline to close this sole connection while the stub is live. */
    do {
      if (!wait_for(fd,POLLIN,p->until)) return 0;
      queued = recv(fd,&extra,1,0);
    } while (queued < 0 && again());
    if (queued) return 0;
    ++s->totals.dropped;
    return 1;
  }
  if (s->mode == DROP) {
    ++s->totals.dropped;
    return 1;
  }
  return respond_http(p,fd,&answer,s->mode);
}

static int handle(Peer *p) {
  int fd, ok;
  uint32_t lengths[2];
  incoming = outgoing = 0;
  if (!select_ticket(p) || !report(p,STUB_ARMED)) return 0;
  fd = accept_one(p);
  if (fd < 0) return 0;
  ok = respond(p,fd);
  if (shutdown(fd,SHUT_WR) && errno != ENOTCONN) ok = 0;
  if (close(fd)) ok = 0;
  lengths[0] = htonl((uint32_t)incoming);
  lengths[1] = htonl((uint32_t)outgoing);
  return ok && report(p,STUB_FINISHED) &&
         transmit(p->control,lengths,sizeof lengths,p->until) &&
         transmit(p->control,from_service,incoming,p->until) &&
         transmit(p->control,to_service,outgoing,p->until);
}

int stub_serve(int control) {
  Peer p = {0};
  unsigned i;
  int ok = 0;
  uint64_t now = clock_ms();
  if (now > UINT64_MAX-9000) return 0;
  p.until = now+9000;
  p.control = control;
  p.listener = -1;
  if (listen_local(&p) && report(&p,STUB_READY)) {
    for (i=0; i<MAX_COMMANDS && receive_command(&p,&p.command); ++i) {
      if (p.command.action == STUB_STOP) {
        ok = quiet(&p) && report(&p,STUB_CLOSED);
        break;
      }
      if (p.command.action == STUB_TIME) {
        if (!quiet(&p) || !report(&p,STUB_TIME)) break;
        continue;
      }
      if (p.command.action != STUB_PLAN || !handle(&p)) break;
    }
  }
  if (p.listener >= 0 && close(p.listener)) ok = 0;
  if (close(control)) ok = 0;
  return ok;
}

int main(int argc, char **argv) {
  (void)argv;
  return argc == 1 && stub_serve(3) ? 0 : 1;
}
