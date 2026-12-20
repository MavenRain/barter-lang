/* One nonblocking service owner. The only large output belongs to the
   single active tool. No tool queue and no transfer on a control path. */
#define _DARWIN_C_SOURCE
#include "serve/service.h"
#include "serve/author.h"
#include "serve/head.h"
#include "serve/post.h"
#include "serve/response.h"
#include "payment_bytes.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "loop_state.h"
#include "loop_route.h"
#include "loop_effects.h"
#include "loop_job.h"
#include "loop_io.h"

static int service_pass(ServeLoop *s) {
  struct pollfd events[LOOP_PEERS+2];
  LoopPeer *free_slot = NULL;
  int pending = 0, delay = s->tool.owner ? 2 : 50;
  uint64_t now = loop_time(s).monotonic_ms;
  for (size_t i = 0; i < LOOP_PEERS; ++i) {
    LoopPeer *p = &s->peers[i];
    struct pollfd *io = events+i;
    io->fd = -1;
    io->events = io->revents = 0;
    if (p->state == PEER_INPUT && draining(s)) release_peer(s,p);
    if (p->state == PEER_FREE) {
      if (!free_slot) free_slot = p;
      continue;
    }
    ++pending;
    if (p->state == PEER_TOOL) continue;
    io->fd = p->fd;
    io->events = p->state == PEER_WRITE ? POLLOUT : POLLIN;
    if (p->until <= now || p->parser.state == FRAME_FULL) delay = 0;
    else if (p->until-now < (uint64_t)delay) delay = (int)(p->until-now);
  }
  if (!pending && draining(s)) return 0;
  events[LOOP_PEERS] = (struct pollfd){-1,POLLIN,0};
  if (!draining(s) && free_slot && s->queued+3*LOOP_PEERS <= LOOP_DEFER)
    events[LOOP_PEERS].fd = s->listener;
  events[LOOP_PEERS+1] = (struct pollfd){-1,0,0};
  if (s->tool.owner && s->tool.author.active && !s->tool.author.eof &&
      s->tool.author.fd >= 0) {
    events[LOOP_PEERS+1].fd = s->tool.author.fd;
    events[LOOP_PEERS+1].events =
      (!s->tool.author.stopping && s->tool.author.sent < s->tool.author.input.len)
      ? POLLOUT : POLLIN;
  }
  if (poll(events,LOOP_PEERS+2,delay) < 0) {
    if (errno == EINTR) return 1;
    /* Poll may keep failing. Drain without waiting for another event.
       Stop pending work, but finish an issued settlement and reap any
       worker before returning. Do not claim delivery without a send. */
    s->failed = 1;
    for (size_t i = 0; i < LOOP_PEERS; ++i) {
      LoopPeer *p = &s->peers[i];
      if (p->state == PEER_WRITE) delivered(s,p,0);
    }
    drive_job(s);
    return 1;
  }
  now = loop_time(s).monotonic_ms;
  if (events[LOOP_PEERS].revents & (POLLERR|POLLHUP|POLLNVAL)) s->failed = 1;
  if (!draining(s) && free_slot && (events[LOOP_PEERS].revents & POLLIN))
    accept_peer(s,free_slot);

  /* Route and answer ready controls before advancing work. A successful
     cancellation must be visible to the worker owner on this turn. */
  for (size_t i = 0; i < LOOP_PEERS; ++i) {
    LoopPeer *p = &s->peers[i];
    if (events[i].revents & POLLNVAL) s->failed = 1;
    if (p->state == PEER_INPUT && !draining(s) &&
        (events[i].revents || p == free_slot || now >= p->until ||
         p->parser.state == FRAME_FULL)) {
      receive_peer(s,p,now);
      if (p->state == PEER_WRITE) write_peer(s,p,loop_time(s).monotonic_ms);
    } else if (p->state == PEER_WRITE && (events[i].revents || now >= p->until))
      write_peer(s,p,now);
  }
  drive_job(s);
  return 1;
}

static int run_service(ServeLoop *s) {
  struct sigaction handler, old_term, old_int;
  sigset_t signals, old_mask;
  int result = 1;
  memset(&handler,0,sizeof handler);
  loop_stop = 0;
  handler.sa_handler = loop_interrupt;
  if (sigemptyset(&handler.sa_mask) || sigemptyset(&signals) ||
      sigaddset(&signals,SIGINT) || sigaddset(&signals,SIGTERM) ||
      sigaction(SIGTERM,&handler,&old_term)) return 1;
  if (!sigaction(SIGINT,&handler,&old_int)) {
    if (!sigprocmask(SIG_UNBLOCK,&signals,&old_mask)) {
      if (!loop_stop && serve_listening()) {
        while (service_pass(s)) {}
        result = s->failed || s->queued || s->book->state != COUNT_READY;
      }
      if (sigprocmask(SIG_SETMASK,&old_mask,NULL)) result = 1;
    }
    if (sigaction(SIGINT,&old_int,NULL)) result = 1;
  }
  if (sigaction(SIGTERM,&old_term,NULL)) result = 1;
  return result;
}

int serve_loop(int listener, const ServeConfig *cfg,
               const ServeTransportPolicy *policy, CountLog *book) {
  ServeLoop *s;
  int result;
  if (listener < 3 || !cfg || !policy || !book || book->fd < 3 ||
      book->state != COUNT_READY || book->fd == listener ||
      !cfg->origin.len || cfg->origin.len > sizeof cfg->origin.bytes ||
      !serve_author_available()) return 1;
  s = calloc(1,sizeof *s);
  if (!s) return 1;
  s->listener = listener;
  s->cfg = cfg;
  s->policy = policy;
  s->book = book;
  result = run_service(s);
  free(s);
  return result;
}
