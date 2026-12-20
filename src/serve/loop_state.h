/* Private to loop.c. Each peer owns one immutable input through routing,
   then either the decoded call input or its own small control reply.
   There is only one worker object and one large serialized answer. */
enum {
  LOOP_PEERS = 8, LOOP_IDLE = 5000, LOOP_SLICE = 65536,
  LOOP_DEFER = 512, LOOP_CONTROL = 32768
};

typedef enum { PEER_FREE, PEER_INPUT, PEER_TOOL, PEER_WRITE } PeerState;
typedef struct {
  int fd, lost;
  PeerState state;
  uint64_t until;
  ServeFrame parser;
  char *input;
  size_t used, sent;
  ServeResponse response;
  CountRecord count;
} LoopPeer;

typedef struct {
  LoopPeer *owner;
  ServeFlow flow;
  McpCall call;
  McpPending id;
  int cancelled, room;
  ServeHead price;
  ServePost post;
  ServeAuthor author;
  McpSpan result;
  char exchange[EXCHANGE_CAP];
  size_t exchange_bytes;
} LoopTool;

typedef struct {
  int listener, failed;
  const ServeConfig *cfg;
  const ServeTransportPolicy *policy;
  CountLog *book;
  ServeRouter router;
  ServeReservations reservations;
  CountRecord deferred[LOOP_DEFER];
  size_t queued;
  LoopPeer peers[LOOP_PEERS];
  LoopTool tool;
  McpScratch scratch;
  char object[MCP_OBJECT_MAX], wire[MCP_REPLY_MAX];
} ServeLoop;

static volatile sig_atomic_t loop_stop;

static void loop_interrupt(int signal_number) {
  (void)signal_number;
  loop_stop = 1;
}

static int loop_later(void) {
  return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

static ServeMoment loop_time(ServeLoop *s) {
  struct timespec now;
  time_t seconds = time(NULL);
  if (seconds < 0 || clock_gettime(CLOCK_MONOTONIC,&now) || now.tv_sec < 0 ||
      (uint64_t)now.tv_sec > ((uint64_t)INT64_MAX-60000)/1000) {
    s->failed = 1;
    return (ServeMoment){0,(uint64_t)INT64_MAX};
  }
  return (ServeMoment){(uint64_t)seconds,
    (uint64_t)now.tv_sec*1000u+(uint64_t)now.tv_nsec/1000000u};
}

static int draining(const ServeLoop *s) {
  return loop_stop || s->failed || s->tool.flow.halt;
}

static void release_peer(ServeLoop *s, LoopPeer *p) {
  if (close(p->fd)) s->failed = 1;
  free(p->input);
  memset(p,0,sizeof *p);
}

/* A submit row can be followed only by the matching disposition.
   Preserve the order of independent controls, including their delivery,
   while settlement continues. Leave capacity for already admitted work. */
static int log_control(ServeLoop *s, CountRecord row) {
  if (s->book->state == COUNT_SUBMITTED && s->queued < LOOP_DEFER) {
    s->deferred[s->queued++] = row;
    return 1;
  }
  if (s->book->state == COUNT_READY && serve_count_append(s->book,row)) return 1;
  s->failed = 1;
  return 0;
}

static int log_tool(ServeLoop *s, CountRecord row) {
  if (!serve_count_append(s->book,row)) {
    s->failed = 1;
    return 0;
  }
  if (s->book->state == COUNT_READY) {
    for (size_t i = 0; i < s->queued; ++i) {
      if (!serve_count_append(s->book,s->deferred[i])) {
        s->failed = 1;
        break;
      }
    }
    s->queued = 0;
  }
  return 1;
}
