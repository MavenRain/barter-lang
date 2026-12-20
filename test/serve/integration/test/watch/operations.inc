static int watch_head_begin(ServeHead *job, ServeLocalEndpoint addr, uint64_t now) {
  int ok;
  OBSERVE(addr.port == test_prices);
  ok = serve_head_begin(job,addr,now);
  if (!ok) SIGNAL_EVENT(WATCH_PRICE,addr.port);
  return ok;
}

static ServeHeadState watch_head_step(ServeHead *job, uint64_t now, int cancel,
                                      ServePrice *p) {
  ServeHeadState state = serve_head_step(job,now,cancel,p);
  if (state != HEAD_WAIT) {
    OBSERVE(!job->active && job->reply.used <= sizeof job->reply.bytes);
    observe_event(WATCH_PRICE,test_prices,job->reply.bytes,job->reply.used);
  }
  return state;
}

static int watch_marker(CountLog *log, CountRecord row) {
  int ok = serve_count_append(log,row);
  if (row.event == COUNT_SUBMIT && ok) {
    OBSERVE(log->state == COUNT_SUBMITTED && log->fd > 3 &&
            log->pending.event == COUNT_SUBMIT &&
            log->pending.transport == row.transport && log->pending.subject == row.subject &&
            log->pending.height == row.height && log->pending.cents == row.cents);
    SIGNAL_EVENT(WATCH_DURABLE,1);
  }
  return ok;
}

static ServePost *settling;
static volatile sig_atomic_t terminating;
static void (*owner_term)(int);
static int reported_drain;

static void observe_term(int sig) {
  terminating = 1;
  owner_term(sig);
}

static int watch_signal(int sig, const struct sigaction *act, struct sigaction *old) {
  if (sig == SIGTERM && act && act->sa_handler != SIG_DFL && act->sa_handler != SIG_IGN &&
      !owner_term) {
    struct sigaction installed = *act;
    OBSERVE(!(act->sa_flags & SA_SIGINFO));
    owner_term = act->sa_handler;
    installed.sa_handler = observe_term;
    return sigaction(sig,&installed,old);
  }
  return sigaction(sig,act,old);
}

static int watch_begin(ServePost *job, const ServeConfig *cfg,
                       const ServeTransportPolicy *policy, ServePostOp op,
                       McpSpan bytes, uint64_t until) {
  int ok;
  OBSERVE(policy && policy->transport == SERVE_TEST_LOOPBACK &&
          policy->assigned_port == test_facilitator && !settling &&
          (op == POST_VERIFY || op == POST_SETTLE));
  ok = serve_post_begin(job,cfg,policy,op,bytes,until);
  if (ok) {
    if (op == POST_SETTLE) settling = job;
    SIGNAL_EVENT(op == POST_SETTLE ? WATCH_SETTLE : WATCH_VERIFY,policy->assigned_port);
  }
  return ok;
}

static ServePostStatus watch_progress(ServePost *job, int cancel) {
  int stopping = terminating;
  ServePostStatus state;
  if (job == settling) OBSERVE(!cancel);
  state = serve_post_step(job,cancel);
  if (job == settling) {
    if (stopping && !reported_drain && state == POST_ACTIVE) {
      reported_drain = 1;
      SIGNAL_EVENT(WATCH_DRAIN,1);
    }
    if (state != POST_ACTIVE) settling = NULL;
  }
  return state;
}

static ServeSettled watch_classify(const ServeExpectedTransfer *expected, unsigned code,
                                   McpSpan body, ServeReceipt *receipt) {
  ServeSettled result = serve_settle_reply(expected,code,body,receipt);
  if (result == SETTLE_CONFIRMED) {
    OBSERVE(receipt && receipt->len && !settling);
    SIGNAL_EVENT(WATCH_CONFIRMED,1);
  }
  return result;
}

static AuthorState watch_worker(ServeAuthor *a, int64_t when, int cancel,
                                char object[MCP_OBJECT_MAX], AuthorReport *r) {
  static pid_t started;
  AuthorState state = serve_author_step(a,when,cancel,object,r);
  OBSERVE(r && r->job && r->broker > 0);
  if (!started && r->worker > 0) {
    OBSERVE(r->worker != r->broker);
    started = r->worker;
    SIGNAL_EVENT(WATCH_START,started);
#ifdef TEST_PARENT_LOSS
    OBSERVE(state == AUTHOR_BUSY && !cancel && a->active && a->fd > 3);
    OBSERVE(!shutdown(a->fd,SHUT_WR));
    SIGNAL_EVENT(WATCH_PARENT_LOSS,started);
#endif
  }
  if (started) OBSERVE(r->worker == started);
  if (state != AUTHOR_BUSY) {
#ifdef TEST_PARENT_LOSS
    OBSERVE(state == AUTHOR_BROKEN && started && r->worker_reaped &&
            WIFSIGNALED(r->worker_status) && WTERMSIG(r->worker_status) == SIGKILL);
#endif
    OBSERVE(r->broker_reaped && WIFEXITED(r->broker_status) &&
            WEXITSTATUS(r->broker_status) == 0);
    if (started) {
      uint32_t status = (uint32_t)r->worker_status;
      OBSERVE(r->worker_reaped);
      observe_event(WATCH_REAP,(uint32_t)started,&status,sizeof status);
      started = 0;
    }
  }
  return state;
}

#ifdef TEST_FINAL_EXPIRY
static ServeOperation watch_advance(ServeFlow *f, ServeReservations *table,
                                    const ServeNotice *notice) {
  static int injected;
  if (notice->completed.op == FLOW_READY) {
    ServeNotice changed = *notice;
    const ServeReservation *r;
    OBSERVE(f->reserved && !injected && f->permit.index < 512);
    r = table->entries+f->permit.index;
    OBSERVE(r->state == RES_WORK && r->serial == f->permit.serial &&
            changed.now.wall_seconds < r->before);
    changed.now.wall_seconds = r->before;
    injected = 1;
    SIGNAL_EVENT(WATCH_CLOCK_EXPIRED,1);
    return serve_advance(f,table,&changed);
  }
  return serve_advance(f,table,notice);
}
#define serve_advance watch_advance
#endif
