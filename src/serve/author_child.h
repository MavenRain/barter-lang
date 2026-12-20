/* Included only by the single-job companion. Keep the worker's exact
   wait status and pipe EOF independent. Preserve both on all exits. */
static int collect_bytes(McpWorker *worker, int *bad) {
  char discard[4096], *where;
  size_t amount;
  int header = worker->header<sizeof worker->packet;
  if (header) {
    where = (char *)&worker->packet+worker->header;
    amount = sizeof worker->packet-worker->header;
  } else if (!*bad && worker->body<worker->packet.length) {
    where = author_object+worker->body;
    amount = worker->packet.length-worker->body;
    if (amount>AUTHOR_CHUNK) amount = AUTHOR_CHUNK;
  } else {
    where = discard;
    amount = sizeof discard;
  }
  ssize_t count = read(worker->fd,where,amount);
  if (count<0) return process_again();
  if (!count) {
    int fd = worker->fd;
    worker->fd = -1;
    if (header || worker->body!=worker->packet.length) *bad = 1;
    return !close(fd);
  }
  if (header) {
    worker->header += (size_t)count;
    if (worker->header==sizeof worker->packet &&
        (!worker->packet.length || worker->packet.length>MCP_OBJECT_MAX ||
         (worker->packet.outcome!=MCP_SUCCESS && worker->packet.outcome!=MCP_TOOL_ERROR)))
      *bad = 1;
  } else if (where==discard) {
    *bad = 1;
  } else {
    worker->body += (size_t)count;
  }
  return 1;
}

/* The caller still holds the exact, unreaped PID. Never signal a group
   or search for a worker. A failed wait cannot supply a completion. */
static int end_child(McpWorker *worker, int *status) {
  int ok = !kill(worker->pid,SIGKILL) || errno==ESRCH;
  if (worker->fd>=0 && close(worker->fd)) ok = 0;
  worker->fd = -1;
  pid_t pid;
  do {
    pid = waitpid(worker->pid,status,0);
  } while (pid<0 && errno==EINTR);
  return ok && pid==worker->pid;
}

static int collect_worker(McpWorker *worker, uint64_t words[8]) {
  int bad = 0, status = 0;
  AuthorState state = AUTHOR_BROKEN;
  for (;;) {
    int64_t now = process_ms();
    if (now<0) break;
    if (now>=worker->deadline) {
      state = AUTHOR_EXPIRED;
      break;
    }
    int left = (int)(worker->deadline-now);
    /* The pipe can close before the worker exits. Keep watching the
       owner then, with a short upper bound on the next exact wait. */
    if (worker->fd<0 && left>2) left = 2;
    struct pollfd fds[2] = {{0,POLLIN,0},{worker->fd,POLLIN,0}};
    int ready = poll(fds,2,left);
    if (ready<0) {
      if (errno==EINTR) continue;
      break;
    }
    if (fds[0].revents) {
      char extra;
      if (!recv(0,&extra,1,0)) state = AUTHOR_STOPPED;
      break;
    }
    if (worker->fd>=0) {
      if (!fds[1].revents) continue;
      if (!collect_bytes(worker,&bad)) break;
      if (worker->fd>=0) continue;
      words[AR_EOF] = 1;
    }
    now = process_ms();
    if (now<0) break;
    if (now>=worker->deadline) {
      state = AUTHOR_EXPIRED;
      break;
    }
    pid_t got = waitpid(worker->pid,&status,WNOHANG);
    if (!got || (got<0 && errno==EINTR)) continue;
    if (got!=worker->pid) return 0;
    words[AR_STATUS] = (uint64_t)status;
    words[AR_STATE] = AUTHOR_FAULT;
    if (!bad && WIFEXITED(status) && !WEXITSTATUS(status)) {
      words[AR_STATE] = AUTHOR_RESULT;
      words[AR_OUTCOME] = worker->packet.outcome;
      words[AR_SIZE] = worker->body;
    }
    return 1;
  }
  if (!end_child(worker,&status)) return 0;
  words[AR_STATUS] = (uint64_t)status;
  words[AR_STATE] = state;
  return 1;
}
