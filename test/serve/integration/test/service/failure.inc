/* Never call REQUIRE or the normal journal writer after a failed check.
   Reserve headroom for an assertion, the three exact child dispositions
   and any unexpected bytes on the six normally silent streams. */
static uint64_t emergency_ms(void) {
  struct timespec t;
  if (clock_gettime(CLOCK_MONOTONIC,&t) || t.tv_sec < 0) return UINT64_MAX;
  return (uint64_t)t.tv_sec*1000+(uint64_t)t.tv_nsec/1000000;
}

static int raw_record(Observation tag, const void *data, size_t length) {
  unsigned char row[2048];
  uint32_t header[3];
  size_t sent = 0, n = sizeof header+length;
  if (journal < 3 || writing || n > sizeof row || recorded > JOURNAL_LIMIT-n) return 0;
  header[0] = htonl(order+1);
  header[1] = htonl((uint32_t)tag);
  header[2] = htonl((uint32_t)length);
  memcpy(row,header,sizeof header);
  memcpy(row+sizeof header,data,length);
  writing = 1;
  while (sent < n) {
    ssize_t wrote = write(journal,row+sent,n-sent);
    if (wrote < 0 && errno == EINTR && emergency_ms() < stop_by) continue;
    if (wrote <= 0 || (size_t)wrote > n-sent) return 0;
    sent += (size_t)wrote;
  }
  writing = 0;
  ++order;
  recorded += n;
  return 1;
}

static int remaining_stream(int fd, unsigned slot, unsigned which) {
  unsigned char bytes[515];
  int flags;
  ssize_t n;
  bytes[0] = (unsigned char)slot;
  bytes[1] = (unsigned char)which;
  if (fd < 3) return 0;
  flags = fcntl(fd,F_GETFL);
  if (flags < 0 || !(flags & O_NONBLOCK)) return 0;
  for (unsigned part = 0; part <= 4; ++part) {
    n = read(fd,bytes+3,sizeof bytes-3);
    bytes[2] = n < 0 ? 2 : n == 0 ? 0 : 1;
    if (!raw_record(JOURNAL_CHILD_STREAM,bytes,n < 0 ? 3 : (size_t)n+3)) return 0;
    if (n <= 0) return !n;
  }
  return 0;
}

void stop_case(const char *file, int line) {
  char detail[256] = {0};
  int saved = errno, ok, n, signals[CHILDREN] = {0};
  unsigned last = order;
  uint64_t now = emergency_ms(), until = stop_by;
  if (now < until && until-now > 250) until = now+250;
  n = snprintf(detail,sizeof detail,"%s %d errno %d prior %u",file,line,saved,last);
  ok = n > 0 && (size_t)n < sizeof detail &&
       raw_record(JOURNAL_FAILURE,detail,(size_t)n);
  for (int i = CHILDREN-1; i >= 0; --i) {
    Child *c = active[i];
    if (c && c->pid > 0 && kill(c->pid,SIGTERM)) signals[i] = errno;
  }
  for (int i = CHILDREN-1; i >= 0; --i) {
    Child *c = active[i];
    int status = -1, force = 0, error = 0;
    pid_t got;
    if (!c || c->pid <= 0) continue;
    for (;;) {
      got = waitpid(c->pid,&status,WNOHANG);
      if (got == c->pid || (got < 0 && errno != EINTR)) break;
      if (!force && emergency_ms() >= until) {
        force = 1;
        if (kill(c->pid,SIGKILL)) error = errno;
      }
      if (emergency_ms() >= stop_by) break;
      (void)poll(NULL,0,1);
    }
    n = snprintf(detail,sizeof detail,
                 "slot %d pid %d term_error %d forced %d kill_error %d wait %d status %d",
                 i,(int)c->pid,signals[i],force,error,(int)got,status);
    if (n <= 0 || (size_t)n >= sizeof detail ||
        !raw_record(JOURNAL_FAILURE_CHILD,detail,(size_t)n)) ok = 0;
    fprintf(stderr,"%s\n",detail);
    if (!remaining_stream(c->out,(unsigned)i,1)) ok = 0;
    if (!remaining_stream(c->err,(unsigned)i,2)) ok = 0;
    if (got != c->pid) ok = 0;
  }
  if (journal >= 3) {
    if (fsync(journal)) ok = 0;
    if (close(journal)) ok = 0;
  }
  fprintf(stderr,"service client failed at %s line %d after record %u evidence %s\n",
          file,line,last,ok ? "synced" : "incomplete");
  exit(1);
}
