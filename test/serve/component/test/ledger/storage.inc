static void compare_book(uint64_t rows, int locked) {
  int fd = open(path,O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_NOFOLLOW);
  struct stat st, observed;
  char data[sizeof wanted+1];
  size_t n = 0;
  CHECK(rows <= strlen(active->transcript));
  CHECK(fd >= 3 && !fstat(fd,&st) && !lstat(path,&observed) &&
        S_ISREG(st.st_mode) && S_ISREG(observed.st_mode) &&
        st.st_dev == watch.dev && st.st_ino == watch.ino &&
        observed.st_dev == watch.dev && observed.st_ino == watch.ino &&
        st.st_uid == geteuid() && st.st_nlink == 1 && (st.st_mode & 07777) == 0600 &&
        st.st_size == (off_t)offsets[rows]);
  if (locked) CHECK(flock(fd,LOCK_EX|LOCK_NB) < 0 && errno == EWOULDBLOCK);
  else CHECK(!flock(fd,LOCK_EX|LOCK_NB));
  for (;;) {
    ssize_t got;
    CHECK(n < sizeof data);
    got = read(fd,data+n,sizeof data-n);
    if (got < 0 && errno == EINTR) continue;
    CHECK(got >= 0);
    if (!got) break;
    n += (size_t)got;
  }
  CHECK(!close(fd) && n == offsets[rows] && !memcmp(wanted,data,n));
}

static int acquire(void) {
  unsigned before = watch.successful_syncs;
  unsigned locks = watch.locks;
  int ok;
  CHECK(book.state == COUNT_CLOSED);
  watch.opening = &book;
  ok = serve_count_open(&book,(McpSpan){path,strlen(path)});
  watch.opening = NULL;
  CHECK(watch.locks == locks+1 && watch.last_lock < watch.last_eof);
  CHECK(watch.successful_syncs == before+(unsigned)ok && watch.syncs == watch.successful_syncs);
  if (ok) CHECK(book.state == COUNT_READY && watch.last_sync > watch.last_eof);
  else CHECK(book.state == COUNT_CLOSED && book.fd == -1);
  return ok;
}

static void release(void) {
  int fd = book.fd;
  CHECK(fd >= 3);
  serve_count_close(&book);
  CHECK(book.fd == -1 && book.state == COUNT_CLOSED &&
        fcntl(fd,F_GETFD) == -1 && errno == EBADF);
}

static void start_writer(unsigned id) {
  char cwd[1025];
  int n, fd;
  struct stat st;
  CHECK(getcwd(cwd,sizeof cwd));
  n = snprintf(path,sizeof path,"%s/book/flow-%02u",cwd,id);
  CHECK(n > 0 && (size_t)n < sizeof path);
  fd = open(path,O_RDWR|O_EXCL|O_CREAT|O_CLOEXEC|O_NOFOLLOW,0600);
  CHECK(fd >= 3 && !fstat(fd,&st) && !close(fd));
  watch = (Watch){0};
  watch.pinned = 1;
  watch.ino = st.st_ino;
  watch.dev = st.st_dev;
  CHECK(acquire() && !book.sequence && !book.revenue_cents && !book.length);
  compare_book(0,1);
}

static void finish_writer(void) {
  unsigned rows = (unsigned)strlen(active->transcript);
  unsigned failure = active->id == MARKER_FAIL || active->id == DISPOSITION_FAIL;
  CHECK(book.sequence == rows && book.length == filled && watch.bytes == filled);
  CHECK(watch.failures == failure && watch.writes == rows+failure);
  CHECK(watch.successful_syncs == rows+1 && book.revenue_cents == active->durable);
  CHECK(book.totals[COUNT_CONFIRMED] == active->durable);
  CHECK(book.state == (failure ? COUNT_BROKEN : active->hold ? COUNT_HELD : COUNT_READY));
  compare_book(rows,1);
  total_rows += rows;
  revenue += (unsigned)book.revenue_cents;
  faults += watch.failures;
  release();
  compare_book(rows,0);
  if (acquire()) {
    CHECK(!active->hold && book.sequence == rows && book.length == filled &&
          book.revenue_cents == active->durable &&
          book.totals[COUNT_CONFIRMED] == active->durable);
    compare_book(rows,1);
    release();
  } else {
    CHECK(active->hold);
    ++blocked;
  }
  CHECK(watch.failures == failure && watch.writes == rows+failure);
  compare_book(rows,0);
  flushes += watch.successful_syncs;
}
