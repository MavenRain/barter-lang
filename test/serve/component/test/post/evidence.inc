static int journal = -1;
static size_t journal_size;

static void evidence_open(void) {
  struct stat st;
  (void)umask(077);
  journal = open("../proof/post.bin",O_WRONLY|O_EXCL|O_NOFOLLOW|O_CLOEXEC|O_CREAT,0600);
  CHECK(journal >= 3 && !fstat(journal,&st) && S_ISREG(st.st_mode) &&
        st.st_uid == geteuid() && st.st_nlink == 1 && (st.st_mode & 07777) == 0600 && !st.st_size);
}

static void save(const void *data, size_t len) {
  const unsigned char *p = data;
  CHECK(len <= 4194304u-journal_size);
  while (len) {
    ssize_t n = write(journal,p,len);
    if (n < 0 && errno == EINTR) continue;
    CHECK(n > 0 && (size_t)n <= len);
    p += n;
    len -= (size_t)n;
    journal_size += (size_t)n;
  }
}

static void preserve(ServePostOp op, ServePostStatus status, size_t request,
                     size_t sent, size_t extent, unsigned elapsed, int eof) {
  uint32_t h[] = {
    index_now, op, port, trap, status, transfer.code,
    (uint32_t)request,(uint32_t)sent,(uint32_t)extent,
    (uint32_t)transfer.received,elapsed,(unsigned)eof
  };
  for (unsigned i = 0; i < sizeof h/sizeof h[0]; ++i) h[i] = htonl(h[i]);
  save(h,sizeof h);
  save(incoming,request);
  save(reply,sent);
  CHECK(transfer.received <= sizeof transfer.body-1);
  save(transfer.body,transfer.received);
}

static void evidence_close(void) {
  struct stat st;
  CHECK(journal_size > 0 && !fsync(journal) && !fstat(journal,&st) &&
        (size_t)st.st_size == journal_size && S_ISREG(st.st_mode) &&
        st.st_uid == geteuid() && st.st_nlink == 1 && (st.st_mode & 07777) == 0600);
  CHECK(!close(journal));
}
