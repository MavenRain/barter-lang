static int local_port(unsigned *port) {
  int fd = socket(AF_INET,SOCK_STREAM,0);
  struct sockaddr_in a;
  socklen_t size = sizeof a;
  memset(&a,0,sizeof a);
  a.sin_len = sizeof a;
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  CHECK(fd >= 3 && !fcntl(fd,F_SETFD,FD_CLOEXEC));
  CHECK(!bind(fd,(struct sockaddr *)&a,size));
  CHECK(!getsockname(fd,(struct sockaddr *)&a,&size) && size == sizeof a);
  CHECK(a.sin_family == AF_INET && a.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
  *port = ntohs(a.sin_port);
  CHECK(*port >= 1024);
  return fd;
}

static int seed(char *path, size_t cap, Fault fault, const char *data) {
  char cwd[1025];
  int n, fd;
  CHECK(getcwd(cwd,sizeof cwd));
  n = snprintf(path,cap,"%s/book/start-%02u",cwd,completed+1);
  CHECK(n > 0 && (size_t)n < cap);
  fd = open(path,O_RDWR|O_EXCL|O_CREAT|O_CLOEXEC|O_NOFOLLOW,0600);
  CHECK(fd >= 3);
  if (*data) CHECK(write(fd,data,strlen(data)) == (ssize_t)strlen(data));
  if (fault == READ_ONLY) CHECK(!fchmod(fd,0400));
  if (fault == LOCKED) CHECK(!flock(fd,LOCK_EX|LOCK_NB));
  CHECK(!fsync(fd));
  return fd;
}

static void check_file(int fd, const char *path, Fault fault, const char *data) {
  struct stat a,b;
  char bytes[128];
  size_t length = strlen(data);
  int reader;
  CHECK(length < sizeof bytes);
  CHECK(!fstat(fd,&a) && !lstat(path,&b) && S_ISREG(a.st_mode) &&
        a.st_nlink == 1 && a.st_uid == geteuid() &&
        (a.st_mode & 07777) == (fault == READ_ONLY ? 0400 : 0600));
  CHECK(a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_size == (off_t)length);
  reader = open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
  CHECK(reader >= 3);
  if (fault == LOCKED) {
    CHECK(flock(reader,LOCK_EX|LOCK_NB) < 0 && errno == EWOULDBLOCK);
    CHECK(!flock(fd,LOCK_UN));
  }
  CHECK(!flock(reader,LOCK_EX|LOCK_NB));
  CHECK(read(reader,bytes,sizeof bytes) == (ssize_t)length &&
        !memcmp(bytes,data,length) && !read(reader,bytes,1));
  CHECK(!close(reader) && !close(fd));
}
