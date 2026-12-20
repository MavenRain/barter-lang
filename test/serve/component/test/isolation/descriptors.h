/* These checks inspect only the current test process. Treat an
   indeterminate descriptor status as a failure of observation. */
static int first_open(int first) {
  long limit = sysconf(_SC_OPEN_MAX);
  if (limit < 128 || limit > INT_MAX || first < 0 || first > limit) return -2;
  for (int fd = first; fd < limit; ++fd) {
    if (fcntl(fd,F_GETFD)>=0) return fd;
    if (errno!=EBADF) return -2;
  }
  return -1;
}

static int ipc_channel(int *unexpected) {
  int flags;
  int changed = 1;
  *unexpected = first_open(3);
  if (*unexpected!=-1) return 0;
  flags = fcntl(0,F_GETFL);
  if (flags<0) return 0;
  for (int fd=0; fd<3; ++fd) {
    struct sockaddr_un peer = {0};
    socklen_t n = sizeof peer;
    int type = 0;
    socklen_t bytes = sizeof type;
    if (fcntl(fd,F_GETFL)!=flags ||
        getpeername(fd,(struct sockaddr *)&peer,&n) || peer.sun_family!=AF_UNIX ||
        getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&bytes) || bytes!=sizeof type ||
        type!=SOCK_STREAM) return 0;
  }
  /* The status flag belongs to the open file description. All three
     duplicates must follow both changes before the protocol can run. */
  if (fcntl(0,F_SETFL,flags^O_NONBLOCK)<0) return 0;
  for (int fd=0; fd<3; ++fd)
    if (fcntl(fd,F_GETFL)!=(flags^O_NONBLOCK)) changed=0;
  if (fcntl(0,F_SETFL,flags)<0) return 0;
  for (int fd=0; fd<3; ++fd)
    if (fcntl(fd,F_GETFL)!=flags) return 0;
  return changed;
}

static int result_pipe(int *unexpected) {
  struct stat info;
  int fd = first_open(0);
  *unexpected = fd<3 ? fd : first_open(fd+1);
  if (fd<3 || *unexpected!=-1 || fstat(fd,&info) || !S_ISFIFO(info.st_mode))
    return -1;
  int flags = fcntl(fd,F_GETFL);
  return flags>=0 && (flags&O_ACCMODE)==O_WRONLY ? fd : -1;
}

static int private_result(void) {
  int unexpected;
  return result_pipe(&unexpected);
}

static int channel_controls(void) {
  struct stat st;
  int unexpected;
  if (!ipc_channel(&unexpected)) return 0;
  int file = open("build/langc-author",O_RDONLY|O_NOFOLLOW);
  if (file<3 || file>=64 || fstat(file,&st) || !S_ISREG(st.st_mode) ||
      ipc_channel(&unexpected) || unexpected!=file || close(file) ||
      !ipc_channel(&unexpected)) return 0;
  int high = fcntl(0,F_DUPFD,96);
  if (high<96 || ipc_channel(&unexpected) || unexpected!=high || close(high)) return 0;
  return ipc_channel(&unexpected);
}

static int pipe_controls(void) {
  int unexpected;
  int result = private_result();
  if (result<3 || result>=64) return -1;
  int low = fcntl(result,F_DUPFD,0);
  if (low!=0 || result_pipe(&unexpected)!=-1 || unexpected!=low ||
      close(low) || private_result()!=result) return -1;
  int high = fcntl(result,F_DUPFD,96);
  if (high<96 || result_pipe(&unexpected)!=-1 || unexpected!=high ||
      close(high) || private_result()!=result) return -1;
  return result;
}
