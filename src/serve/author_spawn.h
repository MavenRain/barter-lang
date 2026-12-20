/* Private to author.c. Resolve the image, including any launch symlink,
   before looking up the one permitted sibling. */
#include <fcntl.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <signal.h>
#include <spawn.h>
#include <stdlib.h>
#include <sys/stat.h>

static int companion_path(char file[PATH_MAX]) {
  static const char name[] = "langc-author";
  char image[PATH_MAX], *base;
  uint32_t size = sizeof image;
  struct stat st;
  if (_NSGetExecutablePath(image,&size) || !realpath(image,file)) return 0;
  base = strrchr(file,'/');
  if (!base || (size_t)(base+1-file)>PATH_MAX-sizeof name) return 0;
  memcpy(base+1,name,sizeof name);
  return !lstat(file,&st) && S_ISREG(st.st_mode) &&
         !(st.st_mode & (S_IWGRP|S_IWOTH)) && !access(file,X_OK);
}

int serve_author_available(void) {
  char file[PATH_MAX];
  return companion_path(file);
}

static int author_socket(int fd) {
  int one = 1, flags = fcntl(fd,F_GETFL);
  return fd>2 && flags>=0 && !fcntl(fd,F_SETFL,flags|O_NONBLOCK) &&
         !fcntl(fd,F_SETFD,FD_CLOEXEC) &&
         !setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof one);
}

/* No server data or descriptors except this single channel. Preserve
   the process group. Let the owner handle orderly termination, so the
   companion can still stop and wait for its worker on owner loss. */
static int spawn_author(pid_t *pid, char *file, int fd) {
  char *argv[] = {file,NULL};
  char *env[] = {"LC_ALL=C","MallocMediumZone=0",NULL};
  posix_spawn_file_actions_t actions;
  posix_spawnattr_t attr;
  sigset_t blocked, normal;
  int ok = 0;
  if (posix_spawn_file_actions_init(&actions)) return 0;
  if (!posix_spawnattr_init(&attr)) {
    ok = !sigemptyset(&blocked) && !sigaddset(&blocked,SIGTERM) &&
         !sigaddset(&blocked,SIGINT) && !sigemptyset(&normal) &&
         !sigaddset(&normal,SIGCHLD) && !sigaddset(&normal,SIGPIPE) &&
         !posix_spawnattr_setsigmask(&attr,&blocked) &&
         !posix_spawnattr_setsigdefault(&attr,&normal) &&
         !posix_spawnattr_setflags(&attr,POSIX_SPAWN_CLOEXEC_DEFAULT |
                                   POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
    for (int i=0;ok && i<3;++i)
      ok = !posix_spawn_file_actions_adddup2(&actions,fd,i);
    ok = ok && !posix_spawn_file_actions_addclose(&actions,fd) &&
         !posix_spawn(pid,file,&actions,&attr,argv,env);
    posix_spawnattr_destroy(&attr);
  }
  posix_spawn_file_actions_destroy(&actions);
  return ok;
}

/* Queue only the fixed header on an unused nonblocking pair. A short
   write before spawn abandons the pair with no child to reap. */
int serve_author_begin(ServeAuthor *a, uint64_t job, const McpCall *call,
                       int64_t now) {
  int ends[2];
  pid_t pid;
  char file[PATH_MAX];
  if (!a || a->active || !job || !call || !author_argument(call) ||
      now<0 || now>INT64_MAX-MCP_WORK_MS || !companion_path(file) ||
      socketpair(AF_UNIX,SOCK_STREAM,0,ends)) return 0;
  uint64_t request[] = {job,call->tool,call->input.len};
  if (!author_socket(ends[0]) || !author_socket(ends[1]) ||
      send(ends[0],request,sizeof request,0)!=(ssize_t)sizeof request ||
      !spawn_author(&pid,file,ends[1])) {
    close(ends[0]);
    close(ends[1]);
    return 0;
  }
  close(ends[1]);
  memset(a,0,sizeof *a);
  a->job = a->report.job = job;
  a->broker = a->report.broker = pid;
  a->report.outcome = MCP_INTERNAL;
  a->deadline = now+MCP_WORK_MS;
  a->input = call->input;
  a->fd = ends[0];
  a->active = 1;
  return 1;
}
