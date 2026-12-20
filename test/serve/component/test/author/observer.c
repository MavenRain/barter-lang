/* Private test build only. Compare reported completion against the real
   process group and wait performed in the companion's own address space. */
#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "serve/author.h"
#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

static pid_t observed_child;
static int observed_reap;
static pid_t checked_fork(void) {
  if (observed_child) _exit(81);
  pid_t pid = fork();
  if (!pid && getpgid(getppid()) != getpgrp()) _exit(82);
  if (pid>0) observed_child = pid;
  return pid;
}

static pid_t checked_wait(pid_t pid, int *status, int options) {
  if (pid<=0 || pid != observed_child || !status || observed_reap) _exit(83);
  pid_t got = waitpid(pid,status,options);
  if (got>0) {
    if (got != observed_child || !(WIFEXITED(*status) || WIFSIGNALED(*status)))
      _exit(84);
    observed_reap = 1;
  }
  return got;
}

#define fork checked_fork
#define waitpid checked_wait
#include "mcp/worker.c"
#include "serve/author_process.c"
#undef waitpid
#undef fork

int main(void) {
  int status;
  if (getpgid(getppid()) != getpgrp() || getenv("BARTER_TEST_PARENT_ONLY")) return 85;
  int rc = serve_author_process();
  if (!!observed_child != observed_reap) return 86;
  if (waitpid(-1,&status,WNOHANG) != -1 || errno != ECHILD) return 87;
  return rc;
}
