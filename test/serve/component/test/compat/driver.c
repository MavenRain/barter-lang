/* Independent process and stdio comparison client. Run once in a
   dedicated tree. The only child program is the private compiler. */
#define _DARWIN_C_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum {
  ARGUMENT=1, SENT, STDOUT_DATA, STDERR_DATA, FENCE, STREAM_EOF, REAP,
  VERDICT, FAILURE, SPAWNED
};
static int channel[3] = {-1,-1,-1}, journal = -1;
static unsigned ordinal;
static pid_t owned;
static uint64_t start_ms;
static size_t consumed;

static uint64_t clock_ms(void) {
  struct timespec d;
  if (clock_gettime(CLOCK_MONOTONIC,&d)) return 0;
  return (uint64_t)d.tv_sec*1000 + (uint64_t)d.tv_nsec/1000000;
}

static int left(unsigned timeout) {
  uint64_t t = clock_ms();
  if (!t || t < start_ms || t-start_ms >= timeout) return 0;
  return (int)(timeout-(t-start_ms));
}

static int store_chunk(const void *src, size_t n) {
  const unsigned char *p = src;
  if (n > 262144-consumed) return 0;
  while (n) {
    ssize_t k = write(journal,p,n);
    if (k < 0 && errno == EINTR && left(8900)) continue;
    if (k <= 0 || (size_t)k > n) return 0;
    p += k;
    consumed += (size_t)k;
    n -= (size_t)k;
  }
  return 1;
}

static int evidence(unsigned kind, const void *p, size_t n) {
  uint32_t tuple[3] = {htonl(ordinal),htonl(kind),htonl((uint32_t)n)};
  return journal >= 0 && n <= 262144 && store_chunk(tuple,sizeof tuple) &&
         store_chunk(p,n);
}

static int wait_owned(int *status, unsigned timeout) {
  while (owned > 0 && left(timeout)) {
    pid_t got = waitpid(owned,status,WNOHANG);
    if (got == owned) {
      owned = 0;
      return 1;
    }
    if (got < 0 && errno != EINTR) {
      if (errno == ECHILD) owned = 0;
      return 0;
    }
    if (got == 0 && poll(NULL,0,1) < 0 && errno != EINTR) return 0;
  }
  return 0;
}

static void collect_failure(void) {
  /* Preserve any available suffixes on the original channels. Never
     infer EOF from a timeout or from reaping the owning process. */
  char bytes[2048];
  while ((channel[1] >= 0 || channel[2] >= 0) && left(8230)) {
    struct pollfd io[2] = {{channel[1],POLLIN,0},{channel[2],POLLIN,0}};
    int k = poll(io,2,left(8230));
    if (k < 0 && errno == EINTR) continue;
    if (k <= 0) return;
    for (int s=1; s<=2; ++s) {
      ssize_t n;
      if (!io[s-1].revents) continue;
      n = read(channel[s],bytes,sizeof bytes);
      if (n > 0) {
        if (consumed <= 258048)
          (void)evidence(s == 1 ? STDOUT_DATA : STDERR_DATA,bytes,(size_t)n);
      } else if (n == 0) {
        uint32_t stream = htonl((uint32_t)s);
        (void)evidence(STREAM_EOF,&stream,sizeof stream);
        (void)close(channel[s]);
        channel[s] = -1;
      } else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) return;
    }
  }
}

static void failed(const char *file, int line) {
  int status = -1;
  uint32_t raw;
  if (channel[0] >= 0) (void)close(channel[0]);
  collect_failure();
  for (unsigned i=1; i<3; ++i)
    if (channel[i] >= 0) (void)close(channel[i]);
  if (owned > 0 && !wait_owned(&status,8350) && owned > 0) {
    (void)kill(owned,SIGTERM);
    if (!wait_owned(&status,8600) && owned > 0) {
      (void)kill(owned,SIGKILL);
      (void)wait_owned(&status,8900);
    }
  }
  raw = htonl((uint32_t)status);
  (void)evidence(FAILURE,&raw,sizeof raw);
  if (journal >= 0) {
    (void)fsync(journal);
    (void)close(journal);
  }
  fprintf(stderr,"compat case %u at %s %d\n",ordinal,file,line);
  _exit(1);
}
#define EXACT(c) do { if (!(c)) failed(__FILE__,__LINE__); } while (0)

static void note(unsigned kind, const void *data, size_t n) {
  EXACT(consumed <= 258048 && n <= 258048-consumed && evidence(kind,data,n));
}

static void number(unsigned kind, uint32_t value) {
  uint32_t data = htonl(value);
  note(kind,&data,sizeof data);
}

static void spawn_compiler(char *const cmd[]) {
  posix_spawn_file_actions_t files;
  posix_spawnattr_t attr;
  char *const env[] = {"LC_ALL=C","MallocMediumZone=0",NULL};
  int pass[3];
  sigset_t normal;
  pid_t child = -1;
  ++ordinal;
  EXACT(!owned && ordinal <= 32 && left(8000) && !strcmp(cmd[0],"build/langc"));
  for (unsigned i=0; cmd[i]; ++i) note(ARGUMENT,cmd[i],strlen(cmd[i]));
  EXACT(!posix_spawn_file_actions_init(&files) && !posix_spawnattr_init(&attr));
  EXACT(!sigemptyset(&normal) && !sigaddset(&normal,SIGPIPE) &&
        !posix_spawnattr_setsigdefault(&attr,&normal) &&
        !posix_spawnattr_setflags(&attr,POSIX_SPAWN_CLOEXEC_DEFAULT|POSIX_SPAWN_SETSIGDEF));
  for (int i=0; i<3; ++i) {
    int pair[2];
    EXACT(channel[i] < 0 && !pipe(pair) && pair[0] > 2 && pair[1] > 2);
    channel[i] = pair[i == 0];
    pass[i] = pair[i != 0];
    EXACT(!fcntl(channel[i],F_SETFL,O_NONBLOCK) &&
          !posix_spawn_file_actions_adddup2(&files,pass[i],i) &&
          !posix_spawn_file_actions_addclose(&files,pass[i]));
  }
  EXACT(!posix_spawn(&child,cmd[0],&files,&attr,cmd,env) && child > 0);
  owned = child;
  number(SPAWNED,(uint32_t)child);
  for (int i=0; i<3; ++i) EXACT(!close(pass[i]));
  EXACT(!posix_spawn_file_actions_destroy(&files) && !posix_spawnattr_destroy(&attr));
}

static ssize_t io_once(int which, void *data, size_t n) {
  for (;;) {
    struct pollfd fd = {channel[which],which ? POLLIN : POLLOUT,0};
    int ms = left(8000), ready;
    ssize_t k;
    EXACT(fd.fd >= 0 && n && ms > 0);
    ready = poll(&fd,1,ms);
    if (ready < 0 && errno == EINTR) continue;
    EXACT(ready == 1 && (fd.revents & (fd.events|POLLHUP)));
    k = which ? read(fd.fd,data,n) : write(fd.fd,data,n);
    if (k < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) continue;
    EXACT(k >= 0 && (size_t)k <= n);
    if (k) note(which == 0 ? SENT : which == 1 ? STDOUT_DATA : STDERR_DATA,
                data,(size_t)k);
    return k;
  }
}

static void send_bytes(const char *text) {
  size_t n = strlen(text);
  while (n) {
    ssize_t sent = io_once(0,(void *)text,n);
    EXACT(sent > 0);
    text += sent;
    n -= (size_t)sent;
  }
}

static void seal_input(void) {
  EXACT(!close(channel[0]));
  channel[0] = -1;
  number(STREAM_EOF,0);
}

static void expect_bytes(int which, const char *expected) {
  char buf[4096];
  size_t n = strlen(expected);
  while (n) {
    ssize_t got = io_once(which,buf,n < sizeof buf ? n : sizeof buf);
    EXACT(got > 0 && !memcmp(expected,buf,(size_t)got));
    expected += got;
    n -= (size_t)got;
  }
  number(FENCE,(uint32_t)which);
}

static void finish_compiler(int exit_code) {
  int status;
  char extra[4096];
  EXACT(channel[0] == -1);
  for (int i=1; i<3; ++i) {
    EXACT(!io_once(i,extra,sizeof extra));
    number(STREAM_EOF,(uint32_t)i);
    EXACT(!close(channel[i]));
    channel[i] = -1;
  }
  EXACT(wait_owned(&status,8000));
  number(REAP,(uint32_t)status);
  EXACT(WIFEXITED(status) && WEXITSTATUS(status) == exit_code);
  number(VERDICT,1);
}

#include "modes.inc"
#include "profiles.inc"

int main(int argc, char **argv) {
  int profiles;
  struct stat held;
  start_ms = clock_ms();
  if (!start_ms || argc != 2 || (strcmp(argv[1],"modes") && strcmp(argv[1],"stdio")))
    return 2;
  profiles = !strcmp(argv[1],"stdio");
  EXACT(signal(SIGPIPE,SIG_IGN) != SIG_ERR);
  journal = open(profiles ? "../proof/stdio.bin" : "../proof/modes.bin",
                 O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC|O_NOFOLLOW,0600);
  EXACT(journal > 2 && !fstat(journal,&held) && S_ISREG(held.st_mode) &&
        held.st_uid == geteuid() && held.st_nlink == 1 && (held.st_mode&07777) == 0600);
  if (profiles) compare_stdio();
  else compare_modes();
  EXACT(!owned && left(8000) && !fsync(journal) && !fstat(journal,&held) &&
        held.st_size == (off_t)consumed && held.st_nlink == 1);
  EXACT(!close(journal));
  journal = -1;
  return printf("compat %s children %u full streams %u\n",argv[1],ordinal,2*ordinal) > 0 ? 0 : 1;
}
