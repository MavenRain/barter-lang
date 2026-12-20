#define _DARWIN_C_SOURCE
#include "row.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

volatile sig_atomic_t interrupted;

static void cancel(int sig) {
  interrupted = sig;
}

int initialize(void) {
  struct sigaction action = {0};
  struct rlimit core = {0,0};
  umask(077);
  action.sa_handler = cancel;
  return !setrlimit(RLIMIT_CORE,&core) && !sigemptyset(&action.sa_mask) &&
         !sigaction(SIGTERM,&action,NULL) && !sigaction(SIGINT,&action,NULL) &&
         !sigaction(SIGHUP,&action,NULL) && signal(SIGPIPE,SIG_IGN) != SIG_ERR;
}

int loopback_port(int *fd) {
  struct sockaddr_in in = {0};
  socklen_t len = sizeof in;
  in.sin_family = AF_INET;
  in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  *fd = socket(AF_INET,SOCK_STREAM,0);
  if (*fd < 0 || bind(*fd,(const struct sockaddr *)&in,sizeof in) ||
      getsockname(*fd,(struct sockaddr *)&in,&len)) return 0;
  return ntohs(in.sin_port);
}

/* Only accept a ready line from this child, never a probe response
   from an unrelated listener that happened to win the bind race. */
static int launch(pid_t *child, char **args, const char *ready) {
  char *clean[] = {"LC_ALL=C","MallocMediumZone=0",NULL};
  posix_spawn_file_actions_t io;
  posix_spawnattr_t attr;
  int pipefd[2], ok = 0;
  pid_t pid;
  if (interrupted || pipe(pipefd)) return 0;
  if (!posix_spawn_file_actions_init(&io)) {
    if (!posix_spawnattr_init(&attr)) {
      ok = !posix_spawnattr_setflags(&attr,POSIX_SPAWN_CLOEXEC_DEFAULT|POSIX_SPAWN_SETPGROUP) &&
           !posix_spawnattr_setpgroup(&attr,0) &&
           !posix_spawn_file_actions_addopen(&io,0,"/dev/null",O_RDONLY,0) &&
           !posix_spawn_file_actions_addopen(&io,1,"/dev/null",O_WRONLY,0) &&
           !posix_spawn_file_actions_adddup2(&io,pipefd[1],2) &&
           !posix_spawn(&pid,args[0],&io,&attr,args,clean);
      posix_spawnattr_destroy(&attr);
    }
    posix_spawn_file_actions_destroy(&io);
  }
  close(pipefd[1]);
  if (ok) {
    uint64_t until = milliseconds()+10000;
    *child = pid;
    while (*ready) {
      char c;
      if (!wait_for(pipefd[0],POLLIN,until) || read(pipefd[0],&c,1) != 1 ||
          c != *ready++) {
        ok = 0;
        break;
      }
    }
  }
  close(pipefd[0]);
  return ok;
}

static int stop(pid_t *pid, int expected) {
  int status;
  if (*pid <= 0) return 1;
  pid_t child = *pid;
  *pid = 0;
  /* An unresolved settlement must halt by itself. Sending SIGTERM here
     can race the service restoring its previous signal handlers. */
  if (expected == 0 && kill(child,SIGTERM) && errno != ESRCH) return 0;
  for (unsigned i = 0; i < 600; ++i) {
    pid_t got = waitpid(child,&status,WNOHANG);
    if (got == child) return WIFEXITED(status) && WEXITSTATUS(status) == expected;
    if (got < 0 && errno != EINTR) return 0;
    poll(NULL,0,10);
  }
  kill(-child,SIGKILL);
  while (waitpid(child,&status,0) < 0 && errno == EINTR) {}
  return 0;
}

int stop_services(Local *local, int expected_server_exit) {
  int ok = stop(&local->server_pid,expected_server_exit);
  return stop(&local->price_pid,0) && ok;
}

int running(const Local *local) {
  siginfo_t info = {0};
  return !interrupted && local->server_pid > 0 && local->price_pid > 0 &&
    !waitid(P_PID,(id_t)local->server_pid,&info,WEXITED|WNOHANG|WNOWAIT) && !info.si_pid &&
    !waitid(P_PID,(id_t)local->price_pid,&info,WEXITED|WNOHANG|WNOWAIT) && !info.si_pid;
}

static int prepare(Local *local, const char *parent) {
  char genesis[4096], path[sizeof local->scratch];
  int dir = trusted_directory(parent,0);
  if (dir < 0) return 0;
  close(dir);
  int n = snprintf(path,sizeof path,"%s/.barter-x402.XXXXXXXX",parent);
  if (n <= 0 || (size_t)n+12 >= PATH_MAX || (size_t)n+12 >= sizeof local->log || !mkdtemp(path))
    return 0;
  strcpy(local->scratch,path);
  dir = trusted_directory(path,1);
  if (dir < 0) return 0;
  int fd = openat(dir,"counts",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
  if (fd < 0) {
    close(dir);
    return 0;
  }
  snprintf(local->counts,sizeof local->counts,"%s/counts",path);
  if (close(fd)) {
    close(dir);
    return 0;
  }
  FILE *source = fopen("test/barterd/price/priceGenesis.log","rb");
  if (!source) {
    close(dir);
    return 0;
  }
  size_t bytes = fread(genesis,1,sizeof genesis,source);
  int complete = bytes && bytes < sizeof genesis && feof(source) && !ferror(source);
  if (fclose(source) || !complete) {
    close(dir);
    return 0;
  }
  fd = openat(dir,"genesis.log",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
  int dir_err = close(dir);
  if (fd < 0) return 0;
  snprintf(local->log,sizeof local->log,"%s/genesis.log",path);
  int ok = write_all(fd,genesis,bytes);
  return !close(fd) && !dir_err && ok;
}

int spawn_services(Local *local, Inputs *inputs, const char *parent) {
  int price = -1, server = -1;
  char reader[6], listen[6], message[64];
  char *host[] = {"build/barterd","serve","--port",reader,
                  "build/x402-t1.wasm",local->log,NULL};
  char *service[] = {
    "build/langc","serve","--listen-port",listen,"--price-port",reader,
    "--origin",TEST_ORIGIN,"--facilitator",inputs->base,"--pay-to",inputs->recipient,
    "--profile",TEST_NETWORK,"--counts",local->counts,NULL,NULL
  };
#ifdef X402_SELF_TEST
  if (*inputs->assigned) {
    service[0] = "build/x402-loopback";
    service[16] = inputs->assigned;
  }
#endif
  if (!prepare(local,parent)) return 0;
  local->price_port = loopback_port(&price);
  local->server_port = loopback_port(&server);
  if (price >= 0) close(price);
  if (!local->price_port || !local->server_port || local->price_port == local->server_port) {
    if (server >= 0) close(server);
    return 0;
  }
  snprintf(reader,sizeof reader,"%u",local->price_port);
  snprintf(listen,sizeof listen,"%u",local->server_port);
  snprintf(message,sizeof message,"barterd: serve 127.0.0.1 %u\n",local->price_port);
  if (!launch(&local->price_pid,host,message) || !price_is(local->price_port,GENESIS_PRICE)) {
    close(server);
    return 0;
  }
  close(server);
  return launch(&local->server_pid,service,"langc serve ready\n") && running(local);
}

int unpaid(const Local *local, const Inputs *inputs, Authorization *p) {
  Reply reply;
  Ticket *t = &p->terms;
  memset(p,0,sizeof *p);
  t->carrier = VIA_DIRECT;
  t->tool = EXAMPLE_EXPLAIN;
  t->cents = 1;
  memcpy(t->payee,inputs->payee,20);
  memcpy(t->payer,inputs->payer,20);
  return running(local) && exchange(local->server_port,NULL,&reply) &&
         price_is(local->price_port,GENESIS_PRICE) && correct_quote(&reply,t) &&
         running(local);
}

int check_counts(const Local *local, const char *events) {
  char line[128], expected[128];
  unsigned i = 0;
  FILE *f = fopen(local->counts,"r");
  if (!f) return 0;
  do {
    size_t n = strcspn(events,",");
    int k = snprintf(expected,sizeof expected,"B1 %u direct explain %.*s\n",++i,(int)n,events);
    if (k <= 0 || (size_t)k >= sizeof expected || !fgets(line,sizeof line,f) ||
        strcmp(line,expected)) {
      fclose(f);
      return 0;
    }
    events += n;
    if (*events) ++events;
  } while (*events);
  int ok = fgetc(f) == EOF && feof(f) && !ferror(f);
  return !fclose(f) && ok;
}

int dispose(Local *local) {
  int ok = stop_services(local,0);
  if (*local->log && unlink(local->log)) ok = 0;
  if (*local->counts && unlink(local->counts)) ok = 0;
  if (*local->scratch && rmdir(local->scratch)) ok = 0;
  return ok;
}
