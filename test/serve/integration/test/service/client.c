/* Keep all children in the original process group. Never search for a PID,
   redirect output to a global path or use environment-selected programs. */
#define _DARWIN_C_SOURCE
#include "checks.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { CHILDREN = 3, JOURNAL_LIMIT = 4 * 1024 * 1024, RESERVE = 20480 };
static Child *active[CHILDREN];
static uint64_t deadline, stop_by;
static int journal = -1;
static size_t recorded;
static uint32_t order;
static int writing;

#include "failure.inc"

uint64_t test_ms(void) {
  struct timespec t;
  REQUIRE(clock_gettime(CLOCK_MONOTONIC,&t) == 0 && t.tv_sec >= 0);
  return (uint64_t)t.tv_sec*1000u+(uint64_t)t.tv_nsec/1000000u;
}

void ready_io(int fd, short wanted) {
  struct pollfd p = {fd,wanted,0};
  int n;
  do {
    uint64_t now = test_ms();
    REQUIRE(fd >= 0 && now < deadline && deadline-now <= 9000);
    n = poll(&p,1,(int)(deadline-now));
  } while (n < 0 && errno == EINTR);
  REQUIRE(n == 1 && !(p.revents & POLLNVAL) &&
          (p.revents & (wanted|POLLHUP|POLLERR)));
}

static int transient(void) {
  return errno == EINTR || errno == EWOULDBLOCK || errno == EAGAIN;
}

void exact_write(int fd, const void *p, size_t len) {
  const unsigned char *bytes = p;
  while (len) {
    ssize_t n;
    if (fd != journal) ready_io(fd,POLLOUT);
    n = write(fd,bytes,len);
    if (n < 0 && transient()) continue;
    REQUIRE(n > 0 && (size_t)n <= len);
    bytes += n;
    len -= (size_t)n;
  }
}

void read_exact(int fd, void *p, size_t len) {
  unsigned char *bytes = p;
  while (len) {
    ssize_t n;
    ready_io(fd,POLLIN);
    n = read(fd,bytes,len);
    if (n < 0 && transient()) continue;
    REQUIRE(n > 0 && (size_t)n <= len);
    bytes += n;
    len -= (size_t)n;
  }
}

void require_eof(int fd) {
  unsigned char extra;
  ssize_t n;
  do {
    ready_io(fd,POLLIN);
    n = read(fd,&extra,1);
  } while (n < 0 && transient());
  if (n > 0) {
    uint32_t observed[2];
    observed[0] = htonl((uint32_t)fd);
    observed[1] = htonl(extra);
    record_bytes(JOURNAL_CHILD_STREAM,observed,sizeof observed);
  }
  REQUIRE(n == 0);
}

void client_begin(void) {
  struct stat st;
  (void)umask(077);
  stop_by = test_ms()+9000;
  deadline = stop_by-300;
  REQUIRE(!recorded && journal < 0);
  journal = open("../proof/service.bin",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
  REQUIRE(journal >= 3 && !fstat(journal,&st) && S_ISREG(st.st_mode) &&
          st.st_uid == geteuid() && st.st_nlink == 1 && st.st_size == 0 &&
          (st.st_mode & 07777) == 0600);
}

void record_bytes(Observation kind, const void *data, size_t n) {
  uint32_t header[3];
  REQUIRE(journal >= 3 && n <= JOURNAL_LIMIT &&
          sizeof header+n <= JOURNAL_LIMIT-RESERVE-recorded && test_ms() < deadline);
  writing = 1;
  header[0] = htonl(++order);
  header[1] = htonl((uint32_t)kind);
  header[2] = htonl((uint32_t)n);
  exact_write(journal,header,sizeof header);
  exact_write(journal,data,n);
  recorded += sizeof header+n;
  writing = 0;
}

void record_line(Observation kind, const char *str) {
  record_bytes(kind,str,strlen(str));
}

void client_finish(void) {
  int i;
  struct stat st;
  for (i = 0; i < CHILDREN; i++) REQUIRE(!active[i]);
  REQUIRE(recorded && fsync(journal) == 0 && !fstat(journal,&st) &&
          st.st_size == (off_t)recorded && st.st_uid == geteuid() &&
          S_ISREG(st.st_mode) && st.st_nlink == 1 && (st.st_mode & 07777) == 0600 &&
          close(journal) == 0 && test_ms() < deadline);
  journal = -1;
}

#include "local.inc"
#include "children.inc"
