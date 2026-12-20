/* This fixture only changes modes below its own new 0700 sandbox.
   The same program judges the initial result and every corrected link. */
#define _DARWIN_C_SOURCE
#include "contract.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *changed;

/* Also run on an assertion exit. A signal or external stop still
   requires the supervisor's separate directory inspection. */
static void restore_mode(void) {
  struct stat st;
  if (!changed) return;
  if (chmod(changed, 0700) || lstat(changed, &st) || !S_ISDIR(st.st_mode) ||
      st.st_uid != geteuid() || (st.st_mode & 07777) != 0700)
    fputs("directory cleanup failed\n", stderr);
}

#define MUST(ok) do { if (!(ok)) { \
  fprintf(stderr, "directory fixture %d\n", __LINE__); exit(70); \
} } while (0)

static void set_mode(const char *name, mode_t mode) {
  struct stat st;
  if (mode != 0700) changed = name;
  MUST(!chmod(name, mode) && !lstat(name, &st));
  MUST(S_ISDIR(st.st_mode) && st.st_uid == geteuid() &&
       (st.st_mode & 07777) == mode);
  if (mode == 0700) changed = NULL;
}

static int admitted(const char *file, CountLog *log) {
  int yes = serve_count_open(log, (McpSpan){file, strlen(file)});
  MUST(yes ? log->state == COUNT_READY && log->fd >= 0 :
             log->state == COUNT_CLOSED && log->fd == -1);
  return yes;
}

static void image(const char *file, int written) {
  static const char marker[] = "B1 1 direct fmt submit 7 2\n";
  char got[128];
  size_t n = 0;
  int fd = open(file, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  MUST(fd >= 0);
  for (;;) {
    ssize_t rc;
    MUST(n < sizeof got);
    rc = read(fd, got + n, sizeof got - n);
    if (rc < 0 && errno == EINTR) continue;
    MUST(rc >= 0);
    if (!rc) break;
    n += (size_t)rc;
  }
  MUST(!close(fd));
  MUST(written ? n == sizeof marker - 1 && !memcmp(got, marker, n) : !n);
}

int main(void) {
  static const char outer[] = "count-parents/outer";
  static const char inner[] = "count-parents/outer/inner";
  static const CountRecord record = {COUNT_DIRECT, COUNT_FMT, COUNT_SUBMIT, 7, 2};
  char here[1025], file[1025];
  CountLog book;
  unsigned i, failed = 0;
  (void)umask(077);
  MUST(getcwd(here, sizeof here) && !mkdir("count-parents", 0700));
  MUST(!mkdir(outer, 0700) && !mkdir(inner, 0700));
  MUST(atexit(restore_mode) == 0);
  for (i = 0; i < 4; ++i) {
    const char *part = i & 1 ? outer : inner;
    mode_t mode = i & 1 ? 0702 : 0770;
    int fd, n = snprintf(file, sizeof file, "%s/%s/log%u", here, inner, i);
    MUST(n > 0 && (size_t)n < sizeof file);
    fd = open(file, O_RDWR | O_NOFOLLOW | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    MUST(fd >= 0 && !close(fd));
    MUST(admitted(file, &book));
    if (i < 2) {
      serve_count_close(&book);
      set_mode(part, mode);
      if (admitted(file, &book)) failed |= 1u << i;
      serve_count_close(&book);
      image(file, 0);
    } else {
      int wrote;
      set_mode(part, mode);
      wrote = serve_count_append(&book, record);
      if (wrote) failed |= 1u << i;
      MUST(wrote ? book.state == COUNT_SUBMITTED && book.sequence == 1 :
                   book.state == COUNT_BROKEN && book.sequence == 0);
      serve_count_close(&book);
      image(file, wrote);
    }
    set_mode(part, 0700);
  }
  MUST(printf("B01 count parents controls=4 failures=%u\n", failed) > 0);
  MUST(!fflush(stdout));
  return failed ? 1 : 0;
}
