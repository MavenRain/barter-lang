/* No service, price peer, facilitator, existing log or guest. The driver
   creates every tested name below a new directory and retains evidence. */
#include "count_fixture.h"
#include <dirent.h>
#include <sys/mount.h>

enum { NAME_CAP = 1025, IMAGE_CAP = 8192 };
static char home[NAME_CAP], file_name[NAME_CAP];
static unsigned refusals, cases, faults, records;
static CountLog logbook;
static unsigned evidence;
static const char *phase = "start";

void fixture_failure(int line, const char *file) {
  fprintf(stderr, "counts %s failure %s %d\n", phase, file, line);
  exit(1);
}

static McpSpan view(const char *s) {
  return (McpSpan){s,strlen(s)};
}

static void path_for(char *path, const char *leaf) {
  int n = snprintf(path, NAME_CAP, "%s/%s", home, leaf);
  CHECK(n > 0 && n < NAME_CAP);
}

static void create_private(const char *name, const void *data, size_t n) {
  int fd;
  struct stat st;
  CHECK(n <= IMAGE_CAP && (data || !n));
  fd = open(name, O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600);
  CHECK(fd >= 0 && fstat(fd,&st) == 0 && st.st_nlink == 1 && st.st_size == 0 &&
        (st.st_mode & 07777) == 0600);
  if (n) CHECK(write(fd,data,n) == (ssize_t)n);
  CHECK(fsync(fd) == 0 && close(fd) == 0);
}

static void pin_watch(const char *path, Failure fault) {
  struct stat st;
  watch = (Watch){0};
  watch.fault = fault;
  if (path) {
    CHECK(lstat(path,&st) == 0);
    watch.dev = st.st_dev;
    watch.ino = st.st_ino;
    watch.pinned = 1;
  }
}

static void fixture(const void *data, size_t n) {
  char leaf[32];
  int used = snprintf(leaf,sizeof leaf,"fixture-%04u",++cases);
  CHECK(used > 0 && (size_t)used < sizeof leaf);
  path_for(file_name,leaf);
  create_private(file_name,data,n);
  pin_watch(file_name,FILE_OK);
}

static void exact_file(const char *path, const void *bytes, size_t length) {
  char got[IMAGE_CAP + 1];
  int fd = open(path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
  size_t have = 0;
  CHECK(fd >= 0 && length <= IMAGE_CAP && (bytes || !length));
  for (;;) {
    ssize_t n;
    CHECK(have < sizeof got);
    n = read(fd,got+have,sizeof got-have);
    if (n < 0 && errno == EINTR) continue;
    CHECK(n >= 0);
    if (n == 0) break;
    have += (size_t)n;
  }
  CHECK(close(fd) == 0 && have == length && (!length || !memcmp(got,bytes,length)));
}

static void closed(CountLog *book) {
  CHECK(book->state == COUNT_CLOSED && book->fd == -1);
}

static void begin_log(void) {
  unsigned locks = watch.locks, local = watch.local_tests;
  unsigned completed = watch.successful_syncs;
  watch.opening = &logbook;
  CHECK(serve_count_open(&logbook,view(file_name)) &&
        logbook.fd >= 0 && logbook.state == COUNT_READY &&
        watch.locks > locks && watch.local_tests > local &&
        watch.successful_syncs == completed+1 &&
        watch.last_lock < watch.last_eof && watch.last_eof < watch.last_sync);
  watch.opening = NULL;
  CHECK(!watch.writes);
}

static void end_log(void) {
  int fd = logbook.fd;
  serve_count_close(&logbook);
  closed(&logbook);
  CHECK(fd >= 0 && fcntl(fd,F_GETFD) == -1 && errno == EBADF);
}

static void expect_refusal(McpSpan path) {
  CountLog other;
  unsigned writes = watch.writes;
  memset(&other,0x5a,sizeof other);
  CHECK(!serve_count_open(&other,path) && watch.writes == writes);
  closed(&other);
  ++refusals;
}

#include "startup.inc"
#include "model.inc"
#include "tails.inc"
#include "faults.inc"

int main(void) {
  char working[NAME_CAP];
  struct stat st;
  int n;
  (void)umask(077);
  CHECK(getcwd(working,sizeof working) != NULL);
  n = snprintf(home,sizeof home,"%s/private-counts",working);
  CHECK(n > 0 && (size_t)n < sizeof home && mkdir(home,0700) == 0 &&
        lstat(home,&st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == geteuid() &&
        (st.st_mode & 07777) == 0700);
  startup();
  transition_cases();
  refusal_tails();
  counter_faults();
  CHECK(evidence == 15 && cases == 97 && refusals == 111 &&
        records == 31 && faults == 35);
  CHECK(printf("B01 D04 count files %u refusals %u records %u faults %u\n",
               cases, refusals, records, faults) > 0 && fflush(stdout) == 0);
  return 0;
}
