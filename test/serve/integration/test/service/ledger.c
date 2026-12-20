/* Derive the complete file independently from client operations. A
   missing, additional or reordered line is an error, including a missing
   delimiter or an extra byte after the final LF. */
#define _DARWIN_C_SOURCE
#include "ledger.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

static char name[1025], wanted[65536], seen[65537];
static size_t end;
static unsigned serial, submitted, confirmed, earned;
static struct stat identity;

static void verify_identity(int fd, size_t size) {
  struct stat a, b;
  REQUIRE(!fstat(fd,&a) && !lstat(name,&b) && S_ISREG(a.st_mode) &&
          S_ISREG(b.st_mode) && a.st_nlink == 1 && a.st_uid == geteuid() &&
          (a.st_mode & 07777) == 0600 && a.st_dev == b.st_dev &&
          a.st_ino == b.st_ino && a.st_dev == identity.st_dev &&
          a.st_ino == identity.st_ino && a.st_size == (off_t)size);
}

char *make_book(void) {
  char cwd[1025];
  int n, fd;
  REQUIRE(!name[0] && getcwd(cwd,sizeof cwd));
  n = snprintf(name,sizeof name,"%s/book/local.counts",cwd);
  REQUIRE(n > 0 && (size_t)n < sizeof name);
  fd = open(name,O_RDWR|O_EXCL|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600);
  REQUIRE(fd >= 3 && !fstat(fd,&identity));
  verify_identity(fd,0);
  REQUIRE(!close(fd));
  return name;
}

void count_line(Hop via, const char *tool, const char *event, const ExpectedPrice *p) {
  static const char *const carriers[] = {"direct","modern","legacy"};
  char terms[32] = "- -";
  int n;
  unsigned cents = 0;
  REQUIRE((unsigned)via < 3);
  if (p && p->amount) {
    REQUIRE(p->height);
    for (unsigned i = 1; i <= 20; ++i) {
      char amount[8];
      n = snprintf(amount,sizeof amount,"%u0000",i);
      REQUIRE(n > 0 && (size_t)n < sizeof amount);
      if (!strcmp(p->amount,amount)) cents = i;
    }
    REQUIRE(cents);
    n = snprintf(terms,sizeof terms,"%s %u",p->height,cents);
    REQUIRE(n > 0 && (size_t)n < sizeof terms);
  }
  REQUIRE(serial < 512);
  n = snprintf(wanted+end,sizeof wanted-end,"B1 %u %s %s %s %s\n",
               ++serial,carriers[via],tool,event,terms);
  REQUIRE(n > 0 && n < 128 && (size_t)n < sizeof wanted-end);
  end += (size_t)n;
  if (!strcmp(event,"submit")) ++submitted;
  if (!strcmp(event,"confirmed")) {
    REQUIRE(cents && submitted > confirmed);
    ++confirmed;
    earned += cents;
  }
}

void control_count(Hop via) {
  count_line(via,"none","received",NULL);
  count_line(via,"none","control",NULL);
  count_line(via,"none","delivered",NULL);
}

void malformed_count(void) {
  static const char *const rows[] = {"received","malformed","delivered"};
  for (unsigned i=0; i<3; ++i) {
    int n;
    REQUIRE(serial < 512);
    n = snprintf(wanted+end,sizeof wanted-end,"B1 %u unknown none %s - -\n",
                 ++serial,rows[i]);
    REQUIRE(n > 0 && n < 128 && (size_t)n < sizeof wanted-end);
    end += (size_t)n;
  }
}

void check_book(int held) {
  int fd = open(name,O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_NOFOLLOW);
  size_t n = 0;
  REQUIRE(fd >= 3);
  if (held) {
    REQUIRE(flock(fd,LOCK_EX|LOCK_NB) == -1 && errno == EWOULDBLOCK);
  } else {
    REQUIRE(!flock(fd,LOCK_EX|LOCK_NB));
  }
  for (;;) {
    ssize_t r;
    REQUIRE(n < sizeof seen);
    r = read(fd,seen+n,sizeof seen-n);
    if (r < 0 && errno == EINTR) continue;
    REQUIRE(r >= 0);
    if (!r) break;
    n += (size_t)r;
  }
  record_bytes(JOURNAL_COUNTS,seen,n);
  verify_identity(fd,n);
  REQUIRE(!close(fd) && n == end && !memcmp(seen,wanted,n));
}

void check_totals(unsigned rows, unsigned attempts, unsigned money, unsigned cents) {
  REQUIRE(serial == rows && submitted == attempts && confirmed == money && earned == cents);
}
