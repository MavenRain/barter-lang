/* D01. Each branch is one fresh stack, one public fixture copy and one
   price process. The only mutation is append on the original descriptor. */
#define _DARWIN_C_SOURCE
#include "checks.h"
#include "ledger.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum { INITIAL = 596, CHANGED = 2210, FIRST_PART = 93, CURRENT = 2397 };
static const char live_copy[] = "state/public-copy.log";
static const ExpectedPrice genesis = {"price 0 0 1 5 20 1 5 20\n","0","10000"};
static const ExpectedPrice amended = {"price 3 3 1 5 20 2 7 19\n","3","10000"};
static const ExpectedPrice active = {"price 4 3 2 7 19 2 7 19\n","4","20000"};
static const ExpectedPrice bad = {"error badPrice\n",NULL,NULL};

static void fixture(const char *name, char *bytes, size_t size) {
  struct stat st;
  char extra;
  size_t pos = 0;
  int fd = open(name,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
  REQUIRE(fd >= 0 && fstat(fd,&st) == 0 && S_ISREG(st.st_mode) &&
          st.st_nlink == 1 && st.st_size == (off_t)size);
  while (pos < size) {
    ssize_t n = read(fd,bytes+pos,size-pos);
    if (n < 0 && errno == EINTR) continue;
    REQUIRE(n > 0 && (size_t)n <= size-pos);
    pos += (size_t)n;
  }
  REQUIRE(read(fd,&extra,1) == 0 && close(fd) == 0 && bytes[size-1] == '\n');
}

static void unchanged(int fd, size_t length) {
  struct stat a, b;
  REQUIRE(fstat(fd,&a) == 0 && lstat(live_copy,&b) == 0 &&
          S_ISREG(a.st_mode) && S_ISREG(b.st_mode) && a.st_dev == b.st_dev &&
          a.st_ino == b.st_ino && a.st_nlink == 1 && a.st_uid == geteuid() &&
          (a.st_mode & 07777) == 0600 && a.st_size == (off_t)length);
}

static void append_bytes(int fd, size_t start, const char *bytes, size_t len) {
  size_t pos = 0;
  unchanged(fd,start);
  while (pos < len) {
    ssize_t n = write(fd,bytes+pos,len-pos);
    if (n < 0 && errno == EINTR) continue;
    REQUIRE(n > 0 && (size_t)n <= len-pos);
    pos += (size_t)n;
  }
  REQUIRE(fsync(fd) == 0);
  unchanged(fd,start+len);
  record_bytes(JOURNAL_APPEND,bytes,len);
}

static void banner(Child *peer) {
  char expected[64], bytes[64];
  int n = snprintf(expected,sizeof expected,"barterd: serve 127.0.0.1 %u\n",
                   (unsigned)peer->port);
  REQUIRE(n > 0 && (size_t)n < sizeof expected);
  read_exact(peer->err,bytes,(size_t)n);
  record_bytes(JOURNAL_BANNER,bytes,(size_t)n);
  REQUIRE(!memcmp(expected,bytes,(size_t)n));
}

static void inspect(Child *peer, unsigned step, const ExpectedPrice *price) {
  char reply[64];
  size_t size = strlen(price->answer);
  int fd = connect_local(peer->port);
  REQUIRE(size && size < sizeof reply);
  exact_write(fd,"price\n",6);
  read_exact(fd,reply,size);
  record_bytes(JOURNAL_PRICE,reply,size);
  require_eof(fd);
  REQUIRE(close(fd) == 0 && !memcmp(reply,price->answer,size));
  unpaid_all(step,price);
}

void replay_cases(Sequence sequence) {
  Child peer = {0,-1,-1,0};
  char port[6], start[INITIAL], next[CHANGED], last[CURRENT], fault[CHANGED];
  char *const args[] = {"build/barterd","serve","--port",port,
                        "build/t1.wasm","state/public-copy.log",NULL};
  int fd, n;
  REQUIRE(sequence == AMEND || sequence == BAD_HIGH || sequence == BAD_LOW);
  record_line(JOURNAL_BRANCH,sequence == AMEND ? "amend" :
              sequence == BAD_HIGH ? "bad-high" : "bad-low");
  fixture("test/barterd/price/priceGenesis.log",start,INITIAL);
  fixture("test/barterd/price/priceAmend.log",next,CHANGED);
  fixture("test/barterd/price/priceActive.log",last,CURRENT);
  REQUIRE(!memcmp(start,next,INITIAL) && !memcmp(next,last,CHANGED) &&
          !memchr(last+CHANGED,'\n',CURRENT-CHANGED-1));
  if (sequence != AMEND) {
    fixture(sequence == BAD_HIGH ? "test/barterd/price/priceBad.log" :
            "test/barterd/price/priceBadLow.log",fault,CHANGED);
    REQUIRE(!memcmp(fault,start,INITIAL) && memcmp(fault,next,CHANGED));
  }
  fd = open(live_copy,O_WRONLY|O_APPEND|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
  REQUIRE(fd >= 0);
  append_bytes(fd,0,start,INITIAL);
  peer.port = assign_local();
  n = snprintf(port,sizeof port,"%u",(unsigned)peer.port);
  REQUIRE(peer.port >= 1024 && n > 0 && (size_t)n < sizeof port);
  start_child(&peer,args,-1);
  banner(&peer);
  begin_stack(peer.port);
  inspect(&peer,0,&genesis);
  if (sequence == AMEND) {
    append_bytes(fd,INITIAL,next+INITIAL,CHANGED-INITIAL);
    inspect(&peer,1,&amended);
    append_bytes(fd,CHANGED,last+CHANGED,FIRST_PART);
    inspect(&peer,2,&amended);
    append_bytes(fd,CHANGED+FIRST_PART,last+CHANGED+FIRST_PART,
                 CURRENT-CHANGED-FIRST_PART);
    inspect(&peer,3,&active);
  } else {
    append_bytes(fd,INITIAL,fault+INITIAL,CHANGED-INITIAL);
    inspect(&peer,1,&bad);
    unchanged(fd,CHANGED);
    inspect(&peer,2,&bad);
    append_bytes(fd,CHANGED,last+CHANGED,CURRENT-CHANGED);
    inspect(&peer,3,&bad);
  }
  end_stack();
  check_totals(45,0,0,0);
  stop_child(&peer);
  unchanged(fd,CURRENT);
  REQUIRE(close(fd) == 0);
}
