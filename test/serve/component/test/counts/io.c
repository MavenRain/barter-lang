/* Test-only interposition over the real file operations. All effects
   are confined by the driver's private cwd and actual inode checks. */
#define B01_IO_INTERPOSE
#include "count_fixture.h"
#include <sys/mount.h>
#include <stdarg.h>

Watch watch;

static int count_open_at(int dir, const char *name, int flags, ...) {
  ++watch.opens;
  CHECK(name && *name && !(flags & (O_CREAT|O_TRUNC)));
  if (watch.fault == NO_FD) {
    ++watch.failures;
    errno = EMFILE;
    return -1;
  }
  return openat(dir, name, flags);
}

static int count_open(const char *name, int flags, ...) {
  return count_open_at(AT_FDCWD, name, flags);
}

static int count_flock(int fd, int op) {
  int rc;
  if (op & LOCK_EX) {
    CHECK(op & LOCK_NB);
    ++watch.locks;
    if (watch.fault == FAIL_LOCK) {
      ++watch.failures;
      errno = EWOULDBLOCK;
      return -1;
    }
  }
  rc = flock(fd, op);
  if (!rc && (op & LOCK_EX)) watch.last_lock = ++watch.order;
  return rc;
}

static int count_fs(int fd, struct statfs *info) {
  int rc = fstatfs(fd, info);
  ++watch.local_tests;
  if (!rc && watch.fault == FAIL_LOCAL) {
    ++watch.failures;
    info->f_flags &= ~(unsigned)MNT_LOCAL;
  }
  return rc;
}

static void identity(int fd) {
  struct stat st;
  int flags = fcntl(fd, F_GETFL);
  CHECK(watch.pinned && fstat(fd, &st) == 0 && st.st_ino == watch.ino &&
        st.st_dev == watch.dev && S_ISREG(st.st_mode) &&
        st.st_uid == geteuid() && st.st_nlink == 1 && (st.st_mode & 07777) == 0600);
  CHECK(flags >= 0 && (flags & O_APPEND) && (flags & O_ACCMODE) == O_RDWR);
  flags = fcntl(fd, F_GETFD);
  CHECK(flags >= 0 && (flags & FD_CLOEXEC));
}

static ssize_t count_write(int fd, const void *data, size_t n) {
  ssize_t written;
  identity(fd);
  CHECK(data && n && n <= 128);
  ++watch.writes;
  watch.last_write = ++watch.order;
  if (watch.fault == INTERRUPT_WRITE && !watch.failures) {
    ++watch.failures;
    errno = EINTR;
    return -1;
  }
  if (watch.fault == NO_SPACE || (watch.fault == TORN_WRITE && watch.partial)) {
    ++watch.failures;
    errno = ENOSPC;
    return -1;
  }
  if ((watch.fault == SHORT_WRITE || watch.fault == TORN_WRITE) &&
      n > 3 && !watch.partial) {
    ++watch.partial;
    n = 3;
  }
  written = write(fd, data, n);
  if (written > 0) watch.bytes += (unsigned)written;
  return written;
}

static int count_sync(int fd) {
  int rc;
  identity(fd);
  if (watch.opening)
    CHECK(watch.opening->state != COUNT_READY && watch.last_lock &&
          watch.last_lock < watch.last_eof);
  ++watch.syncs;
  watch.last_sync = ++watch.order;
  if (watch.fault == FAIL_SYNC) {
    ++watch.failures;
    errno = EIO;
    return -1;
  }
  rc = fsync(fd);
  if (!rc) ++watch.successful_syncs;
  return rc;
}

static int count_close(int fd) {
  ++watch.closes;
  return close(fd);
}

static int count_stat(int fd, struct stat *st) {
  int rc = fstat(fd,st);
  if (!rc && watch.fault == OTHER_OWNER && watch.pinned &&
      st->st_dev == watch.dev && st->st_ino == watch.ino) {
    ++watch.failures;
    st->st_uid ^= 1u;
  }
  return rc;
}

static ssize_t count_read(int fd, void *data, size_t n) {
  ssize_t rc;
  identity(fd);
  CHECK(n && data && watch.locks && watch.last_lock);
  if (watch.fault == READ_IO || (watch.fault == READ_ONCE && !watch.failures)) {
    ++watch.failures;
    errno = watch.fault == READ_IO ? EIO : EINTR;
    return -1;
  }
  rc = read(fd,data,n);
  if (!rc) watch.last_eof = ++watch.order;
  return rc;
}

#undef open
#undef openat
#undef write
#undef fsync
#undef close
#undef flock
#undef fstatfs
#undef read
#undef fstat
#define open count_open
#define openat count_open_at
#define write count_write
#define fsync count_sync
#define close count_close
#define flock count_flock
#define fstatfs count_fs
#define read count_read
#define fstat count_stat
#include "serve/counts.c"
