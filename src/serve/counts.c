#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#include "serve/counts.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include "count_path.h"
#include "count_record.h"

static int count_allows(const CountLog *book, CountRecord row) {
  int disposition = row.event == COUNT_CONFIRMED || row.event == COUNT_DECLINED ||
                    row.event == COUNT_UNRESOLVED;
  const CountRecord *pending = &book->pending;
  if (!count_fields(row)) return 0;
  if (book->state == COUNT_READY) return !disposition;
  return book->state == COUNT_SUBMITTED && disposition &&
         row.transport == pending->transport && row.subject == pending->subject &&
         row.height == pending->height && row.cents == pending->cents;
}

/* A submission needs headroom for every disposition. Only a confirmed
   payment can add revenue. Failure here closes admission before I/O. */
static int count_capacity(const CountLog *book, CountRecord row) {
  if (book->sequence == UINT64_MAX || book->totals[row.event] == UINT64_MAX)
    return 0;
  if ((row.event == COUNT_SUBMIT || row.event == COUNT_CONFIRMED) &&
      book->revenue_cents > UINT64_MAX - row.cents) return 0;
  return row.event != COUNT_SUBMIT ||
         (book->sequence < UINT64_MAX - 1 &&
          book->totals[COUNT_CONFIRMED] != UINT64_MAX &&
          book->totals[COUNT_DECLINED] != UINT64_MAX &&
          book->totals[COUNT_UNRESOLVED] != UINT64_MAX);
}

static void count_commit(CountLog *book, CountRecord row, size_t bytes) {
  ++book->sequence;
  ++book->totals[row.event];
  book->length += bytes;
  if (row.event == COUNT_SUBMIT) {
    book->pending = row;
    book->state = COUNT_SUBMITTED;
  } else if (book->state == COUNT_SUBMITTED) {
    if (row.event == COUNT_CONFIRMED) book->revenue_cents += row.cents;
    book->pending = (CountRecord){0};
    book->state = row.event == COUNT_UNRESOLVED ? COUNT_HELD : COUNT_READY;
  }
}

static int count_replay(CountLog *book) {
  char chunk[4096], line[COUNT_LINE];
  size_t length = 0;
  for (;;) {
    ssize_t i, n = read(book->fd, chunk, sizeof chunk);
    if (n < 0 && errno == EINTR) continue;
    if (n < 0) return 0;
    if (!n) return !length && book->state == COUNT_READY;
    for (i = 0; i < n; ++i) {
      CountRecord row;
      if (chunk[i] != '\n') {
        if (length == COUNT_LINE - 1) return 0;
        line[length++] = chunk[i];
        continue;
      }
      if (book->sequence == UINT64_MAX ||
          !decode_record(line, length, book->sequence + 1, &row) ||
          !count_allows(book, row) || !count_capacity(book, row) ||
          book->length > UINT64_MAX - length - 1) return 0;
      count_commit(book, row, length + 1);
      length = 0;
    }
  }
}

static int count_flush(int fd) {
  int rc;
  do {
    rc = fsync(fd);
  } while (rc && errno == EINTR);
  return !rc;
}

int serve_count_open(CountLog *log, McpSpan path) {
  CountLog next = {0};
  if (!log) return 0;
  next.fd = -1;
  if (count_path(&next, path) && count_destination(&next)) {
    /* Replay privately. The caller cannot observe readiness until the
       locked, complete file has been synced successfully on this open. */
    next.state = COUNT_READY;
    if (count_replay(&next) && count_identity(&next, next.length) &&
        count_flush(next.fd) && count_identity(&next, next.length)) {
      *log = next;
      return 1;
    }
    (void)close(next.fd);
  }
  *log = (CountLog){0};
  log->fd = -1;
  return 0;
}

static int count_write_all(int fd, const char *data, size_t length) {
  while (length) {
    ssize_t n = write(fd, data, length);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0 || (size_t)n > length) return 0;
    data += n;
    length -= (size_t)n;
  }
  return 1;
}

int serve_count_append(CountLog *log, CountRecord row) {
  char bytes[COUNT_LINE];
  size_t length;
  uint64_t reserve = row.event == COUNT_SUBMIT ? COUNT_LINE : 0;
  const uint64_t max_file = UINT64_C(512) << 20;
  if (!log || !count_allows(log, row)) return 0;
  if (!count_capacity(log, row)) goto broken;
  length = encode_record(bytes, log->sequence + 1, row);
  if (!length || log->length > max_file - length - reserve ||
      !count_identity(log, log->length) ||
      !count_write_all(log->fd, bytes, length) || !count_flush(log->fd) ||
      !count_identity(log, log->length + length)) goto broken;
  count_commit(log, row, length);
  return 1;
broken:
  log->state = COUNT_BROKEN;
  return 0;
}

void serve_count_close(CountLog *log) {
  if (!log) return;
  if (log->state != COUNT_CLOSED && log->fd >= 0) (void)close(log->fd);
  *log = (CountLog){0};
  log->fd = -1;
}
