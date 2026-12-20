#ifndef B01_COUNT_FIXTURE_H
#define B01_COUNT_FIXTURE_H
#define _DARWIN_C_SOURCE
#ifdef B01_IO_INTERPOSE
#include "serve/counts.h"
#else
#include "contract.h"
#endif
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

typedef enum {
  FILE_OK, INTERRUPT_WRITE, SHORT_WRITE, NO_SPACE, TORN_WRITE,
  FAIL_SYNC, FAIL_LOCK, FAIL_LOCAL, NO_FD, OTHER_OWNER, READ_IO, READ_ONCE
} Failure;
typedef struct {
  unsigned opens, writes, syncs, locks, local_tests;
  unsigned partial, failures, bytes, last_write, last_sync, order, closes;
  unsigned successful_syncs, last_eof, last_lock;
  CountLog *opening;
  dev_t dev;
  ino_t ino;
  int pinned;
  Failure fault;
} Watch;
extern Watch watch;
void fixture_failure(int line, const char *file);
#define CHECK(x) do { if (!(x)) fixture_failure(__LINE__, __FILE__); } while (0)
#define ITEMS(a) (sizeof(a)/sizeof((a)[0]))
#endif
