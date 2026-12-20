/* Compile exactly one fault into a private variant. Calls outside the
   count writer retain the ordinary system interface. */
#define _DARWIN_C_SOURCE
#include "watch.h"
#include <errno.h>
#include <string.h>
#include <unistd.h>
#if defined(TEST_SUBMIT_SPACE) == defined(TEST_CONFIRM_SPACE)
#error Select exactly one private count failure
#endif

static ssize_t watch_record(int fd, const void *bytes, size_t n) {
#ifdef TEST_SUBMIT_SPACE
  static const char word[] = "submit";
#else
  static const char word[] = "confirmed";
#endif
  const char *p = bytes;
  static int injected;
  size_t i = 0;
  OBSERVE(fd > 3 && n > 3 && n < 128 && !memcmp(p,"B1 ",3) && p[n-1] == '\n');
  for (unsigned spaces = 0; spaces < 4; ++spaces) {
    while (i < n && p[i] != ' ') ++i;
    OBSERVE(i < n);
    ++i;
  }
  if (n-i >= sizeof word && !memcmp(p+i,word,sizeof word-1) && p[i+sizeof word-1] == ' ') {
    OBSERVE(!injected);
    injected = 1;
    observe_event(WATCH_COUNT_FAULT,ENOSPC,word,sizeof word-1);
    errno = ENOSPC;
    return -1;
  }
  return write(fd,bytes,n);
}

#define write watch_record
#include "serve/counts.c"
