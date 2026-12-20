/* Test-only observation. Compile in place of the loop translation unit
   in an instrumented test image. No hooks in the service sources. */
#define _DARWIN_C_SOURCE
#include "watch.h"
#include "serve/head.h"
#include "serve/author.h"
#include "serve/post.h"
#include "serve/sequence.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include "outputs.inc"
#include "operations.inc"
#if defined(TEST_ROOM_EXACT) || defined(TEST_ROOM_SHORT)
#include "room.inc"
#endif
#ifdef TEST_RATE
#include "rate.inc"
#endif
#ifdef TEST_SESSION_AGE
#include "age.inc"
#endif

#define accept watch_accept
#define send watch_send
#define recv watch_recv
#define close watch_close
#define sigaction(s,a,o) watch_signal(s,a,o)
#define serve_head_begin watch_head_begin
#define serve_head_step watch_head_step
#define serve_count_append watch_marker
#define serve_post_begin watch_begin
#define serve_post_step watch_progress
#define serve_settle_reply watch_classify
#define serve_author_step watch_worker
#include "serve/loop.c"
