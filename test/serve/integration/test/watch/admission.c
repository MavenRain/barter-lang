/* The original listener observer validates the bound socket. Only pass
   its ready event to the owner when the serving loop is also ready.
   Link in place of startup.c and the ordinary announcement unit. */
#define _DARWIN_C_SOURCE
#include "watch.h"
#include <signal.h>

static uint16_t prepared;
static int announced;

static void until_admission(WatchKind kind, uint32_t value,
                            const void *data, size_t size) {
  if (kind == WATCH_READY) {
    OBSERVE(!prepared && !announced && value == test_listener &&
            value >= 1024 && !data && !size);
    prepared = (uint16_t)value;
    return;
  }
  observe_event(kind,value,data,size);
}

#define observe_event until_admission
#include "startup.c"
#undef observe_event

int serve_listening(void) {
  struct sigaction active;
  sigset_t blocked;
  OBSERVE(prepared >= 1024 && prepared == test_listener && !announced);
  OBSERVE(!sigaction(SIGTERM,NULL,&active) && !(active.sa_flags & SA_SIGINFO) &&
          active.sa_handler != SIG_DFL && active.sa_handler != SIG_IGN);
  OBSERVE(!sigprocmask(SIG_BLOCK,NULL,&blocked) && sigismember(&blocked,SIGTERM) == 0);
  announced = 1;
  SIGNAL_EVENT(WATCH_READY,prepared);
  return 1;
}
