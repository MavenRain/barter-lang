/* Offline checks on service journals, with the expected fixture behavior
   chosen by the local filename before any journal bytes are read. */
#define main example_reader_entry
#include "reconcile.c"
#undef main
#include <signal.h>
#include <sys/wait.h>

typedef enum { FAILED_OUTPUT, LATE_OUTPUT, STOPPING, COMPETING, MATCHED } Reason;
typedef struct {
  const char *name, *input;
  Reason reason;
  int status;
} Fault;
static const Fault faults[] = {
  {"worker-exit","bad-exit",FAILED_OUTPUT,7},
  {"empty-packet","no-packet",FAILED_OUTPUT,0},
  {"short-header","short-head",FAILED_OUTPUT,0},
  {"short-packet","short-body",FAILED_OUTPUT,0},
  {"long-packet","oversized",FAILED_OUTPUT,0},
  {"bad-tag","bad-outcome",FAILED_OUTPUT,0},
  {"trailing","extra",FAILED_OUTPUT,0},
  {"writer-failed","overflow",FAILED_OUTPUT,0},
  {"worker-failed","internal",FAILED_OUTPUT,0},
  {"deadline","broker-limit",LATE_OUTPUT,-SIGKILL},
  {"eof-deadline","after-eof",LATE_OUTPUT,-SIGKILL},
  {"duplicate","hold",COMPETING,-SIGKILL},
  {"shutdown","hold",STOPPING,-SIGKILL},
  {"session-cancel","hold",MATCHED,-SIGKILL}
};

typedef struct {
  Reader r;
  const Fault *fault;
  Spec subject;
  char argument[64], record[4096];
  size_t recorded;
  Span other, stop, primary, foreign, typed, match, conflict, second;
  Span start, worker_status, silent, result, closed;
  unsigned exits, kills, recovered;
} Lifetime;

static int stopping(const Fault *fault) {
  return fault->reason == STOPPING || fault->reason == COMPETING;
}

static int rows_expected(const Fault *fault) {
  if (fault->reason == MATCHED) return 40;
  if (fault->reason == STOPPING) return 13;
  if (fault->reason == COMPETING) return 16;
  return 19;
}

#include "lifetime_ledger.inc"
#include "lifetime_peer.inc"
#include "lifetime_control.inc"
#include "lifetime_worker.inc"
#include "lifetime_observe.inc"
#include "lifetime_sensitivity.inc"
#include "lifetime_files.inc"
