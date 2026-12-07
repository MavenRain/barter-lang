/* The replay host: the GovState image, the step protocol of
 * docs/host/README.md and the verdict lines.
 *
 * The call of the module entry is a parameter (ReplayStepFn). The CLI gives
 * the interpreter call; the unit tests give stub steps. */
#ifndef BARTER_REPLAY_H
#define BARTER_REPLAY_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "layout.h"
#include "log.h"

/* Result of one call of the entry. OUT holds the two out words when STATUS
 * is 0 (soNext, soPaid); OUT[0] holds the Reason tag when STATUS is 2. */
typedef struct {
  uint64_t status;
  uint64_t out[LAYOUT_OUT_WORDS];
} ReplayStep;

/* Calls the entry on the GovState image GS (LAYOUT_GS_WORDS words) and the
 * Entry image ENTRY (LAYOUT_ENTRY_WORDS words). Returns NULL when the call
 * ran to its end. A text (a trap name, "limit steps") is a host halt. */
typedef const char *(*ReplayStepFn)(void *ctx, const uint64_t *gs,
                                    const uint64_t *entry, ReplayStep *res);

typedef enum {
  REPLAY_HALT_NONE = 0,
  REPLAY_HALT_BOUND,  /* status 1, or a book count above LAYOUT_BOOK_CAP */
  REPLAY_HALT_STATUS, /* a status above 2 */
  REPLAY_HALT_XCHECK, /* the out words do not agree with the host rules */
  REPLAY_HALT_STEP,   /* the step function gave a halt text */
  REPLAY_HALT_REJECT, /* the genesis probe gave a reject */
  REPLAY_HALT_LOG,    /* the log reader refused a line */
  REPLAY_HALT_MEMORY  /* no memory for the images */
} ReplayHalt;

/* Exit status of a replay. */
enum { REPLAY_RC_ACCEPT = 0, REPLAY_RC_REJECT = 1, REPLAY_RC_HALT = 3 };

typedef struct {
  int dump;                /* 1: print DUMP_N words of the last gs from DUMP_W */
  uint64_t dump_w, dump_n; /* the caller checks dump_w + dump_n <= LAYOUT_GS_WORDS */
} ReplayOpts;

/* How a replay ended (for callers that do not read the printed lines). */
typedef struct {
  ReplayHalt halt;       /* REPLAY_HALT_NONE on accept and on reject */
  int genesis;           /* 1: the halt came from the genesis probe */
  LogErr log_err;        /* set when halt is REPLAY_HALT_LOG */
  unsigned long log_line;
  uint64_t steps;        /* entries that the replay accepted */
  uint64_t reason;       /* Reason tag of a reject */
  uint64_t head, at, accts, spent; /* the head line values */
} ReplayEnd;

const char *replay_halt_str(ReplayHalt halt);
const char *replay_reason_str(uint64_t reason);

/* Sets GS to govState p p 0 bkZero. */
void replay_genesis(uint64_t *gs, const uint64_t *params);

/* Height word of ENTRY. The tag word must be below LAYOUT_TAG_COUNT. */
uint64_t replay_entry_height(const uint64_t *entry);

/* Protocol step 2: judges RES against GS (the state before the entry). */
ReplayHalt replay_check(const uint64_t *gs, const uint64_t *entry,
                        const ReplayStep *res);

/* Protocol steps 3 and 4 for an accepted entry: updates GS. The count
 * check comes before each write; on REPLAY_HALT_BOUND the book is not
 * changed and no write goes out of the image. */
ReplayHalt replay_apply(uint64_t *gs, const uint64_t *entry, uint64_t paid);

/* Replays the log in LOG[0..LEN) and prints the verdict lines to OUT.
 * Returns REPLAY_RC_ACCEPT, REPLAY_RC_REJECT or REPLAY_RC_HALT. */
int replay_run(const unsigned char *log, size_t len, ReplayStepFn step,
               void *ctx, const ReplayOpts *opts, FILE *out, ReplayEnd *end);

#endif
