/* The price answer of barterd: the replay state that grows with the log,
 * the answer line and the loopback link.
 *
 * Answer line: `price H AT C0 C1 C2 N0 N1 N2`. H is the height of the last
 * accepted entry (0 when the log has only genesis). AT is ssAt. C is
 * prPrices of ssCur and N is prPrices of ssNext, as decimal words.
 * Failure line: `error CODE`. A reject or a halt stays: each later answer
 * of that state is the same error line, never an older price.
 *
 * CODE is one word: a constructor name of `family Reason` for a reject of
 * the module; `bound`, `status`, `xcheck`, `limit`, `trap`, `genesis`,
 * `log` or `memory` for a halt; `io` when the log file is gone, shorter or
 * a different file; `empty` while the log does not have its header line and
 * its genesis line (this code does not stay). */
#ifndef BARTER_PRICE_H
#define BARTER_PRICE_H

#include <stddef.h>
#include <stdint.h>

#include "layout.h"
#include "log.h"
#include "replay.h"

enum {
  PRICE_LINE_MAX = 200, /* an answer line with its LF and NUL fits */
  PRICE_REQ_MAX = 64,   /* largest request in bytes */
  PRICE_TIMEOUT_S = 2   /* read and write timeout of one link */
};

typedef enum {
  PRICE_FAIL_NONE = 0,
  PRICE_FAIL_REJECT, /* the module rejected an entry */
  PRICE_FAIL_HALT,   /* a host halt or a log that the reader refuses */
  PRICE_FAIL_IO      /* the log file cannot be read as an append-only file */
} PriceFail;

typedef struct {
  uint64_t *gs;     /* GovState image, LAYOUT_GS_WORDS words */
  uint64_t *entry;  /* Entry image, LAYOUT_ENTRY_WORDS words */
  uint64_t *params; /* genesis Params, LAYOUT_PARAMS_WORDS words */
  uint64_t head;    /* height of the last accepted entry */
  uint64_t steps;   /* entries that the state accepted */
  uint64_t pos;     /* bytes of the log that the state used */
  int started;      /* 1: the header, genesis and the genesis probe are done */
  PriceFail fail;
  const char *code; /* CODE of the error line when fail is set */
  int have_id;      /* 1: file_dev and file_ino name the log file */
  uint64_t file_dev, file_ino;
} PriceState;

/* Returns 1, or 0 when there is no memory for the images. */
int price_init(PriceState *st);
void price_free(PriceState *st);

/* Steps the complete lines of BUF[0..LEN), the bytes of the log from
 * st->pos. Returns the bytes that the state used. FINAL 0: bytes after the
 * last LF stay for a later call. FINAL 1: a last line with no LF is a
 * refused log. */
size_t price_feed(PriceState *st, const unsigned char *buf, size_t len, int final,
                  ReplayStepFn step, void *ctx);

/* Reads the bytes of the file PATH from st->pos and gives them to
 * price_feed. The file must be the same regular file as on the first call
 * and must not be shorter than st->pos. */
void price_poll_file(PriceState *st, const char *path, int final,
                     ReplayStepFn step, void *ctx);

/* Writes the answer line with its LF to BUF. Returns its length, or 0 when
 * CAP is too small. */
size_t price_answer(const PriceState *st, char *buf, size_t cap);

/* Exit status of the one-shot mode: 0 a price line, 1 a reject, 2 an IO
 * error, 3 a halt. */
int price_exit_code(const PriceState *st);

/* Serves the answer line on 127.0.0.1:PORT, one request for each link. The
 * client sends `price` and LF; the server reads the new complete lines of
 * the log, sends one line and closes. Other bytes, a request above
 * PRICE_REQ_MAX bytes or a read timeout close the link with no answer.
 * SIGINT or SIGTERM stops the loop. Returns 1 after a stop, or 0 when the
 * socket cannot listen. */
int price_serve(PriceState *st, const char *path, unsigned port,
                ReplayStepFn step, void *ctx);

#endif
