/* Reader of the barterd text log.
 *
 * A log is ASCII text with LF line ends, one record for each line:
 *   barter-log 1 <ABI line of layout.h>
 *   genesis OFF:W,W,... OFF:W,...
 *   fill|amend|deposit|withdraw OFF:W,W,... OFF:W,...
 * A group OFF:W,W,... writes u64 words (decimal or 0x hex) from word offset
 * OFF of the record image. Words that a line does not name are 0. The image
 * of genesis is one Params; the image of each later record is one Entry
 * payload, and the record name gives the tag word. The reader has no field
 * knowledge. */
#ifndef BARTER_LOG_H
#define BARTER_LOG_H

#include <stddef.h>
#include <stdint.h>

#include "layout.h"

/* Largest line that the reader accepts, with its LF. */
#define LOG_LINE_MAX 262144u

/* Refusal codes of the reader. log_err_str gives the printed name. */
typedef enum {
  LOG_OK = 0,
  LOG_ERR_HEADER,      /* no_header: line 1 is not a version 1 header */
  LOG_ERR_ABI,         /* bad_abi: the ABI line is not the pin */
  LOG_ERR_NO_GENESIS,  /* no_genesis: line 2 is not a genesis record */
  LOG_ERR_GENESIS_DUP, /* dup_genesis: a second genesis record */
  LOG_ERR_RECORD,      /* bad_record: unknown record name */
  LOG_ERR_NUL,         /* nul: a NUL byte in a line */
  LOG_ERR_CR,          /* cr: a CR byte in a line */
  LOG_ERR_LINE_LONG,   /* long_line: a line above LOG_LINE_MAX */
  LOG_ERR_NO_LF,       /* no_lf: the last line has no LF */
  LOG_ERR_GROUP,       /* bad_group: a group is not OFF:W,... */
  LOG_ERR_WORD,        /* bad_word: a word is empty, bad or above 2^64 - 1 */
  LOG_ERR_RANGE,       /* range: a write goes out of the image */
  LOG_ERR_OVERLAP      /* overlap: two writes to one word on one line */
} LogErr;

/* Position in a log that is fully in memory. The reader does not copy and
 * does not change BUF. */
typedef struct {
  const unsigned char *buf;
  size_t len, pos;
  unsigned long line; /* 1-based number of the last line that was read */
} LogReader;

const char *log_err_str(LogErr err);

void log_reader_init(LogReader *r, const unsigned char *buf, size_t len);

/* Reads line 1 (header) and line 2 (genesis). PARAMS gets the Params image
 * (LAYOUT_PARAMS_WORDS words). */
LogErr log_read_head(LogReader *r, uint64_t *params);

/* Reads the next entry record. ENTRY gets the Entry image
 * (LAYOUT_ENTRY_WORDS words: the tag word, then the payload). *GOT is 1 for
 * a record and 0 at the end of the log. */
LogErr log_read_entry(LogReader *r, uint64_t *entry, int *got);

#endif
