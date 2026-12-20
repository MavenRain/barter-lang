#ifndef TEST_PAID_EXAMPLES_H
#define TEST_PAID_EXAMPLES_H

#include <stddef.h>

typedef enum {
  STAMPED, REFUSED, REFORMAT, IDEMPOTENT, UNFINISHED,
  HINT, NO_HINT, ALL_BASE, DEFINITION, OBLIGATION, NO_LAW,
  PAID_EXAMPLES
} PaidExample;

typedef enum { ANSWER, DIAGNOSTIC, FREE_MISS } PaidOutcome;

typedef struct {
  const char *tool;
  PaidOutcome outcome;
  char arguments[1024];
  size_t argument_size;
  char object[32768];
  size_t object_size;
} PaidExpected;

/* Caller runs at the root of a verified private client tree. */
int paid_example(PaidExpected *expected, PaidExample index);

/* The transport checker separately validates the envelope, error types,
   tool, ID, content list, receipt and metadata before supplying slices.
   Only MCP has a second, independently unquoted text representation. */
int paid_matches(const PaidExpected *expected, int is_error,
                 const char *object, size_t length, int mcp,
                 const char *unquoted, size_t text_length);

/* Check all file reads and negative sensitivities before opening a socket. */
int paid_examples_ready(void);

#endif
