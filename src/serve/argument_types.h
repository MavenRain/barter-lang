#ifndef BARTER_SERVE_ARGUMENT_TYPES_H
#define BARTER_SERVE_ARGUMENT_TYPES_H

#include "serve/arguments.h"

typedef struct {
  char *const *vector;
  int argc, next;
} ArgumentCursor;

typedef struct {
  McpSpan text;
  ServeConfigResult status;
  unsigned cap;
  int command, lookahead, known_network;
} ArgumentWord;

typedef struct {
  unsigned earlier, later;
  int equal;
} ArgumentRepeat;

typedef struct {
  unsigned side;
  const void *identity;
  size_t count;
  const ServeProfileReference *const *rows;
} ArgumentTable;

typedef struct {
  const ServeProfileReference *chosen;
  unsigned matches;
} ArgumentChoice;
#endif
