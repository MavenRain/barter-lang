#ifndef BARTER_SERVE_ARGUMENTS_H
#define BARTER_SERVE_ARGUMENTS_H

#include "serve/config.h"

/* Each source keeps the selector and the token together. The two tables
   have independent ownership. No row supplies a default selector. */
typedef struct {
  size_t count;
  const ServeProfileReference *row[2];
} ServeCandidateRows;

typedef struct {
  size_t count;
  const ServeProfileReference *row[2];
} ServeReviewedRows;

typedef enum {
  SERVE_ARGS_BYPASS = 1, SERVE_ARGS_SELECTED
} ServeArgumentRoute;

typedef struct {
  ServeArgumentRoute route;
  ServeConfigResult config;
} ServeArgumentResult;

/* Use the original main vector. Leave argv[0] and unused words untouched.
   Inputs are immutable, terminated and disjoint from the output. Only a
   selected, successful result owns a configuration. Clear out otherwise. */
ServeArgumentResult serve_arguments(int argc, char *const argv[],
                                    const ServeCandidateRows *candidate,
                                    const ServeReviewedRows *reference,
                                    const ServeTransportPolicy *policy,
                                    ServeConfig *out);

#endif
