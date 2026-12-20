#ifndef BARTER_SERVE_ENTRY_H
#define BARTER_SERVE_ENTRY_H

#include "serve/arguments.h"

int serve_command(int argc, char *const argv[]);
const ServeCandidateRows *serve_candidates(void);
const ServeReviewedRows *serve_references(void);

/* Borrow one complete local configuration for the life of the service. */
int serve_start(const ServeConfig *config);

#endif
