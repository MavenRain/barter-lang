#ifndef BARTER_TEST_REMOTE_CONTRACT_H
#define BARTER_TEST_REMOTE_CONTRACT_H
#include "serve/config.h"

/* Local startup probe, after validation, before any peer or worker.
   The caller controls libcurl global lifetime. No request may start. */
int serve_remote_capable(const ServeConfig *, const ServeTransportPolicy *);

#endif
