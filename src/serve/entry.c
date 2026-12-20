#include "serve/entry.h"
#include <stdio.h>

int serve_command(int argc, char *const argv[]) {
  const ServeTransportPolicy policy = {SERVE_HTTPS, 0};
  ServeConfig config;
  const ServeCandidateRows *candidate = serve_candidates();
  const ServeReviewedRows *reference = serve_references();
  ServeArgumentResult parsed = serve_arguments(argc, argv, candidate, reference,
                                                &policy, &config);
  if (parsed.route != SERVE_ARGS_SELECTED || parsed.config.field != SERVE_NO_FIELD ||
      parsed.config.reason != SERVE_CFG_OK) {
    fputs("langc serve rejected configuration\n", stderr);
    return 2;
  }
  return serve_start(&config);
}
