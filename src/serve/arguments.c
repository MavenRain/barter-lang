#include "serve/argument_parse.h"

ServeArgumentResult serve_arguments(int argc, char *const argv[],
                                    const ServeCandidateRows *candidate,
                                    const ServeReviewedRows *reference,
                                    const ServeTransportPolicy *policy,
                                    ServeConfig *out) {
  ArgumentCursor cursor = {argv, argc, argc > 0 ? 1 : 0};
  ServeSetting items[SERVE_COUNTS];
  return argument_parse(&cursor, items, candidate, reference, policy, out);
}
