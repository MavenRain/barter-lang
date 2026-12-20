/* Private test image. Only the independently assigned numeric port can
   be used. The production entry is never linked with this main. */
#include "serve/entry.h"
#include "serve/service.h"
#include <stdlib.h>

int main(int argc, char **argv) {
  char *end;
  ServeConfig config;
  if (argc != 17) return 2;
  unsigned long port = strtoul(argv[16],&end,10);
  if (!port || port > 65535 || *end) return 2;
  ServeTransportPolicy policy = {SERVE_TEST_LOOPBACK,(unsigned)port};
  argv[16] = NULL;
  ServeArgumentResult parsed = serve_arguments(16,argv,serve_candidates(),
                                                serve_references(),&policy,&config);
  if (parsed.route != SERVE_ARGS_SELECTED || parsed.config.reason != SERVE_CFG_OK) return 2;
  return serve_service(&config,&policy);
}
