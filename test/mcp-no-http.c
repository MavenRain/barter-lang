/* The two S15 fixture executables accept no HTTP work. Only the
   ordinary compiler links the service. */
#include "serve/entry.h"

int serve_command(int argc, char *const argv[]) {
  (void)argc;
  (void)argv;
  return 2;
}
