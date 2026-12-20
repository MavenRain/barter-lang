#include "serve/service.h"
#include <stdio.h>

int serve_listening(void) {
  return fputs("langc serve ready\n",stderr) >= 0 && fflush(stderr) == 0;
}
