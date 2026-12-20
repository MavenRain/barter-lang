/* Never executed. Link the complete fixture API against the exact
   unchanged component boundary, expecting three unresolved functions. */
#include "contract.h"

int main(void) {
  CountLog log;
  CountRecord record = {COUNT_DIRECT, COUNT_CHECK, COUNT_RECEIVED, 0, 0};
  McpSpan missing = {NULL,0};
  int opened = serve_count_open(&log, missing);
  if (opened) {
    int result = serve_count_append(&log, record);
    serve_count_close(&log);
    return result ? 0 : 1;
  }
  return 1;
}
