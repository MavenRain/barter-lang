/* No free-form endpoint, file, program or payment option. The client
   runs one selected sequence and has no alternate test or retry path. */
#include "stack.h"
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
  static const char *const states[] = {"amend","bad-high","bad-low"};
  static const char *const via[] = {"direct","modern","legacy"};
  static const char *const names[] = {
    "stamp","refuse","reformat","canonical","unfinished","hint","no-hint",
    "catalog","definition","obligation","no-law"
  };
  if ((argc != 3 && argc != 4) || !paid_examples_ready()) return 2;
  if (argc == 3 && !strcmp(argv[1],"replay")) {
    for (unsigned i = 0; i < 3; ++i) {
      if (strcmp(argv[2],states[i])) continue;
      client_begin();
      replay_cases((Sequence)i);
      client_finish();
      return printf("replay %s observations 4 calls 12 payments 0\n",states[i]) > 0 ? 0 : 1;
    }
  }
  if (argc == 4 && !strcmp(argv[1],"example")) {
    for (unsigned i = 0; i < 3; ++i) {
      if (strcmp(argv[2],via[i])) continue;
      for (unsigned j = 0; j < PAID_EXAMPLES; ++j) {
        if (strcmp(argv[3],names[j])) continue;
        client_begin();
        example_case((Hop)i,(PaidExample)j);
        client_finish();
        return printf("example %s %s verifies 1 workers 1 payments %u\n",via[i],names[j],
                      j == NO_HINT || j == NO_LAW ? 0u : 1u) > 0 ? 0 : 1;
      }
    }
  }
  return 2;
}
