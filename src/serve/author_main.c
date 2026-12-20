/* Only the private companion links the guest dispatcher. */
#include "serve/author_wire.h"

int main(int argc, char **argv) {
  if (argc!=1 || !argv[0]) return 1;
  return serve_author_process();
}
