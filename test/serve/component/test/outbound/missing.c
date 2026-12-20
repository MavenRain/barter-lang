#include "contract.h"

/* Presence check only. Never run this translation unit. */
int main(void) {
  static const ServeConfig configuration = {0};
  static const ServeTransportPolicy policy = {SERVE_HTTPS, 0};
  return serve_remote_capable(&configuration, &policy);
}
