#ifndef BARTER_SERVE_REMOTE_OPTIONS_H
#define BARTER_SERVE_REMOTE_OPTIONS_H
#include "serve/config.h"
#include <curl/curl.h>

/* The validated config, policy, body, callback state and list of headers
   stay with the caller through easy handle cleanup. No I/O in setup. */
typedef enum { REMOTE_VERIFY, REMOTE_SETTLE } ServeRemotePhase;
typedef struct {
  McpSpan body;
  struct curl_slist *headers;
  long timeout_ms;
  void *state;
  curl_write_callback header, write;
  curl_opensocket_callback open_socket;
  curl_prereq_callback before_post;
} ServeRemoteOptions;

int serve_remote_capable(const ServeConfig *, const ServeTransportPolicy *);
int serve_remote_configure(CURL *, const ServeConfig *, const ServeTransportPolicy *,
                           ServeRemotePhase, const ServeRemoteOptions *);
struct curl_slist *serve_remote_headers(void);
#endif
