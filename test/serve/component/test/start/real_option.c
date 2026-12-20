/* Link in the positive startup test in place of remote_options.c.
   Forward all calls to the actual library. For two additional fault
   cases change one protocol argument on the second handle only. */
#define _DARWIN_C_SOURCE
#include "watch.h"
#include <curl/curl.h>

int real_option_fault;
static CURL *current_handle;
static unsigned opened, closed, called, protocols, failed;

static CURL *start_option_handle(void) {
  CHECK(!current_handle && !failed && opened == closed && opened < 2);
  current_handle = curl_easy_init();
  CHECK(current_handle);
  ++opened;
  return current_handle;
}

static void end_option_handle(CURL *h) {
  CHECK(h && h == current_handle && opened == closed+1);
  CHECK(protocols == opened && (failed || called == opened*33u));
  curl_easy_cleanup(h);
  current_handle = NULL;
  ++closed;
}

static int option_probe(CURL *h, CURLoption key) {
  CHECK(h && h == current_handle && !failed && called < 66);
  CHECK(trace.listener < 0 && trace.counter < 0 && trace.seen == 1);
  ++called;
  if (key != CURLOPT_PROTOCOLS_STR) return 0;
  CHECK(++protocols == opened);
  return real_option_fault && opened == 2;
}

static CURLcode unsupported(CURL *h) {
  CURLcode rc;
  CHECK(h == current_handle && opened == 2 && closed == 1 && called > 33);
  rc = (curl_easy_setopt)(h,CURLOPT_PROTOCOLS_STR,"s16-unavailable-transport");
  CHECK(rc == CURLE_UNSUPPORTED_PROTOCOL);
  ++failed;
  return rc;
}

#undef curl_easy_setopt
#define curl_easy_setopt(h,k,v) (option_probe((h),(k)) ? unsupported(h) : \
                                 (curl_easy_setopt)((h),(k),(v)))
#define curl_easy_init start_option_handle
#define curl_easy_cleanup end_option_handle
#define curl_easy_perform(...) forbidden_startup_transfer()
#define curl_multi_add_handle(...) forbidden_startup_transfer()
#define curl_multi_perform(...) forbidden_startup_transfer()
#define curl_multi_socket_action(...) forbidden_startup_transfer()
#include "serve/remote_options.c"

int startup_capability(const ServeConfig *cfg, const ServeTransportPolicy *policy) {
  int ok;
  CHECK(!current_handle);
  opened = closed = called = protocols = failed = 0;
  ok = serve_remote_capable(cfg,policy);
  CHECK(!current_handle && opened == 2 && closed == 2 && protocols == 2);
  if (real_option_fault) CHECK(!ok && failed == 1 && called > 33);
  else CHECK(ok == 1 && !failed && called == 66);
  return ok;
}
