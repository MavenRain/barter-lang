static CURL *begin_easy(void) {
  REQUIRE(!active && !in_use && !rejected && handle_count < 2);
  ++handle_count;
  active = curl_easy_init();
  REQUIRE(active);
  in_use = 1;
  context = NULL;
  memset(hits, 0, sizeof hits);
  return active;
}

static int watch_option(CURL *h, CURLoption key, int valid) {
  unsigned i;
  REQUIRE(valid && !rejected && in_use && h == active);
  for (i = 0; i < OPTIONS && required[i] != key; ++i) {}
  REQUIRE(i < OPTIONS);
  ++hits[i];
  REQUIRE(hits[i] == 1);
  ++count;
  if (fault == count) {
    rejected = 1;
    return 1;
  }
  return 0;
}

static void end_easy(CURL *h) {
  unsigned i;
  REQUIRE(in_use && active && h == active);
  if (!rejected) {
    for (i = 0; i < OPTIONS; ++i) REQUIRE(hits[i] == 1);
  }
  curl_easy_cleanup(h);
  active = NULL;
  in_use = 0;
  context = NULL;
  ++released;
}

typedef enum { REAL_LIBRARY, UNAVAILABLE, OLD_VERSION, BLOCKING_DNS, NO_TLS,
               MISSING_HTTPS, MISSING_HTTP, NO_PROTOCOLS } FeatureCase;
static FeatureCase feature;
static unsigned versions;
static curl_version_info_data *watch_version(CURLversion age) {
  static curl_version_info_data view;
  static const char *only_http[] = {"http", NULL};
  static const char *only_https[] = {"https", NULL};
  curl_version_info_data *r = curl_version_info(age);
  REQUIRE(r && !versions && !handle_count);
  ++versions;
  if (feature == REAL_LIBRARY) return r;
  /* Limit local copies to the original data layout. */
  memset(&view, 0, sizeof view);
  view.age = CURLVERSION_FIRST;
  view.version = r->version;
  view.version_num = r->version_num;
  view.features = r->features;
  view.protocols = r->protocols;
  view.ssl_version = r->ssl_version;
  switch (feature) {
    case UNAVAILABLE: return NULL;
    case OLD_VERSION: view.version_num = 0x075400; break;
    case BLOCKING_DNS: view.features &= ~CURL_VERSION_ASYNCHDNS; break;
    case NO_TLS: view.features &= ~CURL_VERSION_SSL; break;
    case MISSING_HTTPS: view.protocols = only_http; break;
    case MISSING_HTTP: view.protocols = only_https; break;
    case NO_PROTOCOLS: view.protocols = NULL; break;
    case REAL_LIBRARY: REQUIRE(0); break;
  }
  return &view;
}

/* The production setup unit must not start a request. The audit checks
   the value before forwarding it. Both evaluations require side-effect-free
   operands, verified with the exact production source. */
#undef curl_easy_setopt
#define curl_easy_setopt(h,k,v) \
  (watch_option((h),(k),check_##k(v)) ? CURLE_UNKNOWN_OPTION \
                                      : (curl_easy_setopt)((h),(k),(v)))
#define curl_easy_init begin_easy
#define curl_easy_cleanup end_easy
#define curl_version_info watch_version
#define curl_easy_perform(...) unauthorized_transfer()
#define curl_multi_add_handle(...) unauthorized_transfer()
#define curl_multi_perform(...) unauthorized_transfer()
#define curl_multi_socket_action(...) unauthorized_transfer()
#include "serve/remote_options.c"
#undef curl_version_info
