/* Startup only. No DNS, connection, request or submission. */
#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "contract.h"

static void fail_case(int n) {
  fprintf(stderr, "outbound fixture failed line %d\n", n);
  exit(70);
}
#define REQUIRE(c) do { if (!(c)) fail_case(__LINE__); } while (0)
#include "options.inc"
#include "audit.inc"
#include "fixture.inc"

static void one_probe(const ServeConfig *cfg, const ServeTransportPolicy *policy,
                      FeatureCase f, unsigned injected) {
  int result;
  unsigned char prior[sizeof *cfg];
  ServeTransportPolicy original = *policy;
  memcpy(prior, cfg, sizeof prior);
  REQUIRE(!in_use && !active);
  feature = f;
  versions = handle_count = released = count = rejected = 0;
  fault = injected;
  result = serve_remote_capable(cfg, policy);
  REQUIRE(versions == 1 && !active && !in_use && handle_count == released);
  REQUIRE(!memcmp(cfg, prior, sizeof prior) &&
          original.transport == policy->transport &&
          original.assigned_port == policy->assigned_port);
  if (f != REAL_LIBRARY) {
    REQUIRE(!result && !count && !handle_count && !rejected);
  } else if (injected) {
    REQUIRE(!result && count == injected && rejected == 1);
    REQUIRE(handle_count == (injected > OPTIONS ? 2u : 1u));
  } else {
    REQUIRE(result == 1 && handle_count == 2 && !rejected && count == 2*OPTIONS);
  }
}

static void exercise(unsigned secure) {
  unsigned i;
  ServeConfig config;
  ServeTransportPolicy policy;
  tls = secure;
  setup_fixture(&config, &policy);
  one_probe(&config, &policy, REAL_LIBRARY, 0);
  one_probe(&config, &policy, UNAVAILABLE, 0);
  one_probe(&config, &policy, OLD_VERSION, 0);
  one_probe(&config, &policy, NO_PROTOCOLS, 0);
  one_probe(&config, &policy, secure ? MISSING_HTTPS : MISSING_HTTP, 0);
  if (secure) {
    one_probe(&config, &policy, BLOCKING_DNS, 0);
    one_probe(&config, &policy, NO_TLS, 0);
  }
  for (i = 1; i <= 2*OPTIONS; ++i)
    one_probe(&config, &policy, REAL_LIBRARY, i);
  one_probe(&config, &policy, REAL_LIBRARY, 0);
}

int main(void) {
  const curl_version_info_data *info;
  const char *runtime;
  char prefix[64];
  int n;
  REQUIRE(OPTIONS == 33);
  REQUIRE(curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK);
  info = (curl_version_info)(CURLVERSION_NOW);
  REQUIRE(info && info->version && info->version_num >= 0x075500 &&
          (info->features & CURL_VERSION_SSL) && (info->features & CURL_VERSION_ASYNCHDNS));
  runtime = curl_version();
  n = snprintf(prefix, sizeof prefix, "libcurl/%s", info->version);
  REQUIRE(n > 8 && (size_t)n < sizeof prefix && runtime &&
          !strncmp(prefix, runtime, (size_t)n) && (runtime[n] == ' ' || !runtime[n]));
  exercise(1);
  exercise(0);
  printf("S16 setup libcurl=%06x options=33 passes=4 unsupported=132 features=10\n",
         info->version_num);
  curl_global_cleanup();
  return fflush(stdout) ? 70 : 0;
}
