/* Separate observation of the library already linked into this process.
   No production sources, easy handles, sockets, or transfer operations. */
#define _DARWIN_C_SOURCE
#include <curl/curl.h>
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

static int system_library(void) {
  static const char *const names[] = {
    "curl_version", "curl_version_info", "curl_global_init", "curl_global_cleanup",
    "curl_easy_init", "curl_easy_setopt", "curl_easy_cleanup",
    "curl_slist_append", "curl_slist_free_all"
  };
  for (size_t i = 0; i < sizeof names/sizeof *names; ++i) {
    Dl_info owner;
    void *symbol = dlsym(RTLD_DEFAULT,names[i]);
    if (!symbol || !dladdr(symbol,&owner) || !owner.dli_fname ||
        strcmp(owner.dli_fname,"/usr/lib/libcurl.4.dylib")) return 0;
  }
  return 1;
}

static int report(void) {
  char version[64];
  const curl_version_info_data *v = curl_version_info(CURLVERSION_FIRST);
  const char *full = curl_version();
  unsigned id;
  int n, http = 0, https = 0;
  if (!v || !v->version || !v->protocols || !full ||
      !(v->features & CURL_VERSION_ASYNCHDNS) || !(v->features & CURL_VERSION_SSL))
    return 0;
  id = v->version_num;
  if (id < 0x075500 || id > 0xffffff) return 0;
  n = snprintf(version,sizeof version,"libcurl/%u.%u.%u",id>>16,(id>>8)&255u,id&255u);
  if (n < 9 || (size_t)n >= sizeof version || strcmp(v->version,version+8) ||
      strncmp(full,version,(size_t)n) || (full[n] && full[n] != ' ')) return 0;
  for (size_t i = 0; v->protocols[i]; ++i) {
    if (!strcmp(v->protocols[i],"http")) http = 1;
    if (!strcmp(v->protocols[i],"https")) https = 1;
  }
  return http && https &&
         printf("S16 system libcurl=%06x http https async\n",id) > 0 && !fflush(stdout);
}

int main(void) {
  int ok;
  if (!system_library() || curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) return 1;
  ok = report();
  curl_global_cleanup();
  return ok ? 0 : 1;
}
