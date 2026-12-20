/* Positive transfer checks need the linked library, in a separate plan. */
#include <curl/curl.h>
int transfers(void);
int main(void) {
  int result;
  if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) return 70;
  result = transfers();
  curl_global_cleanup();
  return result;
}
