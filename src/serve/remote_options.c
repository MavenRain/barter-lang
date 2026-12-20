#include "serve/remote_options.h"
#include <stdio.h>
#include <string.h>

/* Check the transport again at use. In particular, a validated test
   configuration cannot supply a destination for the HTTPS entry. */
static const char *remote_protocol(const ServeConfig *c,
                                   const ServeTransportPolicy *policy) {
  size_t n;
  char local[32];
  int k;
  if (!c || !policy) return NULL;
  n = c->facilitator.len;
  if (!n || n > sizeof c->facilitator.bytes || memchr(c->facilitator.bytes,0,n))
    return NULL;
  if (policy->transport == SERVE_HTTPS) {
    if (policy->assigned_port || n <= 8 || memcmp(c->facilitator.bytes,"https://",8))
      return NULL;
    return "https";
  }
  if (policy->transport != SERVE_TEST_LOOPBACK ||
      !policy->assigned_port || policy->assigned_port > 65535 ||
      policy->assigned_port == c->price.port || policy->assigned_port == c->listen.port)
    return NULL;
  k = snprintf(local,sizeof local,"http://127.0.0.1:%u",policy->assigned_port);
  if (k <= 0 || (size_t)k >= sizeof local || (size_t)k != n ||
      memcmp(local,c->facilitator.bytes,n)) return NULL;
  return "http";
}

struct curl_slist *serve_remote_headers(void) {
  static const char *const lines[] = {
    "Content-Type: application/json", "Accept: application/json", "Expect:"
  };
  struct curl_slist *list = NULL;
  for (size_t i = 0; i < sizeof lines/sizeof *lines; ++i) {
    struct curl_slist *more = curl_slist_append(list,lines[i]);
    if (!more) {
      curl_slist_free_all(list);
      return NULL;
    }
    list = more;
  }
  return list;
}

static int refuse_rewind(void *state, curl_off_t offset, int origin) {
  (void)state;
  (void)offset;
  (void)origin;
  return CURL_SEEKFUNC_FAIL;
}

int serve_remote_configure(CURL *easy, const ServeConfig *c,
                           const ServeTransportPolicy *policy, ServeRemotePhase phase,
                           const ServeRemoteOptions *o) {
  char url[sizeof c->facilitator.bytes + sizeof "/verify"];
  const char *scheme = remote_protocol(c,policy);
  long connect_ms;
  if (!scheme || !easy || !o || (phase != REMOTE_VERIFY && phase != REMOTE_SETTLE) ||
      !o->body.data || !o->body.len || o->body.len > 16384 || !o->headers ||
      o->timeout_ms < 1 || o->timeout_ms > 3000 || !o->state || !o->header ||
      !o->write || !o->open_socket || !o->before_post) return 0;
  connect_ms = o->timeout_ms < 1000 ? o->timeout_ms : 1000;
  memcpy(url,c->facilitator.bytes,c->facilitator.len);
  memcpy(url+c->facilitator.len,phase == REMOTE_VERIFY ? "/verify" : "/settle",
         sizeof "/verify");

  /* libcurl copies the URL. The body and header list remain borrowed. */
#define SET_OPTION(key,value) do { \
  if (curl_easy_setopt(easy,key,value) != CURLE_OK) return 0; \
} while (0)
  SET_OPTION(CURLOPT_URL,url);
  SET_OPTION(CURLOPT_PROTOCOLS_STR,scheme);
  SET_OPTION(CURLOPT_REDIR_PROTOCOLS_STR,scheme);
  SET_OPTION(CURLOPT_DISALLOW_USERNAME_IN_URL,1L);
  SET_OPTION(CURLOPT_FOLLOWLOCATION,0L);
  SET_OPTION(CURLOPT_MAXREDIRS,0L);
  SET_OPTION(CURLOPT_HTTP_VERSION,(long)CURL_HTTP_VERSION_1_1);
  SET_OPTION(CURLOPT_SSL_VERIFYPEER,1L);
  SET_OPTION(CURLOPT_SSL_VERIFYHOST,2L);
  SET_OPTION(CURLOPT_NOSIGNAL,1L);
  SET_OPTION(CURLOPT_CONNECTTIMEOUT_MS,connect_ms);
  SET_OPTION(CURLOPT_TIMEOUT_MS,o->timeout_ms);
  SET_OPTION(CURLOPT_PROXY,"");
  SET_OPTION(CURLOPT_NOPROXY,"*");
  SET_OPTION(CURLOPT_NETRC,(long)CURL_NETRC_IGNORED);
  SET_OPTION(CURLOPT_HTTPAUTH,(long)CURLAUTH_NONE);
  SET_OPTION(CURLOPT_VERBOSE,0L);
  SET_OPTION(CURLOPT_FRESH_CONNECT,1L);
  SET_OPTION(CURLOPT_FORBID_REUSE,1L);
  SET_OPTION(CURLOPT_POST,1L);
  SET_OPTION(CURLOPT_POSTFIELDSIZE_LARGE,(curl_off_t)o->body.len);
  SET_OPTION(CURLOPT_POSTFIELDS,o->body.data);
  SET_OPTION(CURLOPT_HTTPHEADER,o->headers);
  SET_OPTION(CURLOPT_HEADERFUNCTION,o->header);
  SET_OPTION(CURLOPT_HEADERDATA,o->state);
  SET_OPTION(CURLOPT_WRITEFUNCTION,o->write);
  SET_OPTION(CURLOPT_WRITEDATA,o->state);
  SET_OPTION(CURLOPT_SEEKFUNCTION,refuse_rewind);
  SET_OPTION(CURLOPT_SEEKDATA,o->state);
  SET_OPTION(CURLOPT_OPENSOCKETFUNCTION,o->open_socket);
  SET_OPTION(CURLOPT_OPENSOCKETDATA,o->state);
  SET_OPTION(CURLOPT_PREREQFUNCTION,o->before_post);
  SET_OPTION(CURLOPT_PREREQDATA,o->state);
#undef SET_OPTION
  return 1;
}

static size_t no_input(char *data, size_t size, size_t n, void *state) {
  (void)data;
  (void)size;
  (void)n;
  (void)state;
  return 0;
}

static curl_socket_t no_socket(void *state, curlsocktype purpose,
                               struct curl_sockaddr *address) {
  (void)state;
  (void)purpose;
  (void)address;
  return CURL_SOCKET_BAD;
}

static int no_request(void *state, char *remote, char *local, int port, int source) {
  (void)state;
  (void)remote;
  (void)local;
  (void)port;
  (void)source;
  return CURL_PREREQFUNC_ABORT;
}

static int supports_transport(const char *scheme, int secure) {
  const curl_version_info_data *v = curl_version_info(CURLVERSION_NOW);
  if (!v || v->version_num < 0x075500 || !v->protocols) return 0;
  if (secure && (!(v->features & CURL_VERSION_SSL) ||
                 !(v->features & CURL_VERSION_ASYNCHDNS))) return 0;
  for (size_t i = 0; v->protocols[i]; ++i)
    if (!strcmp(v->protocols[i],scheme)) return 1;
  return 0;
}

int serve_remote_capable(const ServeConfig *c, const ServeTransportPolicy *policy) {
  const char *scheme = remote_protocol(c,policy);
  unsigned char state = 0;
  ServeRemoteOptions setup = {
    {"{}",2}, NULL, 3000L, &state, no_input, no_input, no_socket, no_request
  };
  int ok = 0;
  if (!scheme || !supports_transport(scheme,policy->transport == SERVE_HTTPS))
    return 0;
  setup.headers = serve_remote_headers();
  if (!setup.headers) return 0;
  for (unsigned i = 0; i < 2; ++i) {
    CURL *easy = curl_easy_init();
    ok = easy && serve_remote_configure(easy,c,policy,
                                       i ? REMOTE_SETTLE : REMOTE_VERIFY,&setup);
    if (easy) curl_easy_cleanup(easy);
    if (!ok) break;
  }
  curl_slist_free_all(setup.headers);
  return ok;
}
