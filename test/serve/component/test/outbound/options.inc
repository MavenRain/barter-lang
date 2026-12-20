/* Audit values independently of the production setter. This file is
   visible only to the probe test. No credentials or configured URL in
   the output. Exactly one pass per operation on a fresh handle. */
static const CURLoption required[] = {
  CURLOPT_URL, CURLOPT_PROTOCOLS_STR, CURLOPT_REDIR_PROTOCOLS_STR,
  CURLOPT_DISALLOW_USERNAME_IN_URL, CURLOPT_FOLLOWLOCATION, CURLOPT_MAXREDIRS,
  CURLOPT_HTTP_VERSION, CURLOPT_SSL_VERIFYPEER, CURLOPT_SSL_VERIFYHOST,
  CURLOPT_NOSIGNAL, CURLOPT_CONNECTTIMEOUT_MS, CURLOPT_TIMEOUT_MS,
  CURLOPT_PROXY, CURLOPT_NOPROXY, CURLOPT_NETRC, CURLOPT_HTTPAUTH,
  CURLOPT_VERBOSE, CURLOPT_FRESH_CONNECT, CURLOPT_FORBID_REUSE,
  CURLOPT_POST, CURLOPT_POSTFIELDSIZE_LARGE, CURLOPT_POSTFIELDS,
  CURLOPT_HTTPHEADER, CURLOPT_HEADERFUNCTION, CURLOPT_HEADERDATA,
  CURLOPT_WRITEFUNCTION, CURLOPT_WRITEDATA, CURLOPT_SEEKFUNCTION,
  CURLOPT_SEEKDATA, CURLOPT_OPENSOCKETFUNCTION, CURLOPT_OPENSOCKETDATA,
  CURLOPT_PREREQFUNCTION, CURLOPT_PREREQDATA
};

enum { OPTIONS = sizeof required / sizeof required[0] };
static unsigned hits[OPTIONS], count, fault, rejected;
static unsigned handle_count, released, in_use, tls;
static char targets[2][530];
static CURL *active;
static const void *context;

static int header_values(const struct curl_slist *p) {
  unsigned type = 0, accept = 0, expect = 0;
  for (; p; p = p->next) {
    if (!strcmp(p->data, "Content-Type: application/json")) ++type;
    else if (!strcmp(p->data, "Accept: application/json")) ++accept;
    else if (!strcmp(p->data, "Expect:")) ++expect;
    else return 0;
  }
  return type == 1 && accept == 1 && expect == 1;
}

static int state_argument(const void *data) {
  if (!context) context = data;
  return data && data == context;
}

static int check_url(const char *v) {
  return handle_count && handle_count <= 2 && !strcmp(v, targets[handle_count-1]);
}
static int protocol(const char *v) { return !strcmp(v, tls ? "https" : "http"); }
static int no_proxy(const char *v) { return v && !v[0]; }
static int all_hosts(const char *v) { return !strcmp(v, "*"); }
static int dry_body(const void *v) { return v && !memcmp(v, "{}", 2); }
static int io_callback(curl_write_callback cb) { return cb != NULL; }
static int seek_callback(curl_seek_callback cb) { return cb != NULL; }
static int socket_callback(curl_opensocket_callback cb) { return cb != NULL; }
static int guard_callback(curl_prereq_callback cb) { return cb != NULL; }

#define check_CURLOPT_URL(v) check_url(v)
#define check_CURLOPT_PROTOCOLS_STR(v) protocol(v)
#define check_CURLOPT_REDIR_PROTOCOLS_STR(v) protocol(v)
#define check_CURLOPT_DISALLOW_USERNAME_IN_URL(v) ((v) == 1L)
#define check_CURLOPT_FOLLOWLOCATION(v) ((v) == 0L)
#define check_CURLOPT_MAXREDIRS(v) ((v) == 0L)
#define check_CURLOPT_HTTP_VERSION(v) ((v) == (long)CURL_HTTP_VERSION_1_1)
#define check_CURLOPT_SSL_VERIFYPEER(v) ((v) == 1L)
#define check_CURLOPT_SSL_VERIFYHOST(v) ((v) == 2L)
#define check_CURLOPT_NOSIGNAL(v) ((v) == 1L)
#define check_CURLOPT_CONNECTTIMEOUT_MS(v) ((v) == 1000L)
#define check_CURLOPT_TIMEOUT_MS(v) ((v) == 3000L)
#define check_CURLOPT_PROXY(v) no_proxy(v)
#define check_CURLOPT_NOPROXY(v) all_hosts(v)
#define check_CURLOPT_NETRC(v) ((v) == (long)CURL_NETRC_IGNORED)
#define check_CURLOPT_HTTPAUTH(v) ((v) == (long)CURLAUTH_NONE)
#define check_CURLOPT_VERBOSE(v) ((v) == 0L)
#define check_CURLOPT_FRESH_CONNECT(v) ((v) == 1L)
#define check_CURLOPT_FORBID_REUSE(v) ((v) == 1L)
#define check_CURLOPT_POST(v) ((v) == 1L)
#define check_CURLOPT_POSTFIELDSIZE_LARGE(v) ((v) == (curl_off_t)2)
#define check_CURLOPT_POSTFIELDS(v) dry_body(v)
#define check_CURLOPT_HTTPHEADER(v) header_values(v)
#define check_CURLOPT_HEADERFUNCTION(v) io_callback(v)
#define check_CURLOPT_HEADERDATA(v) state_argument(v)
#define check_CURLOPT_WRITEFUNCTION(v) io_callback(v)
#define check_CURLOPT_WRITEDATA(v) state_argument(v)
#define check_CURLOPT_SEEKFUNCTION(v) seek_callback(v)
#define check_CURLOPT_SEEKDATA(v) state_argument(v)
#define check_CURLOPT_OPENSOCKETFUNCTION(v) socket_callback(v)
#define check_CURLOPT_OPENSOCKETDATA(v) state_argument(v)
#define check_CURLOPT_PREREQFUNCTION(v) guard_callback(v)
#define check_CURLOPT_PREREQDATA(v) state_argument(v)
