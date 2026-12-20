/* Unsigned GET only. The payment client never sends a payload here.
   The service owns the two POSTs with their existing transport policy. */
#define _DARWIN_C_SOURCE
#include "row.h"
#include "mcp/json.h"
#include "serve/payment_bytes.h"
#include <arpa/inet.h>
#include <curl/curl.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <time.h>

typedef struct {
  char bytes[65536];
  size_t used;
  time_t date;
} Support;

/* SupportedKind can be generic. Reject explicit conflicts with the quote. */
static int permits_asset(const McpValue *object) {
  const McpValue *asset = mcp_get(object,"asset");
  return !asset || (asset->kind == MCP_STRING && asset->text.len == sizeof TEST_ASSET-1 &&
                    !strncasecmp(asset->text.data,TEST_ASSET,asset->text.len));
}

static int supports_exact(char *bytes, size_t len) {
  McpDocument doc;
  char copy[65536];
  const McpValue *kinds, *extensions, *signers;
  if (!bytes || len > sizeof copy || !payment_parse(&doc,copy,(McpSpan){bytes,len}))
    return 0;
  kinds = mcp_get(doc.nodes,"kinds");
  extensions = mcp_get(doc.nodes,"extensions");
  signers = mcp_get(doc.nodes,"signers");
  if (!kinds || kinds->kind != MCP_ARRAY || !extensions || extensions->kind != MCP_ARRAY ||
      !signers || signers->kind != MCP_OBJECT) return 0;
  for (const McpValue *k = kinds->child; k; k = k->next) {
    const McpValue *v = mcp_get(k,"x402Version"), *extra = mcp_get(k,"extra");
    const McpValue *method = mcp_get(extra,"assetTransferMethod");
    const McpValue *flow = mcp_get(extra,"paymentFlow");
    const McpValue *name = mcp_get(extra,"name"), *version = mcp_get(extra,"version");
    if (v && v->kind == MCP_INTEGER && mcp_equal(v->text,"2") &&
        mcp_is(mcp_get(k,"scheme"),"exact") && mcp_is(mcp_get(k,"network"),TEST_NETWORK) &&
        (!extra || extra->kind == MCP_OBJECT) && (!method || mcp_is(method,"eip3009")) &&
        (!flow || mcp_is(flow,"authorization")) && (!name || mcp_is(name,"USDC")) &&
        (!version || mcp_is(version,"2")) && permits_asset(k) && permits_asset(extra))
      return 1;
  }
  return 0;
}

static size_t body(char *data, size_t size, size_t n, void *ctx) {
  Support *s = ctx;
  if (size != 1 || n > sizeof s->bytes-s->used) return 0;
  memcpy(s->bytes+s->used,data,n);
  s->used += n;
  return n;
}

static size_t header(char *line, size_t size, size_t n, void *ctx) {
  Support *s = ctx;
  char date[64];
  if (size != 1 || memchr(line,0,n)) return 0;
  if (n >= 5 && !strncasecmp(line,"Date:",5)) {
    if (s->date || n-5 >= sizeof date) return 0;
    memcpy(date,line+5,n-5);
    date[n-5] = 0;
    s->date = curl_getdate(date,NULL);
    if (s->date <= 0) return 0;
  }
  return n;
}

static curl_socket_t public_socket(void *ctx, curlsocktype purpose, struct curl_sockaddr *a) {
  (void)ctx;
  if (!a || purpose != CURLSOCKTYPE_IPCXN || a->socktype != SOCK_STREAM)
    return CURL_SOCKET_BAD;
  if (a->family == AF_INET && a->addrlen == sizeof(struct sockaddr_in)) {
    struct sockaddr_in v4;
    memcpy(&v4,&a->addr,sizeof v4);
    uint32_t ip = ntohl(v4.sin_addr.s_addr);
    if (!(ip>>24) || ip>>24 == 10 || ip>>24 == 127 || ip>>16 == 0xa9fe ||
        ip>>20 == 0xac1 || ip>>16 == 0xc0a8 || ip>>22 == 0x191 || ip>>24 >= 224)
      return CURL_SOCKET_BAD;
  } else if (a->family == AF_INET6 && a->addrlen == sizeof(struct sockaddr_in6)) {
    const struct sockaddr_in6 *v6 = (const void *)&a->addr;
    if ((v6->sin6_addr.s6_addr[0]&0xe0) != 0x20) return CURL_SOCKET_BAD;
  } else return CURL_SOCKET_BAD;
  return socket(a->family,a->socktype,a->protocol);
}

static int space_byte(char c) {
  return c == ' ' || c == '\t';
}

static int json_media(const char *s) {
  if (!s) return 0;
  size_t n = strlen(s), i = 0;
  while (n && space_byte(s[n-1])) --n;
  while (i < n && s[i] != ';' && !space_byte(s[i])) ++i;
  if (i != 16 || strncasecmp(s,"application/json",16)) return 0;
  while (i < n && space_byte(s[i])) ++i;
  if (i == n) return 1;
  if (s[i++] != ';') return 0;
  while (i < n && space_byte(s[i])) ++i;
  size_t rest = n - i;
  return (rest == 13 && !strncasecmp(s+i,"charset=utf-8",13)) ||
         (rest == 15 && !strncasecmp(s+i,"charset=\"utf-8\"",15));
}

const char *support_reply(long code, const char *type, time_t date, time_t now,
                          char *bytes, size_t len) {
  if (code == 401 || code == 403)
    return "facilitator /supported denied access, authenticated providers are unsupported";
  if (code != 200) return "facilitator /supported did not return HTTP 200";
  if (!json_media(type))
    return "facilitator /supported requires application/json";
  if (now <= 0 || date <= 0 || difftime(now,date) < -5 || difftime(now,date) > 5)
    return "check clock and facilitator /supported Date (five second tolerance)";
  if (!supports_exact(bytes,len)) return "facilitator lacks compatible v2 exact Base Sepolia support";
  return NULL;
}

const char *support_error(const char *base) {
  Support s = {{0},0,0};
  char url[530], *type = NULL;
  long code;
  const char *error = "cannot configure direct HTTPS for facilitator /supported";
  int n = snprintf(url,sizeof url,"%s/supported",base);
  if (n <= 0 || (size_t)n >= sizeof url || curl_global_init(CURL_GLOBAL_DEFAULT))
    return error;
  CURL *c = curl_easy_init();
  if (!c) goto done;
#define SET(k,v) do { if (curl_easy_setopt(c,CURLOPT_##k,v) != CURLE_OK) goto done; } while (0)
  SET(URL,url);
  SET(PROTOCOLS_STR,"https");
  SET(HTTP_VERSION,(long)CURL_HTTP_VERSION_1_1);
  SET(DISALLOW_USERNAME_IN_URL,1L);
  SET(HTTPGET,1L);
  SET(FOLLOWLOCATION,0L);
  SET(PROXY,"");
  SET(NOPROXY,"*");
  SET(NETRC,(long)CURL_NETRC_IGNORED);
  SET(HTTPAUTH,(long)CURLAUTH_NONE);
  SET(SSL_VERIFYPEER,1L);
  SET(SSL_VERIFYHOST,2L);
  SET(NOSIGNAL,1L);
  SET(CONNECTTIMEOUT_MS,1000L);
  SET(TIMEOUT_MS,3000L);
  SET(OPENSOCKETFUNCTION,public_socket);
  SET(HEADERFUNCTION,header);
  SET(HEADERDATA,&s);
  SET(WRITEFUNCTION,body);
  SET(WRITEDATA,&s);
#undef SET
  CURLcode result = curl_easy_perform(c);
  error = "facilitator /supported failed (network or malformed response)";
  if (result == CURLE_COULDNT_RESOLVE_HOST) error = "facilitator DNS lookup failed";
  else if (result == CURLE_COULDNT_CONNECT) error = "cannot connect directly to public facilitator";
  else if (result == CURLE_OPERATION_TIMEDOUT) error = "facilitator /supported timed out";
  else if (result == CURLE_PEER_FAILED_VERIFICATION || result == CURLE_SSL_CONNECT_ERROR ||
           result == CURLE_SSL_CACERT_BADFILE) error = "facilitator TLS verification or handshake failed";
  else if (result == CURLE_OK && curl_easy_getinfo(c,CURLINFO_RESPONSE_CODE,&code) == CURLE_OK &&
           curl_easy_getinfo(c,CURLINFO_CONTENT_TYPE,&type) == CURLE_OK)
    error = support_reply(code,type,s.date,time(NULL),s.bytes,s.used);
done:
  if (c) curl_easy_cleanup(c);
  curl_global_cleanup();
  return error;
}
