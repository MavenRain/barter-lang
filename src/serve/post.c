#define _DARWIN_C_SOURCE
#include "serve/post.h"
#include "serve/remote_options.h"
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

struct ServeTransfer {
  CURLM *multi;
  CURL *easy;
  struct curl_slist *headers;
  int attached, loopback, opened, sent, json, complete, invalid;
  unsigned port, code;
  uint64_t until;
  size_t header_bytes, length, used;
  char body[65536];
};

static uint64_t post_now(void) {
  struct timespec now;
  if (clock_gettime(CLOCK_MONOTONIC,&now) || now.tv_sec < 0) return UINT64_MAX;
  return (uint64_t)now.tv_sec*1000u + (uint64_t)now.tv_nsec/1000000u;
}

#include "post_fields.h"
#include "post_peer.h"

static int release_transfer(ServeTransfer *t) {
  int ok = 1;
  if (t->attached && curl_multi_remove_handle(t->multi,t->easy) != CURLM_OK)
    ok = 0;
  if (t->multi && curl_multi_cleanup(t->multi) != CURLM_OK) ok = 0;
  if (t->easy) curl_easy_cleanup(t->easy);
  curl_slist_free_all(t->headers);
  return ok;
}

int serve_post_begin(ServePost *p, const ServeConfig *c,
                     const ServeTransportPolicy *policy, ServePostOp op,
                     McpSpan body, uint64_t until_ms) {
  ServeTransfer *t;
  struct curl_slist *headers;
  ServeRemoteOptions setup;
  uint64_t now, span;
  if (!p || p->active) return 0;
  memset(p,0,sizeof *p);
  now = post_now();
  if (!c || !policy || (op != POST_VERIFY && op != POST_SETTLE) ||
      !body.data || !body.len || body.len > 16384 || until_ms <= now) return 0;
  span = until_ms-now;
  if (span > 3000) span = 3000;
  t = calloc(1,sizeof *t);
  if (!t) return 0;
  t->until = now+span;
  t->loopback = policy->transport == SERVE_TEST_LOOPBACK;
  t->port = peer_port(c,policy);
  if (!t->port || t->port > 65535) goto fail;
  t->headers = serve_remote_headers();
  if (!t->headers) goto fail;
  headers = curl_slist_append(t->headers,"Connection: close");
  if (!headers) goto fail;
  t->headers = headers;
  t->easy = curl_easy_init();
  t->multi = curl_multi_init();
  if (!t->easy || !t->multi) goto fail;
  setup.body = body;
  setup.headers = headers;
  setup.timeout_ms = (long)span;
  setup.state = t;
  setup.header = take_header;
  setup.write = take_body;
  setup.open_socket = open_peer;
  setup.before_post = before_request;
  if (!serve_remote_configure(t->easy,c,policy,
                              op == POST_VERIFY ? REMOTE_VERIFY : REMOTE_SETTLE,&setup) ||
      post_now() >= t->until || curl_multi_add_handle(t->multi,t->easy) != CURLM_OK)
    goto fail;
  t->attached = 1;
  p->active = t;
  return 1;
fail:
  release_transfer(t);
  free(t);
  return 0;
}

static ServePostStatus advance_transfer(ServeTransfer *t) {
  CURLMsg *message;
  long status = 0;
  int running = 0, pending = 0;
  if (post_now() >= t->until) return POST_TIMEOUT;
  if (curl_multi_perform(t->multi,&running) != CURLM_OK) return POST_OFFLINE;
  if (t->invalid) return POST_INVALID;
  if (running == 1) return post_now() >= t->until ? POST_TIMEOUT : POST_ACTIVE;
  message = curl_multi_info_read(t->multi,&pending);
  if (running || !message || pending || message->msg != CURLMSG_DONE ||
      message->easy_handle != t->easy) return POST_OFFLINE;
  if (message->data.result == CURLE_OPERATION_TIMEDOUT) return POST_TIMEOUT;
  if (message->data.result != CURLE_OK) {
    if (t->header_bytes || message->data.result == CURLE_PARTIAL_FILE ||
        message->data.result == CURLE_WEIRD_SERVER_REPLY) return POST_INVALID;
    return POST_OFFLINE;
  }
  if (!t->sent || !t->complete || !t->used || t->used != t->length ||
      curl_easy_getinfo(t->easy,CURLINFO_RESPONSE_CODE,&status) != CURLE_OK ||
      status != (long)t->code) return POST_INVALID;
  return POST_RECEIVED;
}

ServePostStatus serve_post_step(ServePost *p, int cancel) {
  ServeTransfer *t;
  ServePostStatus status;
  if (!p || !p->active) return POST_OFFLINE;
  t = p->active;
  status = cancel ? POST_CANCELED : advance_transfer(t);
  if (status == POST_ACTIVE) return status;
  if (!release_transfer(t)) status = POST_OFFLINE;
  if (status == POST_RECEIVED) {
    memcpy(p->body,t->body,t->used);
    p->body[t->used] = 0;
    p->received = t->used;
    p->code = t->code;
  }
  p->active = NULL;
  free(t);
  return status;
}
