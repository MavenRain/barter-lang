#define _DARWIN_C_SOURCE
#include "serve/entry.h"
#include "serve/service.h"
#include "serve/remote_options.h"
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int serve_bound(const ServeConfig *cfg, const ServeTransportPolicy *policy,
                       CountLog *book) {
  struct sockaddr_in addr;
  int flags, result = 1;
  int fd = socket(AF_INET,SOCK_STREAM,0);
  if (fd < 0) return 1;
  memset(&addr,0,sizeof addr);
  addr.sin_len = sizeof addr;
  addr.sin_family = AF_INET;
  addr.sin_port = htons(cfg->listen.port);
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  flags = fcntl(fd,F_GETFL);
  if (flags >= 0 && !fcntl(fd,F_SETFL,flags|O_NONBLOCK) &&
      !fcntl(fd,F_SETFD,FD_CLOEXEC) &&
      !bind(fd,(const struct sockaddr *)&addr,sizeof addr) && !listen(fd,8))
    result = serve_loop(fd,cfg,policy,book);
  if (close(fd)) return 1;
  return result;
}

int serve_service(const ServeConfig *cfg, const ServeTransportPolicy *policy) {
  CountLog book;
  int result = 1;
  if (cfg && policy && cfg->listen.port && cfg->price.port &&
      cfg->listen.port != cfg->price.port && cfg->counts.len &&
      cfg->counts.len <= sizeof cfg->counts.bytes &&
      curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK) {
    McpSpan path = {cfg->counts.bytes,cfg->counts.len};
    if (serve_remote_capable(cfg,policy) && serve_count_open(&book,path)) {
      result = serve_bound(cfg,policy,&book);
      serve_count_close(&book);
    }
    curl_global_cleanup();
  }
  if (result) {
    fputs("langc serve unavailable\n",stderr);
    return 1;
  }
  return 0;
}

int serve_start(const ServeConfig *cfg) {
  const ServeTransportPolicy https = {SERVE_HTTPS,0};
  return serve_service(cfg,&https);
}
