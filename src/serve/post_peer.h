/* The only HTTP destination is an independently assigned numeric test
   listener. For a validated HTTPS base libcurl resolves and verifies the
   configured DNS name. Check the selected port before connecting. */
static unsigned peer_port(const ServeConfig *c, const ServeTransportPolicy *policy) {
  const char *s = c->facilitator.bytes;
  size_t i = 8, n = c->facilitator.len;
  unsigned port = 0;
  if (policy->transport == SERVE_TEST_LOOPBACK) return policy->assigned_port;
  if (policy->transport != SERVE_HTTPS || n <= i || n > sizeof c->facilitator.bytes ||
      memcmp(s,"https://",i)) return 0;
  while (i < n && s[i] != ':' && s[i] != '/') ++i;
  if (i == n || s[i] == '/') return 443;
  for (++i; i < n && s[i] != '/'; ++i) {
    if (!decimal_byte(s[i])) return 0;
    port = port*10 + (unsigned)(s[i]-'0');
    if (port > 65535) return 0;
  }
  return port;
}

static int peer_address(const ServeTransfer *t, const struct curl_sockaddr *a) {
  if (a->socktype != SOCK_STREAM || (a->protocol && a->protocol != IPPROTO_TCP))
    return 0;
  if (a->family == AF_INET && a->addrlen == sizeof(struct sockaddr_in)) {
    struct sockaddr_in in;
    memcpy(&in,&a->addr,sizeof in);
    return in.sin_family == AF_INET && ntohs(in.sin_port) == t->port &&
           (!t->loopback || in.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
  }
  if (!t->loopback && a->family == AF_INET6 && a->addrlen == sizeof(struct sockaddr_in6)) {
    /* libcurl supplies storage for addrlen bytes starting at addr. */
    const struct sockaddr_in6 *in = (const struct sockaddr_in6 *)(const void *)&a->addr;
    return in->sin6_family == AF_INET6 && ntohs(in->sin6_port) == t->port;
  }
  return 0;
}

static curl_socket_t open_peer(void *state, curlsocktype purpose,
                                 struct curl_sockaddr *a) {
  ServeTransfer *t = state;
  int fd, one = 1;
  if (purpose != CURLSOCKTYPE_IPCXN || !a || t->sent ||
      (t->loopback ? t->opened >= 1 : t->opened >= 8) ||
      !peer_address(t,a) || post_now() >= t->until) return CURL_SOCKET_BAD;
  fd = socket(a->family,a->socktype,a->protocol);
  if (fd < 0) return CURL_SOCKET_BAD;
  if (fcntl(fd,F_SETFD,FD_CLOEXEC) < 0 ||
      setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof one)) {
    close(fd);
    return CURL_SOCKET_BAD;
  }
  ++t->opened;
  return fd;
}

static int before_request(void *state, char *remote, char *local, int port, int source) {
  ServeTransfer *t = state;
  if (!t->opened || t->sent || !remote || !local || source <= 0 ||
      port != (int)t->port || post_now() >= t->until ||
      (t->loopback && (strcmp(remote,"127.0.0.1") || strcmp(local,"127.0.0.1"))))
    return CURL_PREREQFUNC_ABORT;
  t->sent = 1;
  return CURL_PREREQFUNC_OK;
}
