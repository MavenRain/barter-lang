static int send_padding(Peer *p, int fd, size_t count) {
  char pad[2048];
  memset(pad,' ',sizeof pad);
  while (count) {
    size_t more = count > sizeof pad ? sizeof pad : count;
    if (!transmit(fd,pad,more,p->until)) return 0;
    count -= more;
  }
  return 1;
}

static int respond_http(Peer *p, int fd, const StubReply *reply, ReplyMode mode) {
  char header[512], redirect[120] = {0};
  size_t advertised = mode == TOO_LARGE ? 65537u : reply->size;
  size_t send_size;
  int n;
  const char *reason;
  switch (reply->code) {
    case 200: reason = "OK"; break;
    case 307: reason = "Temporary Redirect"; break;
    case 400: reason = "Bad Request"; break;
    case 503: reason = "Service Unavailable"; break;
    default: return 0;
  }
  if (!reply->size || advertised < reply->size || reply->size >= sizeof reply->bytes)
    return 0;
  send_size = reply->size - (mode == TRUNCATE);
  if (mode == REDIRECT) {
    /* If a tested service accidentally follows, the only destination
       is this controlled port. The pending connection fails quiet(). */
    n = snprintf(redirect,sizeof redirect,
                 "Location: http://127.0.0.1:%u/must-not-follow\r\n",p->port);
    if (n <= 0 || (size_t)n >= sizeof redirect) return 0;
  }
  n = snprintf(header,sizeof header,
    "HTTP/1.1 %u %s\r\nConnection: close\r\nContent-Type: %s\r\n"
    "Content-Length: %u\r\n%s",reply->code,reason,
    mode == WRONG_MEDIA ? "text/plain" : "application/json",
    (unsigned)advertised,redirect);
  if (n < 1 || (size_t)n >= sizeof header ||
      !transmit(fd,header,(size_t)n,p->until)) return 0;
  if (mode == OVERSIZE_HEADER) {
    if (!transmit(fd,"X-Limit: ",9,p->until) ||
        !send_padding(p,fd,32768) || !transmit(fd,"z\r\n",3,p->until)) return 0;
  }
  if (!transmit(fd,"\r\n",2,p->until)) return 0;
  if (mode == HOLD_BODY && (!report(p,STUB_HEADERS) || !proceed(p,fd))) return 0;
  if (!transmit(fd,reply->bytes,send_size,p->until) ||
      (mode == TOO_LARGE && !send_padding(p,fd,advertised-send_size))) return 0;
  ++p->active->totals.replies;
  return 1;
}
