/* Accept one small HTTP/1.1 request for the assigned operation.
   Field names are case insensitive. Forbid extra fields, folded lines,
   repeated lengths and invisible or forwarded data at the peer. */
static int name_is(const char *actual, const char *name) {
  while (*name) {
    char c = *actual++;
    if (c >= 'A' && c <= 'Z') c = (char)(c-'A'+'a');
    if (c != *name++) return 0;
  }
  return !*actual;
}

static int expected_headers(Peer *p, unsigned char *buf, size_t h, size_t *length) {
  const char *request_line = p->command.step == DO_VERIFY ?
    "POST /verify HTTP/1.1" : "POST /settle HTTP/1.1";
  char host[40];
  size_t start = 0;
  unsigned mask = 0;
  int n = snprintf(host,sizeof host,"127.0.0.1:%u",p->port);
  if (n <= 0 || (size_t)n >= sizeof host) return 0;
  while (start < h-2) {
    size_t i = start;
    char *line = (char *)buf+start;
    while (i < h-2 && buf[i] != '\r') {
      if (buf[i] < 32 || buf[i] > 126) return 0;
      ++i;
    }
    if (i == start || i >= h-2 || buf[i+1] != '\n') return 0;
    buf[i] = 0;
    if (!start) {
      if (strcmp(line,request_line)) return 0;
    } else {
      unsigned field;
      char *value = strchr(line,':');
      if (!value || value[1] != ' ') return 0;
      *value = 0;
      value += 2;
      if (name_is(line,"host") && !strcmp(value,host)) field = 1;
      else if (name_is(line,"content-type") && !strcmp(value,"application/json")) field = 2;
      else if (name_is(line,"accept") && !strcmp(value,"application/json")) field = 4;
      else if (name_is(line,"connection") && !strcmp(value,"close")) field = 8;
      else if (name_is(line,"content-length")) {
        size_t size = 0;
        if (*value < '1' || *value > '9') return 0;
        while (*value) {
          unsigned byte = (unsigned char)*value++;
          if (byte < '0' || byte > '9' || size > (TEST_BODY-(byte-'0'))/10u) return 0;
          size = size*10+(byte-'0');
        }
        *length = size;
        field = 16;
      } else return 0;
      if (mask & field) return 0;
      mask |= field;
    }
    start = i+2;
  }
  return start == h-2 && mask == 31;
}

static int request(Peer *p, int fd, unsigned char *buf, const unsigned char **body,
                   size_t *size) {
  size_t used = 0, start = 0, header = 0, n = 0;
  uint64_t now = clock_ms(), until = p->until;
  if (now >= until) return -1;
  if (until-now > 5000) until = now+5000;
  for (;;) {
    size_t room = TEST_HEADER+TEST_BODY+1-used;
    ssize_t got;
    if (!room) return 0;
    if (!wait_for(fd,POLLIN,until)) return -1;
    got = read(fd,buf+used,room);
    if (got < 0 && again()) continue;
    if (got < 0) return -1;
    if (!got) return 0;
    if (!observe_input(buf+used,(size_t)got)) return -1;
    used += (size_t)got;
    if (!header) {
      while (start+4 <= used && start+4 <= TEST_HEADER) {
        if (!memcmp(buf+start,"\r\n\r\n",4)) { header = start+4; break; }
        ++start;
      }
      if (!header) {
        if (used >= TEST_HEADER) return 0;
        continue;
      }
      if (!expected_headers(p,buf,header,&n)) return 0;
    }
    if (used-header > n) return 0;
    if (used-header == n) {
      *body = buf+header;
      *size = n;
      return 1;
    }
  }
}
