/* Test-only observation of actual recv results. A matched prefix may
   span any number of calls. The writer waits at three explicit offsets.
   Legacy negotiation and session retirement have different prefixes. */
typedef struct {
  size_t at, content, count, size;
  int skip;
  char head[192];
} InputTrace;

static void trace_request(InputTrace *v, const char *bytes, size_t n) {
  static const char route[] = "POST /list-base";
  static const char lines[] = " HTTP/1.1\r\nHost: author.invalid\r\n"
    "Content-Type: application/json\r\nContent-Length: ";
  const size_t name = sizeof route-1, length = name+sizeof lines-1;
  size_t i = 0;
  while (!v->content && !v->skip && i < n) {
    char c = bytes[i++];
    if (v->at < name && c != route[v->at]) {
      v->skip = 1;
      return;
    }
    OBSERVE(c && v->at < sizeof v->head-1);
    v->head[v->at++] = c;
    if (v->at == name) SIGNAL_EVENT(WATCH_FRAGMENT,v->at);
    if (v->at > length+3 && !memcmp(v->head+v->at-3,"\r\n\r",3)) {
      const char *value = v->head+length;
      OBSERVE(!memcmp(v->head+name,lines,sizeof lines-1));
      if (!strcmp(value,"2\r\n\r")) v->size = 2;
      else if (!strcmp(value,"8388607\r\n\r")) v->size = 8388607;
      else if (!strcmp(value,"8388608\r\n\r")) v->size = 8388608;
      OBSERVE(v->size);
      SIGNAL_EVENT(WATCH_FRAGMENT,v->at);
    }
    if (v->size && c == '\n') {
      OBSERVE(!memcmp(v->head+v->at-4,"\r\n\r\n",4));
      v->content = v->at;
    }
  }
  if (v->skip || !v->content || i == n) return;
  OBSERVE(v->count <= v->size && n-i <= v->size-v->count);
  for (; i<n; ++i) {
    char wanted = !v->count ? '{' : v->count+1 == v->size ? '}' : ' ';
    OBSERVE(bytes[i] == wanted);
    if (++v->count == 1) SIGNAL_EVENT(WATCH_FRAGMENT,v->content+1);
  }
  if (v->count == v->size) SIGNAL_EVENT(WATCH_BODY,v->count);
}
