static size_t make_reply(const Trial *t, size_t *header) {
  char place[96] = {0}, size[96];
  const char *media = "Content-Type: application/json\r\n";
  const char *extra = "";
  const char *code = t->how == STATUS_FALSE ? "503 Service Unavailable" : "200 OK";
  size_t body = t->how == BODY_BYTES ? t->size : sizeof answer-1;
  size_t length;
  int n;
  *header = 0;
  if (t->how == CLOSE_EARLY || t->how == STALLED || t->how == ABORTED) return 0;
  if (t->how == REDIRECT) {
    code = "307 Temporary Redirect";
    n = snprintf(place,sizeof place,"Location: http://127.0.0.1:%u/trap\r\n",(unsigned)trap);
    CHECK(n > 0 && (size_t)n < sizeof place);
  }
  if (t->how == BAD_MEDIA) media = "Content-Type: text/plain\r\n";
  if (t->how == NO_MEDIA) media = "";
  if (t->how == TYPE_CASE) media = "cOnTeNT-TyPe: Application/JSON; charset=utf-8\r\n";
  if (t->how == TWO_MEDIA) extra = media;
  if (t->how == COMPRESSED) extra = "Content-Encoding: gzip\r\n";
  if (t->how == NO_BODY) body = 0;
  n = snprintf(size,sizeof size,"Content-Length: %zu\r\n",body);
  CHECK(n > 0 && (size_t)n < sizeof size);
  if (t->how == TWO_LENGTHS) extra = size;
  if (t->how == BAD_LENGTH) strcpy(size,"Content-Length: no\r\n");
  n = snprintf(reply,sizeof reply,"HTTP/1.1 %s\r\nConnection: close\r\n%s%s%s%s",
               code,media,size,extra,place);
  CHECK(n > 0 && (size_t)n+2 < sizeof reply);
  length = (size_t)n;
  if (t->how == HEADER_BYTES) {
    /* Four moderate fields, below the individual SDK field limit. */
    for (unsigned i = 0; i < 4; ++i) {
      size_t left = (t->size-length-2)/(4-i);
      CHECK(left >= 10 && left <= 8192 && length+left+2 < sizeof reply);
      memcpy(reply+length,"X-Pad: ",7);
      memset(reply+length+7,'a',left-9);
      memcpy(reply+length+left-2,"\r\n",2);
      length += left;
    }
    CHECK(length+2 == t->size);
  }
  memcpy(reply+length,"\r\n",2);
  *header = length+2;
  CHECK(*header+body <= sizeof reply);
  if (body) {
    memcpy(reply+*header,answer,sizeof answer-1);
    memset(reply+*header+sizeof answer-1,' ',body-(sizeof answer-1));
  }
  return *header+body-(t->how == TRUNCATED);
}
