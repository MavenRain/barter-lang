/* Private response callbacks. A complete transport reply still requires
   independent JSON, disposition, payer and network checks. */
static int folded(const char *s, size_t len, const char *lowercase) {
  if (len != strlen(lowercase)) return 0;
  for (size_t i = 0; i < len; ++i) {
    char c = s[i];
    if ('A' <= c && c <= 'Z') c = (char)(c + ('a'-'A'));
    if (c != lowercase[i]) return 0;
  }
  return 1;
}

static int space_byte(char c) {
  return c == ' ' || c == '\t';
}

static int json_media(const char *s, size_t n) {
  size_t i = 0;
  while (i < n && s[i] != ';' && !space_byte(s[i])) ++i;
  if (!folded(s,i,"application/json")) return 0;
  while (i < n && space_byte(s[i])) ++i;
  if (i == n) return 1;
  if (s[i++] != ';') return 0;
  while (i < n && space_byte(s[i])) ++i;
  return folded(s+i,n-i,"charset=utf-8") || folded(s+i,n-i,"charset=\"utf-8\"");
}

static int decimal_byte(char c) {
  return '0' <= c && c <= '9';
}

static int name_byte(char c) {
  return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') ||
         decimal_byte(c) || (c && strchr("!#$%&'*+-.^_`|~",c));
}

static int response_line(ServeTransfer *t, const char *s, size_t n) {
  size_t key = 0, start;
  if (t->complete || n < 2 || n > 32768-t->header_bytes ||
      s[n-2] != '\r' || s[n-1] != '\n') return 0;
  t->header_bytes += n;
  n -= 2;
  for (size_t i = 0; i < n; ++i)
    if (((unsigned char)s[i] < 32 && s[i] != '\t') || s[i] == 127) return 0;
  if (!t->code) {
    if (n < 13 || (memcmp(s,"HTTP/1.1 ",9) && memcmp(s,"HTTP/1.0 ",9)) ||
        !decimal_byte(s[9]) || !decimal_byte(s[10]) || !decimal_byte(s[11]) ||
        s[12] != ' ') return 0;
    t->code = (unsigned)(s[9]-'0')*100 + (unsigned)(s[10]-'0')*10 + (s[11]-'0');
    return t->code >= 200 && t->code < 600 && t->code/100 != 3;
  }
  if (!n) {
    t->complete = t->json && t->length;
    return t->complete;
  }
  while (key < n && name_byte(s[key])) ++key;
  if (!key || key == n || s[key] != ':') return 0;
  start = key+1;
  while (start < n && space_byte(s[start])) ++start;
  while (n > start && space_byte(s[n-1])) --n;
  if (folded(s,key,"content-type")) {
    if (t->json || !json_media(s+start,n-start)) return 0;
    t->json = 1;
  } else if (folded(s,key,"content-length")) {
    if (t->length || start == n) return 0;
    for (size_t i = start; i < n; ++i) {
      if (!decimal_byte(s[i])) return 0;
      t->length = t->length*10 + (unsigned)(s[i]-'0');
      if (t->length > sizeof t->body) return 0;
    }
    if (!t->length) return 0;
  } else if (folded(s,key,"content-encoding") || folded(s,key,"transfer-encoding") ||
             folded(s,key,"trailer") || folded(s,key,"upgrade")) return 0;
  return 1;
}

static size_t take_header(char *s, size_t size, size_t n, void *state) {
  ServeTransfer *t = state;
  if (size != 1 || t->invalid || !response_line(t,s,n)) {
    t->invalid = 1;
    return 0;
  }
  return n;
}

static size_t take_body(char *s, size_t size, size_t n, void *state) {
  ServeTransfer *t = state;
  if (size != 1 || t->invalid || !t->complete || n > t->length-t->used) {
    t->invalid = 1;
    return 0;
  }
  if (n) memcpy(t->body+t->used,s,n);
  t->used += n;
  return n;
}
