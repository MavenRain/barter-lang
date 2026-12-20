/* Byte oracle for the exact client profile. Parse both the object
   and the decoded MCP text separately, bounded by the frame. */
typedef struct {
  const char *p;
  size_t n;
} Reader;

static int take(Reader *r, const char *s) {
  size_t n = strlen(s);
  if (n>r->n || memcmp(r->p,s,n)) return 0;
  r->p += n;
  r->n -= n;
  return 1;
}

static int string_value(Reader *r, char *out, size_t capacity, size_t *size) {
  size_t n = 0;
  if (!take(r,"\"")) return 0;
  while (r->n) {
    unsigned char ch = (unsigned char)*r->p++;
    --r->n;
    if (ch == '"') {
      if (size) *size = n;
      return 1;
    }
    if (ch<32) return 0;
    if (ch == '\\') {
      if (take(r,"n")) ch = '\n';
      else if (take(r,"t")) ch = '\t';
      else if (take(r,"r")) ch = '\r';
      else if (take(r,"b")) ch = '\b';
      else if (take(r,"f")) ch = '\f';
      else if (take(r,"\"")) ch = '"';
      else if (take(r,"\\")) ch = '\\';
      else if (take(r,"/")) ch = '/';
      else if (take(r,"u0000")) ch = 0;
      else return 0;
    }
    if (out) {
      if (n>=capacity) return 0;
      out[n] = (char)ch;
    }
    ++n;
  }
  return 0;
}

static int value(Reader *r, unsigned depth) {
  int object;
  if (!r->n || depth>32) return 0;
  if (*r->p == '"') return string_value(r,NULL,0,NULL);
  if (take(r,"null") || take(r,"false") || take(r,"true")) return 1;
  if (*r->p>='0' && *r->p<='9') {
    if (take(r,"0")) return 1;
    do { ++r->p; --r->n; } while (r->n && *r->p>='0' && *r->p<='9');
    return 1;
  }
  object = take(r,"{");
  if (!object && !take(r,"[")) return 0;
  if (take(r,object ? "}" : "]")) return 1;
  do {
    if (object && (!string_value(r,NULL,0,NULL) || !take(r,":"))) return 0;
    if (!value(r,depth+1)) return 0;
  } while (take(r,","));
  return take(r,object ? "}" : "]");
}

static int b64(Reader *r, const char *raw, size_t n) {
  static const char code[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t used = 0;
  unsigned bits = 0, pending_bits = 0;
  for (size_t i=0; i<4*((n+2)/3); ++i) {
    const char *p;
    if (!r->n) return 0;
    if (used == n) {
      if (!take(r,"=")) return 0;
      continue;
    }
    p = strchr(code,*r->p);
    if (!p || p-code>=64) return 0;
    ++r->p;
    --r->n;
    bits = (bits<<6) | (unsigned)(p-code);
    pending_bits += 6;
    if (pending_bits>=8) {
      pending_bits -= 8;
      if (((bits>>pending_bits)&255) != (unsigned char)raw[used++]) return 0;
      bits &= (1u<<pending_bits)-1;
    }
  }
  return used == n && !bits && take(r,"\r\n");
}

static int head_matches(const char *status, const char *required, const char *proof,
                        const char *session, const char *allow) {
  char line[64];
  Reader r;
  if (!response.length || response.length>sizeof response.head) return 0;
  r = (Reader){response.head,response.length};
  if (!take(&r,"HTTP/1.1 ") || !take(&r,status) ||
      !take(&r,"\r\nConnection: close\r\nCache-Control: no-store\r\n")) return 0;
  if (response.body.len && !take(&r,"Content-Type: application/json\r\n")) return 0;
  if (strncmp(status,"204 ",4)) {
    int n = snprintf(line,sizeof line,"Content-Length: %zu\r\n",response.body.len);
    if (n<=0 || (size_t)n>=sizeof line || !take(&r,line)) return 0;
  }
  if (allow && (!take(&r,"Allow: ") || !take(&r,allow) || !take(&r,"\r\n"))) return 0;
  if (session && (!take(&r,"MCP-Session-Id: ") || !take(&r,session) || !take(&r,"\r\n"))) return 0;
  if (required && (!take(&r,"PAYMENT-REQUIRED: ") || !b64(&r,required,strlen(required)))) return 0;
  if (proof && (!take(&r,"PAYMENT-RESPONSE: ") || !b64(&r,proof,strlen(proof)))) return 0;
  return take(&r,"\r\n") && !r.n;
}

static int result_matches(CountTransport via, const char *object, int error, const char *proof) {
  Reader r = {response.body.data,response.body.len};
  const char *start;
  size_t len;
  int current = via == COUNT_MODERN;
  if (!r.p || !r.n || r.n>sizeof bytes) return 0;
  if (via != COUNT_DIRECT) {
    if (!take(&r,"{\"jsonrpc\":\"2.0\",\"id\":") ||
        !take(&r,current ? "\"a\\u0000\\\"\\\\\"" : "-0") || !take(&r,",\"result\":{")) return 0;
    if (current && !take(&r,"\"resultType\":\"complete\",")) return 0;
  } else if (!take(&r,"{")) return 0;
  if (!take(&r,error ? "\"isError\":true" : "\"isError\":false") ||
      !take(&r,",\"structuredContent\":")) return 0;
  start = r.p;
  if (!value(&r,0)) return 0;
  len = (size_t)(r.p-start);
  if (len != strlen(object) || memcmp(start,object,len)) return 0;
  if (via != COUNT_DIRECT) {
    char second[32768];
    size_t n;
    Reader copy;
    if (!take(&r,",\"content\":[{\"type\":\"text\",\"text\":") ||
        !string_value(&r,second,sizeof second,&n) ||
        !take(&r,"}]") || n != len || memcmp(start,second,n)) return 0;
    copy = (Reader){second,n};
    if (!value(&copy,0) || copy.n) return 0;
    if (current || proof) {
      if (!take(&r,",\"_meta\":{")) return 0;
      if (current && !take(&r,"\"io.modelcontextprotocol/serverInfo\":"
                           "{\"name\":\"barter-lang\",\"version\":\"0.1.0\"}")) return 0;
      if (current && proof && !take(&r,",")) return 0;
      if (proof && (!take(&r,"\"x402/payment-response\":") || !take(&r,proof))) return 0;
      if (!take(&r,"}")) return 0;
    }
    if (!take(&r,"}")) return 0;
  }
  return take(&r,"}") && !r.n;
}
