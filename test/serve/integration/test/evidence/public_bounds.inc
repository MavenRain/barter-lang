static Verdict decided(PublicRead *x, Hop h) {
  READ(public_price(&x->r,first_terms));
  READ(watched_price(&x->r,first_terms));
  READ(quote_reply(x,h,0));
  READ(delivered(&x->r));
  READ(three_rows(x,carriers[h],"challenge"));
  return GOOD;
}

static Verdict refused_frame(PublicRead *x, unsigned code, const char *allow) {
  READ(empty_reply(&x->r,code,allow));
  READ(delivered(&x->r));
  READ(three_rows(x,"unknown","malformed"));
  return no_activity(x);
}

static Verdict bound_head(Span f, unsigned i) {
  size_t first = offset_of(f,"\r\n",2), end = offset_of(f,"\r\n\r\n",4);
  NEED(first<f.n && end<f.n && begins(f,"POST /") && has(f,"Host: author.invalid\r\n"),REQUEST);
  if (i<3) {
    NEED(first+2==2047+i && begins(f,"POST /x"),REQUEST);
  } else if (i<6) {
    unsigned n = 0;
    for (size_t k=0;k<end;++k)
      if (f.p[k]=='\r' && f.p[k+1]=='\n') ++n;
    NEED(n==60+i && has(f,"\r\nX-Field-3: 1\r\n"),REQUEST);
  } else if (i<9) {
    NEED(end+4==32761+i && f.n==end+6 && has(f,"X-Size: YYY"),REQUEST);
  } else if (i<12) {
    const char *name = "PAYMENT-SIGNATURE: ";
    size_t at = offset_of(f,name,strlen(name));
    NEED(begins(f,"POST /unused ") && at<f.n && at+strlen(name)+16374+i==end,REQUEST);
  } else NEED(has(f,"Content-Length: 8388609\r\n") && end+4==f.n,REQUEST);
  return GOOD;
}

static Verdict mixed_head(Span f, unsigned i) {
  static const char *const fragments[] = {
    "Content-Length: 3\r\n","payment-signature: e30=","PAYMENT-REQUIRED: e30=",
    "Payment-Response: e30=","X-Payment: e30=","x-payment-response: e30=",
    "MCP-Protocol-Version: 2026-07-28","Mcp-Method: tools/call",
    "MCP-Session-Id: session","MCP-Name: list-base","X Bad: word",
    "X-Good: first\r\n more","X-Byte: \001","X-Byte: \177","X-Byte: \200"
  };
  NEED(begins(f,i==16 ? "POST /mcp " : "POST /list-base "),REQUEST);
  if (i<15) NEED(has(f,fragments[i]),REQUEST);
  if (i==15) NEED(offset_of(f,"X-Byte: \0",9)<f.n,REQUEST);
  if (i==16) NEED(has(f,"PAYMENT-SIGNATURE: e30="),REQUEST);
  if (i==17) {
    const char *name = "PAYMENT-SIGNATURE: ";
    size_t at = offset_of(f,name,strlen(name));
    NEED(at<f.n && at+strlen(name)+16385+6==f.n,REQUEST);
  }
  if (i==18) NEED(!has(f,"PAYMENT") && !has(f,"X-") && !memchr(f.p,0,f.n),REQUEST);
  return GOOD;
}

static Verdict header_series(PublicRead *x) {
  static const unsigned statuses[] = {404,404,414,402,402,431,402,402,431,404,404,431,413};
  int mixed = x->which==MIXED_FIELDS;
  for (unsigned i=0;i<(mixed ? 19u : 13u);++i) {
    Span f;
    unsigned code = mixed ? (i==18 ? 402u : i==17 ? 431u : 400u) : statuses[i];
    READ(take(&x->r,JOURNAL_REQUEST,&f));
    READ(mixed ? mixed_head(f,i) : bound_head(f,i));
    if (code==402) {
      READ(decided(x,DIRECT));
      READ(no_activity(x));
    } else READ(refused_frame(x,code,NULL));
  }
  return no_activity(x);
}

static Verdict body_series(PublicRead *x) {
  static const unsigned lengths[] = {2,8388607,8388608};
  Reader *r = &x->r;
  for (unsigned i=0;i<3;++i) {
    Span f;
    uint32_t used = 0;
    char tail[192];
    int n = snprintf(tail,sizeof tail," HTTP/1.1\r\nHost: author.invalid\r\n"
                     "Content-Type: application/json\r\nContent-Length: %u\r\n\r",lengths[i]);
    NEED(n>0 && (size_t)n<sizeof tail,REQUEST);
    for (unsigned j=0;j<3;++j) {
      READ(take(r,JOURNAL_REQUEST,&f));
      NEED(literal(f,!j ? "POST /list-base" : j==1 ? tail : "\n{"),REQUEST);
      used += (uint32_t)f.n;
      READ(step(r,WATCH_FRAGMENT,used));
      READ(gate(r,"before-release-silent"));
      READ(no_activity(x));
    }
    if (i) {
      READ(take(r,JOURNAL_REPEAT,&f));
      NEED(f.n==8 && read_be(f.p)==32 && read_be(f.p+4)==lengths[i]-2,REQUEST);
      if (i==1) x->special = f.p+7;
      READ(gate(r,"padding-written"));
    }
    READ(take(r,JOURNAL_REQUEST,&f));
    NEED(literal(f,"}"),REQUEST);
    READ(step(r,WATCH_BODY,lengths[i]));
    READ(decided(x,DIRECT));
    READ(no_activity(x));
  }
  return no_activity(x);
}
