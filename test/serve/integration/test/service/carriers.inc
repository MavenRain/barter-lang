/* Each field fault starts with the full otherwise valid payment. For
   padding cases append JSON whitespace until there is one final byte
   to encode. A nonzero pad bit changes no decoded JSON bytes. */
int changed_header(const Access *a, const PaymentText *source, unsigned trial) {
  static const char prefix[] = "PAYMENT-SIGNATURE: ";
  static const char code[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  PaymentText value = *source;
  char fields[17000], *raw;
  size_t n;
  while (value.len%3 != 1) {
    REQUIRE(value.len+1 < sizeof value.data);
    value.data[value.len++] = ' ';
    value.data[value.len] = 0;
  }
  signature_field(fields,sizeof fields,&value);
  REQUIRE(!strncmp(fields,prefix,sizeof prefix-1));
  raw = fields+sizeof prefix-1;
  n = strlen(raw)-2;
  REQUIRE(n > 40 && n%4 == 0 && !strcmp(raw+n-2,"==\r\n"));
  switch (trial) {
    case 0: raw[10] = '%'; break;
    case 1: raw[15] = '\t'; break;
    case 2: raw[16] = '='; break;
    case 3: memcpy(raw+n-1,"\r\n",3); break;
    case 4: {
      const char *p = strchr(code,raw[n-3]);
      REQUIRE(p && p-code < 63 && (p-code)%16 == 0);
      raw[n-3] = p[1];
      break;
    }
    default: REQUIRE(0);
  }
  return start(a,"list-base",fields,"{}");
}

int mixed_payment(const Access *a, Hop via, const PaymentText *p) {
  char fields[17500], body[40000];
  int n;
  signature_field(fields,sizeof fields,p);
  if (via == DIRECT) {
    n = snprintf(body,sizeof body,"{\"_meta\":{\"x402/payment\":%s}}",p->data);
    REQUIRE(n > 0 && (size_t)n < sizeof body);
    return start(a,"list-base",fields,body);
  }
  if (via == MODERN) {
    REQUIRE(strlen(fields)+sizeof(CURRENT_MARK "list-base\r\n") <= sizeof fields);
    memcpy(fields+strlen(fields),CURRENT_MARK "list-base\r\n",
           sizeof(CURRENT_MARK "list-base\r\n"));
  } else {
    size_t nfields = strlen(fields);
    REQUIRE(via == LEGACY);
    legacy_header(a,fields+nfields,sizeof fields-nfields);
  }
  n = snprintf(body,sizeof body,PREFIX "0,\"method\":\"tools/call\","
    "\"params\":{\"_meta\":{%s\"x402/payment\":%s},\"name\":\"list-base\","
    "\"arguments\":{}}}",via == MODERN ? MODERN_META "," : "",p->data);
  REQUIRE(n > 0 && (size_t)n < sizeof body);
  return start(a,"mcp",fields,body);
}
