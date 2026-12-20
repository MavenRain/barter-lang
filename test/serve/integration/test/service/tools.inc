static void signature_field(char *field, size_t cap, const PaymentText *payment) {
  static const char alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  static const char prefix[] = "PAYMENT-SIGNATURE: ";
  size_t pos = sizeof prefix-1;
  const unsigned char *input = (const unsigned char *)payment->data;
  size_t n = payment->len;
  REQUIRE(n && n < sizeof payment->data && strlen(payment->data) == n);
  REQUIRE(4*((n+2)/3) <= 16384 && pos+4*((n+2)/3)+3 <= cap);
  memcpy(field,prefix,pos);
  for (size_t i = 0; i < n; i += 3) {
    unsigned group = (unsigned)input[i]<<16;
    if (n-i > 1) group |= (unsigned)input[i+1]<<8;
    if (n-i > 2) group |= input[i+2];
    field[pos++] = alphabet[group>>18];
    field[pos++] = alphabet[(group>>12)&63];
    field[pos++] = n-i > 1 ? alphabet[(group>>6)&63] : '=';
    field[pos++] = n-i > 2 ? alphabet[group&63] : '=';
  }
  memcpy(field+pos,"\r\n",3);
}

int call_tool(const Access *a, Hop via, const char *name, const char *arguments,
              const PaymentText *payment) {
  char fields[17000] = {0}, body[40000];
  int n;
  if (via == DIRECT) {
    if (payment) signature_field(fields,sizeof fields,payment);
    return start(a,name,fields,arguments);
  }
  if (via == MODERN) {
    n = snprintf(fields,sizeof fields,CURRENT_MARK "%s\r\n",name);
    REQUIRE(n > 0 && (size_t)n < sizeof fields);
  } else {
    REQUIRE(via == LEGACY);
    legacy_header(a,fields,sizeof fields);
  }
  n = snprintf(body,sizeof body,PREFIX "%s,\"method\":\"tools/call\","
               "\"params\":{\"_meta\":{%s%s%s%s},\"name\":\"%s\",\"arguments\":%s}}",
               via == MODERN ? "\"a\\u0000\\\"\\\\\"" : "-0",
               via == MODERN ? MODERN_META : "",
               payment && via == MODERN ? "," : "",
               payment ? "\"x402/payment\":" : "",payment ? payment->data : "",
               name,arguments);
  REQUIRE(n > 0 && (size_t)n < sizeof body);
  return start(a,"mcp",fields,body);
}

void want_offer(Hop via, const Ticket *ticket) {
  PaymentText expected;
  REQUIRE(fixture_offer(ticket,&expected));
  if (via == DIRECT) {
    char *encoded;
    REQUIRE(head_matches("402 Payment Required",expected.data,NULL,NULL,NULL));
    same_body(expected.data);
    encoded = strstr(response.head,"PAYMENT-REQUIRED: ");
    REQUIRE(encoded);
    encoded += sizeof "PAYMENT-REQUIRED: "-1;
    *encoded ^= 1;
    REQUIRE(!head_matches("402 Payment Required",expected.data,NULL,NULL,NULL));
    *encoded ^= 1;
    REQUIRE(head_matches("402 Payment Required",expected.data,NULL,NULL,NULL));
  } else {
    REQUIRE(head_matches("200 OK",NULL,NULL,NULL,NULL));
    REQUIRE(result_matches(via,expected.data,1,NULL));
    REQUIRE(!result_matches(via,expected.data,0,NULL));
    REQUIRE(!result_matches(via == MODERN ? LEGACY : MODERN,expected.data,1,NULL));
    expected.data[1] ^= 1;
    REQUIRE(!result_matches(via,expected.data,1,NULL));
  }
  record_line(JOURNAL_GATE,"offer-control");
}

void want_decline(Hop via, const Ticket *ticket, const char *receipt) {
  static const char prefix[] = "{\"x402Version\":2,";
  PaymentText plain;
  char offer[TEST_BODY+1];
  int n;
  REQUIRE(fixture_offer(ticket,&plain) && !strncmp(plain.data,prefix,sizeof prefix-1));
  n = snprintf(offer,sizeof offer,"%s\"error\":\"%s failed\",%s",prefix,
               receipt ? "Settlement" : "Verification",plain.data+sizeof prefix-1);
  REQUIRE(n > 0 && (size_t)n < sizeof offer);
  if (via == DIRECT) {
    REQUIRE(head_matches("402 Payment Required",offer,receipt,NULL,NULL));
    REQUIRE(!head_matches("402 Payment Required",plain.data,receipt,NULL,NULL));
    same_body(offer);
  } else {
    REQUIRE(head_matches("200 OK",NULL,NULL,NULL,NULL));
    REQUIRE(result_matches(via,offer,1,receipt) && !result_matches(via,plain.data,1,receipt));
    REQUIRE(!result_matches(via,offer,0,receipt));
    if (receipt) REQUIRE(!result_matches(via,offer,1,NULL));
  }
  record_line(JOURNAL_GATE,"decline-control");
}

void want_error(Hop via, const char *status, const char *object, const char *proof) {
  if (via == DIRECT) {
    REQUIRE(head_matches(status,NULL,proof,NULL,NULL));
    same_body(object);
  } else {
    REQUIRE(head_matches("200 OK",NULL,NULL,NULL,NULL));
    REQUIRE(result_matches(via,object,1,proof));
    REQUIRE(!result_matches(via,object,0,proof));
  }
}

void want_bad_price(Hop via) {
  want_error(via,"502 Bad Gateway",
             "{\"error\":{\"kind\":\"upstream_unavailable\","
             "\"message\":\"Upstream response unusable\"}}",NULL);
}

void want_object(Hop via, const PaidExpected *expected, const char *proof) {
  int error = expected->outcome != ANSWER;
  REQUIRE((expected->outcome == FREE_MISS) == (proof == NULL));
  REQUIRE(head_matches("200 OK",NULL,via == DIRECT ? proof : NULL,NULL,NULL));
  REQUIRE(expected->object_size == strlen(expected->object));
  REQUIRE(result_matches(via,expected->object,error,proof));
  REQUIRE(!result_matches(via,expected->object,!error,proof));
  if (proof && via != DIRECT) REQUIRE(!result_matches(via,expected->object,error,NULL));
  record_line(JOURNAL_GATE,"object-control");
}
