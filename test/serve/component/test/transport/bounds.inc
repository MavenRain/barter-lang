static void around(size_t limit, size_t n, unsigned problem) {
  McpSpan message = {bytes,have};
  if (n > limit) refusal(message,problem);
  else {
    FrameRequest v = complete(message,FRAME_CHECK,FRAME_BODY);
    CHECK(equals(v.host,AUTHORITY));
    if (limit == PAYMENT) CHECK(v.payment.len == n);
    else CHECK(empty(v.payment));
    if (limit == BODY) CHECK(v.body.len == n && v.body.data[0] == '{' &&
                             v.body.data[n-1] == '}');
    else CHECK(equals(v.body,"{}"));
  }
}

static void boundary_values(void) {
  const char suffix[] = " HTTP/1.1\r\n";
  size_t n;
  for (n=LINE-1; n<=LINE+1; ++n) {
    reset("POST /");
    pad(n-have-strlen(suffix),'x');
    push(suffix);
    CHECK(have == n);
    push(HOST MEDIA LENGTH OK_BODY);
    refusal((McpSpan){bytes,have},n > LINE ? 414 : 404);
  }
  for (n=LINES-1; n<=LINES+1; ++n) {
    size_t i;
    reset(STANDARD);
    for (i=3; i<n; ++i) {
      char field[64];
      int k = snprintf(field,sizeof field,"X-Marker-%u: ascii\r\n",(unsigned)i);
      CHECK(k > 0 && (size_t)k < sizeof field);
      push(field);
    }
    push(OK_BODY);
    around(LINES,n,431);
  }
  for (n=HEADERS-1; n<=HEADERS+1; ++n) {
    reset(STANDARD "X-Pad: ");
    pad(n-have-4,'a');
    push("\r\n" OK_BODY);
    CHECK(have == n+2);
    around(HEADERS,n,431);
  }
  for (n=PAYMENT-1; n<=PAYMENT+1; ++n) {
    reset(STANDARD "PAYMENT-SIGNATURE: ");
    pad(n,'A');
    push("\r\n" OK_BODY);
    around(PAYMENT,n,431);
  }
  for (n=BODY-1; n<=BODY+1; ++n) {
    char field[64];
    int k = snprintf(field,sizeof field,"Content-Length: %u\r\n\r\n",(unsigned)n);
    CHECK(k > 0 && (size_t)k < sizeof field);
    reset(POST HOST MEDIA);
    push(field);
    /* Oversized requests must be rejected from the head alone. */
    if (n <= BODY) {
      push("{");
      pad(n-2,' ');
      push("}");
    }
    around(BODY,n,413);
  }
  CHECK(accepted == 16 && rejected == 74 && splits == 100 &&
        timed_out == 99 && cut_short == 99);
}
