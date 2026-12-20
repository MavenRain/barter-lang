static const char *entity(unsigned code, ReplyMode mode, size_t *size) {
  const char *line, *body_start, *field, *q;
  size_t declared = 0, prefix, count;
  line = code == 200 ? "HTTP/1.1 200 OK\r\n" :
         code == 400 ? "HTTP/1.1 400 Bad Request\r\n" :
         code == 307 ? "HTTP/1.1 307 Temporary Redirect\r\n" :
                       "HTTP/1.1 503 Service Unavailable\r\n";
  CHECK(!strncmp(received,line,strlen(line)));
  body_start = strstr(received,"\r\n\r\n");
  CHECK(body_start && strstr(received,"\r\nConnection: close\r\n"));
  body_start += 4;
  prefix = (size_t)(body_start-received);
  CHECK(prefix <= used);
  *size = used-prefix;
  if (mode == OVERSIZE_HEADER) CHECK(prefix > 32768 && prefix < 34000);
  else CHECK(prefix < 1024);
  CHECK(strstr(received,mode == WRONG_MEDIA ? "\r\nContent-Type: text/plain\r\n" :
                                             "\r\nContent-Type: application/json\r\n"));
  if (mode == REDIRECT) {
    char expected[128];
    int n = snprintf(expected,sizeof expected,
      "\r\nLocation: http://127.0.0.1:%u/must-not-follow\r\n",port);
    CHECK(n > 0 && (size_t)n < sizeof expected && strstr(received,expected));
  } else CHECK(!strstr(received,"\r\nLocation:"));
  field = strstr(received,"\r\nContent-Length: ");
  CHECK(field && field < body_start && !strstr(field+2,"\r\nContent-Length:"));
  q = field+strlen("\r\nContent-Length: ");
  count = 0;
  while (q < body_start && *q >= '0' && *q <= '9') {
    CHECK(++count <= 6);
    declared = declared*10+(size_t)(*q++-'0');
  }
  CHECK(count && !strncmp(q,"\r\n",2) && declared);
  CHECK(declared == *size+(mode == TRUNCATE ? 1u : 0u));
  if (mode == TOO_LARGE) CHECK(declared == 65537);
  else CHECK(declared < TEST_REPLY);
  return body_start;
}

static void expect_identity(const char *text, ReplyMode mode) {
  char payer[43], expected[80];
  unsigned char who[20];
  int n;
  memcpy(who,subject.payer,sizeof who);
  if (mode == WRONG_PAYER) who[19] ^= 1u;
  CHECK(fixture_address(who,20,payer,sizeof payer));
  n = snprintf(expected,sizeof expected,"\"payer\":\"%s\"",payer);
  CHECK(n > 0 && (size_t)n < sizeof expected && strstr(text,expected));
}

static void expect_receipt(const char *text) {
  const char *f = strstr(text,"\"transaction\":\"");
  unsigned i;
  CHECK(f);
  f += strlen("\"transaction\":\"");
  CHECK(strlen(f) >= 67 && !strncmp(f,"0x74",4) && f[66] == '"');
  for (i=2; i<66; ++i) CHECK(strchr("0123456789abcdef",f[i]));
}

static void check_reply(Step step, int approved) {
  size_t size;
  const char *text = entity(200,PLAIN,&size);
  CHECK(size > 2 && text[0] == '{' && text[size-1] == '}' &&
        !strstr(text,"source") && !strstr(text,"no-forward-sentinel"));
  if (step == DO_VERIFY) {
    CHECK(strstr(text,approved ? "\"isValid\":true" : "\"isValid\":false"));
    CHECK(!strstr(text,"\"transaction\"") && !strstr(text,"\"success\""));
    if (approved) CHECK(!strstr(text,"\"invalidReason\""));
    else CHECK(strstr(text,"\"invalidReason\":"));
  } else {
    CHECK(strstr(text,"\"network\":\"eip155:84532\""));
    if (approved) {
      char amount[42];
      int n = snprintf(amount,sizeof amount,"\"amount\":\"%u\"",subject.cents*10000u);
      CHECK(n > 0 && (size_t)n < sizeof amount && strstr(text,amount));
      CHECK(strstr(text,"\"success\":true") && !strstr(text,"\"errorReason\""));
      expect_receipt(text);
    } else CHECK(strstr(text,"\"success\":false") &&
                 strstr(text,"\"transaction\":\"\"") && strstr(text,"\"errorReason\":"));
  }
  if (approved) expect_identity(text,PLAIN);
}

static void check_fault(Step step, ReplyMode mode) {
  size_t len;
  unsigned status = mode == MISLEADING_STATUS ? 503u : mode == REDIRECT ? 307u : 200u;
  const char *text;
  unsigned decided = mode != DISCONNECT_BEFORE;
  unsigned yes = decided && mode != REJECT && mode != UPSTREAM_SECRET;
  int verify = step == DO_VERIFY;
  ++faults;
  CHECK(!totals.invalid && !totals.different && !totals.framing_errors &&
        totals.consumed == (verify ? 0u : yes) &&
        totals.verifies == (verify ? decided : 0u) &&
        totals.submissions == (verify ? 0u : decided) &&
        totals.accepted == yes && totals.denied == decided-yes);
  if (mode == DROP || mode == DISCONNECT_BEFORE) {
    CHECK(!used && totals.dropped == 1 && !totals.replies);
    return;
  }
  CHECK(!totals.dropped && totals.replies == 1);
  text = entity(status,mode,&len);
  CHECK(len);
  if (mode == TOO_LARGE) {
    CHECK(text[0] == '{' && text[len-1] == ' ');
    return;
  }
  if (mode == BAD_JSON) { CHECK(len == 1 && *text == '{'); return; }
  if (mode == TRUNCATE) { CHECK(*text == '{' && text[len-1] != '}'); return; }
  if (mode == PENDING) {
    CHECK(!verify && strstr(text,"\"success\":false") &&
          strstr(text,"\"errorReason\":\"settlement_pending\""));
    expect_receipt(text);
    return;
  }
  if (!yes) {
    check_reply(step,0);
    CHECK((mode == UPSTREAM_SECRET) == (strstr(text,"upstream-private-sentinel") != NULL));
    return;
  }
  CHECK(strstr(text,verify ? "\"isValid\":true" : "\"success\":true"));
  expect_identity(text,mode);
  if (!verify) {
    char amount[48];
    int n = snprintf(amount,sizeof amount,"\"amount\":\"%u\"",
                     subject.cents*10000u+(mode == WRONG_AMOUNT));
    CHECK(n > 0 && (size_t)n < sizeof amount && strstr(text,amount));
    CHECK(strstr(text,mode == WRONG_NETWORK ? "\"network\":\"eip155:99999999\"" :
                                              "\"network\":\"eip155:84532\""));
    if (mode == MISSING_TRANSACTION) CHECK(strstr(text,"\"transaction\":\"\""));
    else expect_receipt(text);
  }
  if (mode == REPEATED_MEMBER)
    CHECK(strstr(text,verify ? "\"isValid\":true,\"isValid\":true" :
                                "\"success\":true,\"success\":true"));
  if (mode == CONTRADICT)
    CHECK(strstr(text,verify ? "\"invalidReason\":" : "\"errorReason\":"));
  if (mode == TRAILING_JSON) CHECK(len >= 3 && !strcmp(text+len-3,"}{}"));
  if (mode == HOLD_REQUEST || mode == HOLD_BODY) check_reply(step,1);
}

static void bad_frames(void) {
  unsigned i;
  issue(EXAMPLE_LIST,VIA_DIRECT);
  for (i=5; i<=14; ++i) {
    size_t n;
    const char *text;
    exchange(DO_VERIFY,PLAIN,i);
    text = entity(400,PLAIN,&n);
    CHECK(n == 2 && !strcmp(text,"{}") && totals.framing_errors == i-4 &&
          !totals.verifies && !totals.submissions && !totals.consumed);
    ++damaged;
  }
}

static void surplus_byte(void) {
  size_t n;
  const char *text;
  issue(EXAMPLE_LIST,VIA_MCP);
  exchange(DO_SETTLE,HOLD_REQUEST,15);
  text = entity(400,PLAIN,&n);
  CHECK(n == 2 && !strcmp(text,"{}") && totals.framing_errors == 1 &&
        !totals.submissions && !totals.consumed && !totals.verifies);
  ++damaged;
  /* The valid control sends the same request and waits for its response
     without sending FIN. Requiring EOF would block this ordinary POST. */
  exchange(DO_SETTLE,PLAIN,16);
  check_reply(DO_SETTLE,1);
  CHECK(totals.framing_errors == 1 && totals.submissions == 1 && totals.consumed == 1);
}
