/* Ordinary profile only. The production registry and payment codec are
   absent from the test link. Require one copy of each independent field. */
static void replace_once(PaymentText *text, const char *prev, const char *next) {
  char *at = strstr(text->data,prev);
  size_t a = strlen(prev), b = strlen(next);
  REQUIRE(at && !strstr(at+a,prev) && text->len >= a &&
          text->len-a+b < sizeof text->data);
  memmove(at+b,at+a,strlen(at+a)+1);
  memcpy(at,next,b);
  text->len = text->len-a+b;
  REQUIRE(strlen(text->data) == text->len);
}

void want_base_offer(Hop via, const Ticket *ticket) {
  PaymentText other, base;
  REQUIRE(fixture_offer(ticket,&other));
  base = other;
  replace_once(&base,"\"network\":\"eip155:84532\"","\"network\":\"eip155:8453\"");
  replace_once(&base,"0x036CbD53842c5426634e7929541eC2318f3dCF7e",
                     "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
  replace_once(&base,"\"name\":\"USDC\"","\"name\":\"USD Coin\"");
  if (via == DIRECT) {
    REQUIRE(head_matches("402 Payment Required",base.data,NULL,NULL,NULL));
    same_body(base.data);
    REQUIRE(!head_matches("402 Payment Required",other.data,NULL,NULL,NULL));
  } else {
    REQUIRE(head_matches("200 OK",NULL,NULL,NULL,NULL));
    REQUIRE(result_matches(via,base.data,1,NULL) &&
            !result_matches(via,other.data,1,NULL) &&
            !result_matches(via,base.data,0,NULL));
  }
  record_line(JOURNAL_GATE,"ordinary-base-offer");
}
