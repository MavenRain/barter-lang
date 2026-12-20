static void limits(void) {
  static const unsigned statuses[] = {
    0,100,101,201,202,204,206,299,300,301,302,307,308,400,402,429,500,502,503,504
  };
  for (size_t i=0; i<N(statuses); ++i) {
    unsigned code = statuses[i];
    checked(code,VALID,sizeof VALID-1,VERIFY_UNAVAILABLE);
    checked(code,DENY,sizeof DENY-1,VERIFY_UNAVAILABLE);
    settled(code,SIMPLE,sizeof SIMPLE-1,SETTLE_UNRESOLVED,NULL);
    settled(code,DENIED,sizeof DENIED-1,SETTLE_UNRESOLVED,NULL);
    settled(code,PENDING,sizeof PENDING-1,SETTLE_UNRESOLVED,NULL);
  }
  /* Valid JSON up to and including the response cap, then one byte over. */
  memset(padded,' ',sizeof padded);
  memcpy(padded,VALID,sizeof VALID-1);
  checked(200,padded,BODY-1,VERIFY_PASSED);
  checked(200,padded,BODY,VERIFY_PASSED);
  checked(200,padded,BODY+1,VERIFY_UNAVAILABLE);
  checked(200,VALID,sizeof VALID,VERIFY_UNAVAILABLE);
  memcpy(padded,SIMPLE,sizeof SIMPLE-1);
  settled(200,padded,BODY-1,SETTLE_CONFIRMED,SIMPLE);
  settled(200,padded,BODY,SETTLE_CONFIRMED,SIMPLE);
  settled(200,padded,BODY+1,SETTLE_UNRESOLVED,NULL);
  settled(200,SIMPLE,sizeof SIMPLE,SETTLE_UNRESOLVED,NULL);
}
