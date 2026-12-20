static void capacity(void) {
  memset(&book,0,sizeof book);
  for (unsigned i=0; i<512; ++i) {
    ServePermit p = request(identity(i),start,RES_GRANTED);
    issued[i] = p;
    if (i) send_once(p,start);
    if (i > 1) settle(p,i%2 ? RES_DECLINED : RES_ACCEPTED);
  }
  CHECK(in_state(RES_WORK) == 1 && in_state(RES_SENT) == 1 &&
        in_state(RES_ACCEPTED) == 255 && in_state(RES_DECLINED) == 255);
  request(identity(512),start,RES_FULL);
  for (unsigned i=0; i<512; ++i) {
    request(identity(i),start,RES_DUPLICATE);
    ServeReserveState state = i == 0 ? RES_WORK : i == 1 ? RES_SENT :
                              i%2 ? RES_DECLINED : RES_ACCEPTED;
    intact(issued[i],state);
  }
  ServeIdentity extra = identity(512);
  extra.after = 1040;
  extra.before = 1100;
  /* Both clocks must reach expiry. Elapsed time alone is insufficient. */
  request(extra,AT(1049,55000),RES_FULL);
  ServePermit p = request(extra,AT(1050,55001),RES_GRANTED);
  CHECK(p.index != issued[0].index && p.index != issued[1].index);
  intact(issued[0],RES_WORK);
  intact(issued[1],RES_SENT);
  for (unsigned i=2; i<512; ++i) {
    CHECK(!serve_submit_once(&book,issued[i],AT(1050,55001)));
    CHECK(!serve_abandon(&book,issued[i]));
    CHECK(!serve_resolve(&book,issued[i],RES_UNKNOWN) && !book.blocked);
  }
  CHECK(!serve_submit_once(&book,issued[0],AT(1050,55001)));
  abandon(issued[0]);
  settle(issued[1],RES_ACCEPTED);
  intact(p,RES_WORK);
  abandon(p);
  CHECK(grants == 522 && duplicates == 517 && full == 2 &&
        submitted == 514 && resolved == 514 && released == 8);
}

static void discontinuity(void) {
  memset(&book,0,sizeof book);
  ServePermit p = request(identity(99),start,RES_GRANTED);
  send_once(p,start);
  settle(p,RES_ACCEPTED);
  /* A clock step cannot retire a live record. Require the same result
     with an extended validity window for the same retained identity. */
  ServeIdentity newer = identity(99);
  newer.after = 1050;
  newer.before = 1110;
  request(newer,AT(1051,5001),RES_DUPLICATE);
  request(newer,AT(1051,54999),RES_DUPLICATE);
  request(identity(2),AT(1000,55000),RES_CLOCK);
  request(newer,AT(1051,4999),RES_CLOCK);
  intact(p,RES_ACCEPTED);
  ServePermit later = request(newer,AT(1051,55001),RES_GRANTED);
  CHECK(later.serial != p.serial);
  abandon(later);
  CHECK(grants == 524 && duplicates == 519 && clocks == 2);
}
