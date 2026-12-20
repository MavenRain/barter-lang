static void identity_checks(void) {
  char network[] = "eip155:84532";
  ServeIdentity id = identity(9);
  id.network.data = network;
  ServePermit p = request(id,start,RES_GRANTED);
  memset(network,'!',sizeof network);
  id = identity(9);
  CHECK(!memcmp(book.entries[p.index].network,id.network.data,id.network.len));
  request(id,start,RES_DUPLICATE);
  id.after--;
  id.before++;
  request(id,start,RES_DUPLICATE);
  for (unsigned i=0; i<4; ++i) {
    ServeIdentity other = identity(9);
    if (i == 0) other.network = SPAN("eip155:8453");
    if (i == 1) other.asset.bytes[19]++;
    if (i == 2) other.payer.bytes[19]++;
    if (i == 3) other.nonce[31]++;
    ServePermit q = request(other,start,RES_GRANTED);
    CHECK(q.index != p.index);
    abandon(q);
    intact(p,RES_WORK);
  }
  CHECK(!serve_resolve(&book,p,RES_ACCEPTED));
  CHECK(!serve_resolve(&book,p,RES_UNKNOWN) && !book.blocked);
  intact(p,RES_WORK);
  send_once(p,start);
  request(identity(9),start,RES_DUPLICATE);
  CHECK(!serve_resolve(&book,p,RES_EMPTY));
  CHECK(!serve_resolve(&book,p,RES_WORK));
  CHECK(!serve_resolve(&book,p,RES_SENT));
  intact(p,RES_SENT);
  settle(p,RES_ACCEPTED);
  request(identity(9),start,RES_DUPLICATE);
  CHECK(grants == 5 && duplicates == 4 && submitted == 1 && resolved == 1 &&
        released == 4 && in_state(RES_EMPTY) == 511);
}

static void stale(void) {
  memset(&book,0,sizeof book);
  ServePermit old = request(identity(1),start,RES_GRANTED);
  abandon(old);
  ServePermit p = request(identity(1),start,RES_GRANTED);
  CHECK(p.serial != old.serial);
  ServePermit invalid[] = {old, {512,p.serial}, {p.index,0}, {p.index,old.serial}};
  for (size_t i=0; i<sizeof invalid / sizeof *invalid; ++i) {
    CHECK(!serve_abandon(&book,invalid[i]));
    CHECK(!serve_submit_once(&book,invalid[i],start));
    CHECK(!serve_resolve(&book,invalid[i],RES_UNKNOWN) && !book.blocked);
    intact(p,RES_WORK);
  }
  send_once(p,start);
  CHECK(!serve_resolve(&book,old,RES_UNKNOWN) && !book.blocked);
  settle(p,RES_DECLINED);
  request(identity(1),start,RES_DUPLICATE);
  CHECK(in_state(RES_DECLINED) == 1 && grants == 7 && duplicates == 5);
}

static void ambiguity(void) {
  memset(&book,0,sizeof book);
  ServePermit p = request(identity(9),start,RES_GRANTED);
  ServePermit q = request(identity(10),start,RES_GRANTED);
  send_once(p,start);
  settle(p,RES_UNKNOWN);
  CHECK(book.blocked);
  request(identity(9),start,RES_BLOCKED);
  request(identity(11),start,RES_BLOCKED);
  CHECK(!serve_submit_once(&book,q,start));
  abandon(q);
  ServeIdentity fresh = identity(11);
  fresh.after = 3995;
  fresh.before = 4050;
  request(fresh,AT(4000,3005000),RES_BLOCKED);
  CHECK(!serve_resolve(&book,p,RES_DECLINED) && !serve_abandon(&book,p));
  intact(p,RES_UNKNOWN);
  CHECK(held == 3 && grants == 9 && released == 6 && submitted == 3 && resolved == 3);
}
