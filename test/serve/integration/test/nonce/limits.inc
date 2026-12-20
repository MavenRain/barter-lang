static ServeIdentity as_key(const ServeSelection *payment) {
  ServeIdentity key = {0};
  key.network = LIT("eip155:84532");
  key.asset = cfg.profile.asset;
  key.payer = payment->payer;
  key.after = payment->after;
  key.before = payment->before;
  memcpy(key.nonce,payment->nonce,sizeof key.nonce);
  return key;
}

static void capacity_and_expiry(void) {
  ServeRouter router = {0};
  ServeMessage seen, other;
  ServePermit saved[512], denied, fresh;
  ServeIdentity key;
  ServeMoment wall_only = {1050,54999}, both = {1050,55000};
  memset(&reservations,0,sizeof reservations);
  new_ticket(COUNT_LEGACY);
  initialize(&router);
  select_call(&router,COUNT_LEGACY,0,&seen);
  CHECK(serve_retire(&router,seen.job,now.monotonic_ms));
  key = as_key(&seen.payment);
  CHECK(key.before == 1050 && ITEM(reservations.entries) == ITEM(saved));
  for (unsigned i = 0; i < ITEM(saved); ++i) {
    ServeIdentity current = key;
    current.nonce[30] ^= (unsigned char)(i >> 8);
    current.nonce[31] ^= (unsigned char)i;
    CHECK(serve_reserve(&reservations,&current,now,&saved[i]) == RES_GRANTED);
    CHECK(serve_submit_once(&reservations,saved[i],now));
    CHECK(serve_resolve(&reservations,saved[i],RES_ACCEPTED));
  }
  CHECK(reservations.issued == 512);
  select_call(&router,COUNT_DIRECT,1,&other);
  blocked(&other,FLOW_DUPLICATE);
  CHECK(serve_retire(&router,other.job,now.monotonic_ms));
  /* Only this fresh nonce differs, by a bit outside the varied suffix. */
  ticket.nonce[22] ^= 1;
  select_call(&router,COUNT_MODERN,1,&other);
  blocked(&other,FLOW_CAPACITY);
  CHECK(serve_retire(&router,other.job,now.monotonic_ms));
  for (unsigned i = 0; i < ITEM(saved); ++i) {
    const ServeReservation *row = &reservations.entries[saved[i].index];
    CHECK(row->serial == saved[i].serial && row->state == RES_ACCEPTED &&
          row->before == 1050 && row->release_ms == 55000);
  }
  key = as_key(&other.payment);
  key.after = 1040;
  key.before = 1090;
  CHECK(serve_reserve(&reservations,&key,wall_only,&denied) == RES_FULL);
  CHECK(!denied.serial && reservations.issued == 512);
  CHECK(serve_reserve(&reservations,&key,both,&fresh) == RES_GRANTED);
  CHECK(fresh.serial == 513 && fresh.index < ITEM(saved));
  CHECK(!serve_abandon(&reservations,saved[fresh.index]));
  CHECK(!serve_submit_once(&reservations,saved[fresh.index],both));
  CHECK(!serve_resolve(&reservations,saved[fresh.index],RES_UNKNOWN));
  CHECK(!reservations.blocked && serve_abandon(&reservations,fresh));
  key = as_key(&seen.payment);
  CHECK(serve_reserve(&reservations,&key,both,&denied) == RES_EXPIRED);
  CHECK(!denied.serial && reservations.issued == 513);
}
