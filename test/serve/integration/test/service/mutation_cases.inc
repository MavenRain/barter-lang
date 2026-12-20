static void series(Hop via, int field) {
  PaymentText p, changed;
  Ticket ticket;
  unsigned bad = 0;
  begin_stack(price_open());
  ticket = local.base;
  ticket.carrier = via == DIRECT ? VIA_DIRECT : VIA_MCP;
  ticket.height = 3;
  REQUIRE(fixture_payload(&ticket,&p));
  challenge_one(via,"list-base","{}",&ticket,&at_three);
  if (!field) {
    for (unsigned i=0; i<sizeof mutations/sizeof mutations[0]; ++i) {
      changed = p;
      change(&changed,i);
      REQUIRE(strcmp(changed.data,p.data));
      reject_one(call_tool(&local.api,via,"list-base","{}",&changed),via,0,i == 5);
      ++bad;
    }
  } else {
    REQUIRE(via == DIRECT);
    for (unsigned i=0; i<5; ++i) {
      record_bytes(JOURNAL_CASE,&i,sizeof i);
      reject_one(changed_header(&local.api,&p,i),via,0,0);
      ++bad;
    }
  }
  if (field || via != DIRECT) {
    record_line(JOURNAL_CASE,"mixed-carriers");
    reject_one(mixed_payment(&local.api,via,&p),via,1,0);
    ++bad;
  }
  REQUIRE(bad == (via == DIRECT ? 6u : 7u));
  REQUIRE(fixture_payload(&ticket,&changed) && changed.len == p.len &&
          !memcmp(changed.data,p.data,p.len));
  verify_restored(via,&ticket,&p);
  end_stack();
  price_close();
  check_totals(via == DIRECT ? 35 : 38,0,0,0);
}

int main(int argc, char **argv) {
  static const char *const modes[] = {"direct","modern","legacy","field"};
  if (argc != 2) return 2;
  for (unsigned i=0; i<sizeof modes/sizeof modes[0]; ++i) {
    if (strcmp(argv[1],modes[i])) continue;
    client_begin();
    record_line(JOURNAL_BRANCH,modes[i]);
    series(i == 3 ? DIRECT : (Hop)i,i == 3);
    client_finish();
    return printf("mutations %s rejected %u restored 1 denied 1 submit 0 consume 0\n",
                  modes[i],i==1 || i==2 ? 7u : 6u)>0 ? 0 : 1;
  }
  return 2;
}
