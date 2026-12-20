/* Recompile the complete independent model unchanged against the exact
   integration peer headers. Exercise the added timeout selection separately. */
#define main retained_model
#include "../observer/model-test.c"
#undef main

int model_check(void) {
  TEST(!retained_model());
  TEST(steps == 59 && mutations == 20 && controls == 80);
  setup(VIA_DIRECT,EXAMPLE_LIST,3,1);
  send_once(DO_VERIFY,UNTIL_EOF,now,1);
  TEST(!meter.spent && !meter.totals.consumed && meter.totals.accepted == 1);
  send_once(DO_SETTLE,UNTIL_EOF,now,1);
  TEST(meter.spent && meter.totals.consumed == 1 && meter.totals.accepted == 2);
  send_once(DO_SETTLE,PLAIN,now,0);
  TEST(steps == 62 && meter.totals.denied == 1 && meter.totals.consumed == 1);
  return 1;
}
