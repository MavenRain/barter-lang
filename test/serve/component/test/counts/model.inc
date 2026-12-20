/* Independent stream, checked through EOF after every append. */
typedef struct { CountRecord row; const char *image; } Expected;
static const Expected history[] = {
  {{COUNT_DIRECT,COUNT_CHECK,COUNT_RECEIVED,0,0},"B1 1 direct check received - -\n"},
  {{COUNT_LEGACY,COUNT_NONE,COUNT_CONTROL,0,0},"B1 2 legacy none control - -\n"},
  {{COUNT_MODERN,COUNT_FMT,COUNT_CHALLENGE,0,1},"B1 3 modern fmt challenge 0 1\n"},
  {{COUNT_UNKNOWN,COUNT_NONE,COUNT_MALFORMED,0,0},"B1 4 unknown none malformed - -\n"},
  {{COUNT_DIRECT,COUNT_EXPLAIN,COUNT_REPRICE,4,2},"B1 5 direct explain reprice 4 2\n"},
  {{COUNT_LEGACY,COUNT_LIST_BASE,COUNT_VERIFY,5,10},"B1 6 legacy list-base verify 5 10\n"},
  {{COUNT_LEGACY,COUNT_LIST_BASE,COUNT_VERIFY_DENIED,5,10},"B1 7 legacy list-base verify-denied 5 10\n"},
  {{COUNT_MODERN,COUNT_SHOW_LAW,COUNT_MISS,6,3},"B1 8 modern show-law miss 6 3\n"},
  {{COUNT_DIRECT,COUNT_FMT,COUNT_GUEST_REFUSED,7,2},"B1 9 direct fmt guest-refused 7 2\n"},
  {{COUNT_DIRECT,COUNT_FMT,COUNT_COMPLETE,7,2},"B1 10 direct fmt complete 7 2\n"},
  {{COUNT_DIRECT,COUNT_FMT,COUNT_SUBMIT,7,2},"B1 11 direct fmt submit 7 2\n"},
  {{COUNT_DIRECT,COUNT_FMT,COUNT_CONFIRMED,7,2},"B1 12 direct fmt confirmed 7 2\n"},
  {{COUNT_DIRECT,COUNT_FMT,COUNT_DELIVERY_FAILED,7,2},"B1 13 direct fmt delivery-failed 7 2\n"},
  {{COUNT_MODERN,COUNT_CHECK,COUNT_CANCELLED,8,2},"B1 14 modern check cancelled 8 2\n"},
  {{COUNT_LEGACY,COUNT_CHECK,COUNT_UNAVAILABLE,0,0},"B1 15 legacy check unavailable - -\n"},
  {{COUNT_LEGACY,COUNT_CHECK,COUNT_SUBMIT,9,1},"B1 16 legacy check submit 9 1\n"},
  {{COUNT_LEGACY,COUNT_CHECK,COUNT_DECLINED,9,1},"B1 17 legacy check declined 9 1\n"},
  {{COUNT_MODERN,COUNT_EXPLAIN,COUNT_SUBMIT,UINT64_MAX,20},"B1 18 modern explain submit 18446744073709551615 20\n"},
  {{COUNT_MODERN,COUNT_EXPLAIN,COUNT_CONFIRMED,UINT64_MAX,20},"B1 19 modern explain confirmed 18446744073709551615 20\n"},
  {{COUNT_MODERN,COUNT_EXPLAIN,COUNT_DELIVERED,UINT64_MAX,20},"B1 20 modern explain delivered 18446744073709551615 20\n"},
  {{COUNT_DIRECT,COUNT_CHECK,COUNT_SUBMIT,7,5},"B1 21 direct check submit 7 5\n"},
  {{COUNT_DIRECT,COUNT_CHECK,COUNT_UNRESOLVED,7,5},"B1 22 direct check unresolved 7 5\n"}
};

static void appended(CountRecord row, size_t n) {
  unsigned bytes = watch.bytes, writes = watch.writes, syncs = watch.syncs;
  unsigned completed = watch.successful_syncs;
  CHECK(serve_count_append(&logbook,row) && watch.bytes == bytes+n &&
        watch.writes > writes && watch.syncs == syncs+1 &&
        watch.last_write < watch.last_sync && watch.successful_syncs == completed+1);
  ++records;
}

static void denied(CountRecord row) {
  CountLog saved;
  unsigned writes = watch.writes, syncs = watch.syncs;
  memcpy(&saved,&logbook,sizeof saved);
  CHECK(!serve_count_append(&logbook,row) &&
        writes == watch.writes && syncs == watch.syncs &&
        !memcmp(&saved,&logbook,sizeof saved));
}

static void invalid_events(void) {
  CountRecord row = history[10].row;
  denied(history[11].row);
  denied(history[16].row);
  denied(history[21].row);
  row.transport = (CountTransport)4;
  denied(row);
  row.transport = COUNT_DIRECT;
  row.subject = (CountSubject)6;
  denied(row);
  row.subject = COUNT_NONE;
  denied(row);
  row.subject = COUNT_FMT;
  row.event = COUNT_EVENT_LIMIT;
  denied(row);
  row.event = COUNT_SUBMIT;
  row.cents = 21;
  denied(row);
  row.cents = 0;
  denied(row);
  row.cents = 1;
  row.event = COUNT_CONTROL;
  denied(row);
  row.subject = COUNT_NONE;
  denied(row);
  row.cents = 0;
  denied(row);
}

static void pending_checks(void) {
  CountRecord wrong = history[11].row;
  denied(history[10].row);
  denied(history[0].row);
  ++wrong.height;
  denied(wrong);
  --wrong.height;
  --wrong.cents;
  denied(wrong);
  ++wrong.cents;
  wrong.transport = COUNT_LEGACY;
  denied(wrong);
  wrong.transport = COUNT_DIRECT;
  wrong.subject = COUNT_CHECK;
  denied(wrong);
  CHECK(logbook.state == COUNT_SUBMITTED && logbook.pending.cents == 2);
}

static void transition_cases(void) {
  char expected[IMAGE_CAP];
  size_t i, length = 0;
  uint64_t totals[COUNT_EVENT_LIMIT] = {0};
  phase = "transitions";
  fixture(NULL,0);
  begin_log();
  invalid_events();
  for (i=0; i<ITEMS(history); ++i) {
    CountRecord r = history[i].row;
    size_t n = strlen(history[i].image);
    CountState state = r.event == COUNT_SUBMIT ? COUNT_SUBMITTED :
                       r.event == COUNT_UNRESOLVED ? COUNT_HELD : COUNT_READY;
    CHECK(length+n < sizeof expected);
    memcpy(expected+length,history[i].image,n);
    length += n;
    appended(r,n);
    ++totals[r.event];
    exact_file(file_name,expected,length);
    CHECK(logbook.state == state && logbook.length == length &&
          logbook.sequence == i+1 &&
          !memcmp(logbook.totals,totals,sizeof totals) &&
          logbook.revenue_cents == (i < 11 ? 0u : (i < 18 ? 2u : 22u)));
    if (i == 10) pending_checks();
    if (i == 11) denied(r);
    if (i == 12 || i == 16 || i == 19) {
      end_log();
      pin_watch(file_name,FILE_OK);
      begin_log();
      CHECK(logbook.sequence == i+1 && logbook.length == length &&
            logbook.revenue_cents == (i < 19 ? 2u : 22u) &&
            !memcmp(logbook.totals,totals,sizeof totals));
    }
  }
  denied(history[0].row);
  denied(history[10].row);
  end_log();
  denied(history[0].row);
  expect_refusal(view(file_name));
  exact_file(file_name,expected,length);
  evidence |= 2;
}
