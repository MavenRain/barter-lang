static void no_append(CountRecord row) {
  CHECK(!serve_count_append(&logbook,row) && logbook.state == COUNT_BROKEN);
  denied(row);
  denied(history[0].row);
  ++faults;
}

static void overflow_cases(void) {
  CountRecord submit = history[10].row;
  static const CountEvent blocked[] = {COUNT_SUBMIT,COUNT_DECLINED,COUNT_UNRESOLVED};
  static const char held[] = "B1 1 direct fmt submit 7 2\n";
  static const char last[] = "B1 2 direct fmt confirmed 7 2\n";
  size_t i;
  fixture(NULL,0);
  begin_log();
  logbook.sequence = UINT64_MAX;
  no_append(history[0].row);
  CHECK(!watch.writes);
  end_log();
  pin_watch(file_name,FILE_OK);
  begin_log();
  logbook.totals[COUNT_RECEIVED] = UINT64_MAX;
  no_append(history[0].row);
  CHECK(!watch.writes);
  end_log();
  pin_watch(file_name,FILE_OK);
  begin_log();
  logbook.revenue_cents = UINT64_MAX-1;
  no_append(submit);
  CHECK(!watch.writes);
  end_log();
  pin_watch(file_name,FILE_OK);
  begin_log();
  logbook.totals[COUNT_CONFIRMED] = UINT64_MAX;
  no_append(submit);
  CHECK(!watch.writes);
  end_log();
  for (i=0; i<ITEMS(blocked); ++i) {
    pin_watch(file_name,FILE_OK);
    begin_log();
    logbook.totals[blocked[i]] = UINT64_MAX;
    no_append(submit);
    CHECK(!watch.writes);
    end_log();
  }
  pin_watch(file_name,FILE_OK);
  begin_log();
  logbook.sequence = UINT64_MAX-1;
  no_append(submit);
  CHECK(!watch.writes);
  end_log();
  exact_file(file_name,NULL,0);
  for (i=0; i<2; ++i) {
    fixture(NULL,0);
    begin_log();
    appended(submit,sizeof held-1);
    CHECK(!logbook.revenue_cents && logbook.state == COUNT_SUBMITTED);
    /* Independent check after preflight. No log file could reach these
       values in this fixture. Only the live accumulator is challenged. */
    if (i) logbook.totals[COUNT_CONFIRMED] = UINT64_MAX;
    else logbook.revenue_cents = UINT64_MAX-1;
    no_append(history[11].row);
    CHECK(watch.writes == 1 && logbook.sequence == 1);
    end_log();
    exact_file(file_name,held,sizeof held-1);
    expect_refusal(view(file_name));
  }
  fixture(NULL,0);
  begin_log();
  logbook.revenue_cents = UINT64_MAX-2;
  appended(submit,sizeof held-1);
  CHECK(logbook.revenue_cents == UINT64_MAX-2 && !logbook.totals[COUNT_CONFIRMED]);
  appended(history[11].row,sizeof last-1);
  CHECK(logbook.revenue_cents == UINT64_MAX && logbook.totals[COUNT_CONFIRMED] == 1);
  end_log();
  exact_file(file_name,"B1 1 direct fmt submit 7 2\nB1 2 direct fmt confirmed 7 2\n",
             sizeof held+sizeof last-2);
  ++faults;
}

static void destination_changes(void) {
  char changed[NAME_CAP];
  fixture(NULL,0);
  begin_log();
  path_for(changed,"retained");
  CHECK(rename(file_name,changed) == 0);
  create_private(file_name,NULL,0);
  no_append(history[10].row);
  CHECK(!watch.writes);
  end_log();
  exact_file(file_name,NULL,0);
  exact_file(changed,NULL,0);
  fixture(NULL,0);
  begin_log();
  path_for(changed,"second-link");
  CHECK(link(file_name,changed) == 0);
  no_append(history[10].row);
  CHECK(!watch.writes);
  end_log();
  exact_file(file_name,NULL,0);
  fixture(NULL,0);
  begin_log();
  CHECK(chmod(file_name,0640) == 0);
  no_append(history[10].row);
  CHECK(!watch.writes);
  end_log();
  exact_file(file_name,NULL,0);
}

static void counter_faults(void) {
  static const Failure unavailable[] = {NO_FD,FAIL_LOCK,FAIL_LOCAL,OTHER_OWNER,
                                        FAIL_SYNC,READ_IO};
  static const Failure recoverable[] = {INTERRUPT_WRITE,SHORT_WRITE};
  static const Failure refused[] = {NO_SPACE,TORN_WRITE,FAIL_SYNC};
  static const char marker[] = "B1 1 direct fmt submit 7 2\n";
  static const char paid[] =
    "B1 1 direct fmt submit 7 2\nB1 2 direct fmt confirmed 7 2\n";
  size_t i;
  phase = "faults";
  for (i=0; i<ITEMS(unavailable); ++i) {
    fixture(history[0].image,strlen(history[0].image));
    watch.fault = unavailable[i];
    expect_refusal(view(file_name));
    CHECK(watch.failures == 1 && !watch.writes &&
          (unavailable[i] == NO_FD || watch.closes));
    ++faults;
    exact_file(file_name,history[0].image,strlen(history[0].image));
    pin_watch(file_name,READ_ONCE);
    begin_log();
    CHECK(watch.failures == 1 && logbook.sequence == 1 && watch.syncs == 1);
    ++faults;
    end_log();
  }
  for (i=0; i<ITEMS(recoverable); ++i) {
    fixture(NULL,0);
    begin_log();
    watch.fault = recoverable[i];
    appended(history[0].row,strlen(history[0].image));
    CHECK(watch.writes == 2 && watch.partial+watch.failures == 1 &&
          watch.failures == (unsigned)(recoverable[i] == INTERRUPT_WRITE));
    end_log();
    exact_file(file_name,history[0].image,strlen(history[0].image));
    ++faults;
  }
  for (i=0; i<ITEMS(refused); ++i) {
    Failure problem = refused[i];
    fixture(NULL,0);
    begin_log();
    watch.fault = problem;
    no_append(history[10].row);
    CHECK(!logbook.sequence && !logbook.revenue_cents && watch.failures == 1);
    end_log();
    exact_file(file_name,marker,problem == NO_SPACE ? 0 :
               problem == TORN_WRITE ? 3 : sizeof marker-1);
    if (problem != NO_SPACE) {
      pin_watch(file_name,FILE_OK);
      expect_refusal(view(file_name));
    }
  }
  for (i=0; i<ITEMS(refused); ++i) {
    Failure problem = refused[i];
    fixture(NULL,0);
    begin_log();
    appended(history[10].row,sizeof marker-1);
    exact_file(file_name,marker,sizeof marker-1);
    watch.fault = problem;
    no_append(history[11].row);
    CHECK(logbook.sequence == 1 && !logbook.revenue_cents && watch.failures == 1);
    end_log();
    exact_file(file_name,paid,problem == NO_SPACE ? sizeof marker-1 :
               problem == TORN_WRITE ? sizeof marker-1+3 : sizeof paid-1);
    pin_watch(file_name,FILE_OK);
    if (problem == FAIL_SYNC) {
      /* An intact disposition still requires a fresh successful sync. */
      watch.fault = FAIL_SYNC;
      expect_refusal(view(file_name));
      CHECK(watch.failures == 1 && !watch.successful_syncs);
      ++faults;
      pin_watch(file_name,FILE_OK);
      begin_log();
      CHECK(logbook.sequence == 2 && logbook.revenue_cents == 2 &&
            watch.successful_syncs == 1 && watch.last_sync > watch.last_eof);
      end_log();
    } else expect_refusal(view(file_name));
  }
  overflow_cases();
  destination_changes();
  evidence |= 8;
}
