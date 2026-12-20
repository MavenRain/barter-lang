static void reject_extra(CountRecord row) {
  CountLog before;
  unsigned writes = watch.writes, syncs = watch.syncs;
  memcpy(&before,&book,sizeof before);
  CHECK(!serve_count_append(&book,row));
  CHECK(writes == watch.writes && syncs == watch.syncs &&
        !memcmp(&before,&book,sizeof before));
  compare_book(before.sequence,1);
  ++guards;
}

static void guard_marker(CountRecord row) {
  CountRecord other = row;
  CHECK(book.state == COUNT_SUBMITTED && row.event == COUNT_SUBMIT && row.cents == 1);
  reject_extra((CountRecord){COUNT_LEGACY,COUNT_NONE,COUNT_RECEIVED,0,0});
  other.event = COUNT_CONFIRMED;
  other.transport = row.transport == COUNT_DIRECT ? COUNT_MODERN : COUNT_DIRECT;
  reject_extra(other);
  other.transport = row.transport;
  other.cents = 2;
  reject_extra(other);
  ++markers;
}

static int append(CountRecord row, int fail_write) {
  unsigned writes = watch.writes, syncs = watch.successful_syncs;
  uint64_t rows = book.sequence;
  int ok;
  CHECK(watch.fault == FILE_OK);
  if (fail_write) watch.fault = NO_SPACE;
  ok = serve_count_append(&book,row);
  watch.fault = FILE_OK;
  CHECK(ok == !fail_write && watch.writes == writes+1 && book.sequence == rows+(unsigned)ok);
  CHECK(watch.syncs == syncs+(unsigned)ok && watch.successful_syncs == watch.syncs);
  if (ok) CHECK(watch.last_write < watch.last_sync);
  else CHECK(book.state == COUNT_BROKEN && watch.failures == 1);
  compare_book(book.sequence,1);
  if (ok && row.event == COUNT_SUBMIT) guard_marker(row);
  return ok;
}

static ServeOperation counted(ServeFlow *flow, ServeReservations *cache,
                              const ServeNotice *n) {
  ServeNotice actual;
  int fails;
  /* Every stale control goes straight to the original transition. */
  if (flow->step.op != FLOW_RECORD || n->completed.op != FLOW_RECORD ||
      flow->step.number != n->completed.number || flow->step.job != n->completed.job)
    return serve_advance(flow,cache,n);
  actual = *n;
  fails = (active->id == MARKER_FAIL && flow->record.event == COUNT_SUBMIT) ||
          (active->id == DISPOSITION_FAIL && flow->record.event == COUNT_CONFIRMED);
  actual.ok = append(flow->record,fails);
  CHECK(actual.ok == n->ok);
  if (active->id == LATE_CANCEL && flow->record.event == COUNT_CONFIRMED) {
    CHECK(actual.ok && book.state == COUNT_READY);
    CHECK(append((CountRecord){COUNT_LEGACY,COUNT_NONE,COUNT_RECEIVED,0,0},0));
    CHECK(append((CountRecord){COUNT_LEGACY,COUNT_NONE,COUNT_CONTROL,0,0},0));
    CHECK(append((CountRecord){COUNT_LEGACY,COUNT_NONE,COUNT_DELIVERED,0,0},0));
  }
  return serve_advance(flow,cache,&actual);
}
