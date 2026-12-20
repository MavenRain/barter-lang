/* Assign exactly one observation to a completed operation. A broken
   transport may leave plausible old fields in the same notice. */
static ServeNotice completion(const Scenario *s, char step) {
  ServeNotice n = {0};
  Variant id = s->id;
  n.completed = job.step;
  n.now = (ServeMoment){1000,100 + job.step.number};
  n.ok = 1;
  if (step == 'r' && id == NO_STORAGE) n.ok = 0;
  if (step == 'v' && id == VERIFY_LOG_FAIL) n.ok = 0;
  if (step == 'f' && id == DISPOSITION_FAIL) n.ok = 0;
  if (step == 'P' || step == 'Q' || step == 'H') n.price = observation(id,step);
  if (step == 'P' && id == EARLY_LOSS) n.stop = FLOW_LOST;
  if (step == 'V') {
    n.verified = VERIFY_PASSED;
    if (id == DENY_VERIFY) n.verified = VERIFY_DENIED;
    if (id == BAD_VERIFY) n.verified = VERIFY_UNAVAILABLE;
    if (id == LOST_VERIFY) n.ok = 0;
    if (id == SLOW_VERIFY) n.stop = FLOW_DEADLINE;
    if (id == CANCEL_VERIFY) n.stop = FLOW_CANCEL;
  }
  if (step == 'W') work_reply(&n,id);
  if (step == 'K' && id == NOT_READY) n.ok = 0;
  if ((step == 'K' && id == EXPIRED) || (step == 's' && id == EXPIRED_SYNC))
    n.now.wall_seconds = 1045;
  if (step == 's' && id == MARKER_FAIL) n.ok = 0;
  if (step == 's' && id == CANCEL_SYNC) n.stop = FLOW_CANCEL;
  if (step == 'S') settle_reply(&n,id);
  if (step == 'O' && (id == DELIVERY_FAIL || id == LATE_LOSS ||
                      id == LOST_WORK || id == EARLY_LOSS)) n.ok = 0;
  return n;
}

static ServeOperation operation(char c) {
  switch (c) {
    case 'P': return FLOW_PRICE;
    case 'V': return FLOW_VERIFY;
    case 'W': return FLOW_WORK;
    case 'Q': return FLOW_RECHECK;
    case 'K': return FLOW_READY;
    case 'S': return FLOW_SETTLE;
    case 'H': return FLOW_REFRESH;
    case 'O': return FLOW_OUTPUT;
    default: return FLOW_RECORD;
  }
}

static CountEvent event(char c) {
  switch (c) {
    case 'r': return COUNT_RECEIVED;
    case 'v': return COUNT_VERIFY;
    case 'a': return COUNT_REPRICE;
    case 'h': return COUNT_CHALLENGE;
    case 'j': return COUNT_VERIFY_DENIED;
    case 'c': return COUNT_COMPLETE;
    case 'g': return COUNT_GUEST_REFUSED;
    case 'm': return COUNT_MISS;
    case 's': return COUNT_SUBMIT;
    case 'b': return COUNT_DECLINED;
    case 'f': return COUNT_CONFIRMED;
    case 'u': return COUNT_UNRESOLVED;
    case 'd': return COUNT_DELIVERED;
    case 'l': return COUNT_DELIVERY_FAILED;
    case 'x': return COUNT_UNAVAILABLE;
    case 't': return COUNT_CANCELLED;
    default: return COUNT_EVENT_LIMIT;
  }
}

static void reject_stale(ServeNotice n) {
  static ServeFlow old;
  static ServeReservations unchanged;
  memcpy(&old,&job,sizeof old);
  memcpy(&unchanged,&table,sizeof unchanged);
  CHECK(serve_advance(&job,&table,&n) == FLOW_STALE);
  CHECK(!memcmp(&job,&old,sizeof old) && !memcmp(&table,&unchanged,sizeof unchanged));
  ++rejected;
}

static void stale_controls(ServeNotice n) {
  ServeNotice other = n;
  ++other.completed.job;
  reject_stale(other);
  other = n;
  other.completed.op = n.completed.op == FLOW_SETTLE ? FLOW_WORK : FLOW_SETTLE;
  reject_stale(other);
  other = n;
  ++other.completed.number;
  reject_stale(other);
}
