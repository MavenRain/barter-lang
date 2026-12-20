static Verdict terminal_worker(Lifetime *x) {
  Reader *r = &x->r;
  WatchEvent e;
  Span saved;
  uint32_t status;
  int expected = x->fault->status;
  READ(notice(r,WATCH_START,&e,&x->start));
  NEED(e.value && !e.bytes,WORKER);
  r->worker = e.value;
  READ(interrupted(x));
  READ(notice(r,WATCH_REAP,&e,&r->sites.worker));
  NEED(e.value == r->worker && e.bytes == sizeof status,WORKER);
  memcpy(&status,e.data,sizeof status);
  {
    int wait_status = (int)status;
    if (expected >= 0) {
      NEED(WIFEXITED(wait_status) && WEXITSTATUS(wait_status) == expected,WORKER);
      if (expected) ++x->exits;
    } else {
      NEED(WIFSIGNALED(wait_status) && WTERMSIG(wait_status) == -expected,WORKER);
      ++x->kills;
    }
  }
  READ(take(r,JOURNAL_WORKER,&saved));
  NEED(same(saved,r->sites.worker),WORKER);
  x->worker_status = saved;
  ++r->totals.workers;
  return GOOD;
}

static Verdict observed_failure(Lifetime *x) {
  Reader *r = &x->r;
  Reason why = x->fault->reason;
  int direct = r->hop == DIRECT;
  const char *status = !direct ? "HTTP/1.1 200 OK\r\n" :
                       why == FAILED_OUTPUT ? "HTTP/1.1 500 Internal Server Error\r\n" :
                       why == LATE_OUTPUT ? "HTTP/1.1 504 Gateway Timeout\r\n" :
                       "HTTP/1.1 503 Service Unavailable\r\n";
  const char *expected =
    why == FAILED_OUTPUT ? (direct ? "\"kind\":\"internal\",\"message\":\"Internal error\"" :
                                      "\"code\":-32603,\"message\":\"Internal error\"") :
    why == LATE_OUTPUT ? "\"kind\":\"timeout\",\"message\":\"Tool deadline exceeded\"" :
    why == MATCHED ? "\"kind\":\"cancelled\",\"message\":\"Tool cancelled\"" :
                     "\"kind\":\"unavailable\",\"message\":\"Service unavailable\"";
  Span raw;
  READ(take(r,JOURNAL_RESPONSE,&raw));
  NEED(!has_argument(r,raw) && !has(raw,"upstream-private-sentinel"),MARKER);
  NEED(!crosses(x,raw),SESSION);
  NEED(begins(raw,status) && has(raw,expected) && !memchr(raw.p,0,raw.n) &&
       !has(raw,"\r\nPAYMENT-RESPONSE: ") && !has(raw,"\r\nPAYMENT-REQUIRED: ") &&
       !has(raw,"\"x402/payment-response\":") && !has(raw,"\"isError\":false"),ANSWER_BYTES);
  if (!direct) {
    NEED(has(raw,r->hop == LEGACY ? "\"id\":-0," : "\"id\":\"a\\u0000\\\"\\\\\",") &&
         has(raw,"\"isError\":true") == (why != FAILED_OUTPUT),ANSWER_BYTES);
  }
  x->result = raw;
  READ(delivered(r));
  READ(ledger_line(x,r->hop,"fmt",why == MATCHED ? "cancelled" : "unavailable","6 1"));
  READ(ledger_line(x,r->hop,"fmt","delivered","6 1"));
  READ(gate(r,"price-quiet"));
  return quiet(r);
}
