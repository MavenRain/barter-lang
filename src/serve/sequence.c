#include "serve/sequence.h"
#include <limits.h>
#include <string.h>

/* The network owner acknowledges the current operation after its effects
   and cleanup. The state machine itself performs no external I/O. */
static const struct {
  McpTool tool;
  CountSubject subject;
  const char *name;
} subjects[] = {
  {MCP_CHECK, COUNT_CHECK, "check"},
  {MCP_FMT, COUNT_FMT, "fmt"},
  {MCP_EXPLAIN, COUNT_EXPLAIN, "explain"},
  {MCP_LIST_BASE, COUNT_LIST_BASE, "list-base"},
  {MCP_SHOW_LAW, COUNT_SHOW_LAW, "show-law"}
};

static ServeOperation issue(ServeFlow *f, ServeOperation op) {
  f->output = op == FLOW_OUTPUT ? f->pending : FLOW_HIDDEN;
  ++f->step.number;
  f->step.op = op;
  return op;
}

static ServeOperation log_next(ServeFlow *f, CountEvent event, ServeOperation next) {
  f->record.event = event;
  f->record.height = f->height;
  f->record.cents = f->current.quote.cents;
  f->after_record = next;
  return issue(f,FLOW_RECORD);
}

static ServeOperation begin_flow(ServeFlow *f, const ServeNotice *n) {
  size_t i;
  if (!n->config || !n->ok || n->stop != FLOW_LIVE ||
      n->transport < COUNT_DIRECT || n->transport > COUNT_LEGACY) return FLOW_STALE;
  for (i=0; i<sizeof subjects/sizeof subjects[0]; ++i) {
    if (subjects[i].tool != n->tool) continue;
    f->step.job = n->completed.job;
    f->config = *n->config;
    f->tool = n->tool;
    f->record.transport = n->transport;
    f->record.subject = subjects[i].subject;
    if (n->payment) {
      f->paid = 1;
      f->payment = *n->payment;
    }
    return log_next(f,COUNT_RECEIVED,FLOW_PRICE);
  }
  return FLOW_STALE;
}

static void abandon(ServeFlow *f, ServeReservations *table) {
  if (f->reserved && !f->submitted) {
    if (!serve_abandon(table,f->permit)) f->halt = table->blocked = 1;
    f->reserved = 0;
  }
}

static ServeExposure interrupted(ServeInterruption stop) {
  if (stop == FLOW_CANCEL) return FLOW_CANCELLED;
  if (stop == FLOW_DEADLINE) return FLOW_TIMEOUT;
  return FLOW_UNAVAILABLE;
}

static ServeOperation refuse(ServeFlow *f, ServeReservations *table, ServeExposure why) {
  abandon(f,table);
  f->pending = why;
  return log_next(f,why == FLOW_CANCELLED ? COUNT_CANCELLED : COUNT_UNAVAILABLE,FLOW_OUTPUT);
}

#include "sequence_price.h"
#include "sequence_close.h"

static ServeOperation verification(ServeFlow *f, ServeReservations *table,
                                   const ServeNotice *n) {
  if (!n->ok) return refuse(f,table,FLOW_UNAVAILABLE);
  if (n->verified == VERIFY_DENIED) {
    abandon(f,table);
    f->reason = OFFER_VERIFY_DENIED;
    return log_next(f,COUNT_VERIFY_DENIED,FLOW_REFRESH);
  }
  if (n->verified != VERIFY_PASSED) return refuse(f,table,FLOW_UPSTREAM);
  f->verified = f->current;
  return issue(f,FLOW_WORK);
}

static ServeOperation evaluation(ServeFlow *f, ServeReservations *table,
                                 const ServeNotice *n) {
  ServeEvaluation e = n->evaluation;
  if (!n->ok) return refuse(f,table,FLOW_INTERNAL);
  if (e.kind == SERVE_TIMEOUT) return refuse(f,table,FLOW_TIMEOUT);
  if (e.kind == SERVE_CANCELLED) return refuse(f,table,FLOW_CANCELLED);
  if (e.outcome == MCP_TOOL_ERROR && e.kind == SERVE_LOOKUP_MISS &&
      (f->tool == MCP_EXPLAIN || f->tool == MCP_SHOW_LAW)) {
    abandon(f,table);
    f->evaluation = e;
    f->pending = FLOW_MISS;
    return log_next(f,COUNT_MISS,FLOW_OUTPUT);
  }
  if (!serve_billable(f->tool,e)) return refuse(f,table,FLOW_INTERNAL);
  f->evaluation = e;
  return log_next(f,e.kind == SERVE_ANSWER ? COUNT_COMPLETE : COUNT_GUEST_REFUSED,
                  FLOW_RECHECK);
}

ServeOperation serve_advance(ServeFlow *f, ServeReservations *table, const ServeNotice *n) {
  if (!f || !table || !n || !n->completed.job || f->step.number == UINT_MAX ||
      n->completed.op != f->step.op || n->completed.number != f->step.number ||
      (f->step.job && n->completed.job != f->step.job)) return FLOW_STALE;
  if (f->step.op == FLOW_START)
    return !f->step.job && !f->step.number ? begin_flow(f,n) : FLOW_STALE;
  if (!f->step.job) return FLOW_STALE;
  switch (f->step.op) {
    case FLOW_START: case FLOW_STALE: case FLOW_DONE:
      return FLOW_STALE;
    case FLOW_RECORD:
      return recorded(f,table,n);
    case FLOW_SETTLE:
      return settlement(f,table,n);
    case FLOW_OUTPUT:
      if (f->halt) return issue(f,FLOW_DONE);
      return log_next(f,n->ok ? COUNT_DELIVERED : COUNT_DELIVERY_FAILED,FLOW_DONE);
    case FLOW_PRICE: case FLOW_REFRESH: case FLOW_RECHECK:
      if (n->stop != FLOW_LIVE) return refuse(f,table,interrupted(n->stop));
      return priced(f,table,n);
    case FLOW_VERIFY:
      if (n->stop != FLOW_LIVE) return refuse(f,table,interrupted(n->stop));
      return verification(f,table,n);
    case FLOW_WORK:
      if (n->stop != FLOW_LIVE) return refuse(f,table,interrupted(n->stop));
      return evaluation(f,table,n);
    case FLOW_READY:
      return readiness(f,table,n);
  }
  return FLOW_STALE;
}
