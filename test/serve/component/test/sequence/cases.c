#include "serve/sequence.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "scenarios.inc"
static ServeConfig config;
static ServeSelection payment;
static ServeFlow job;
static ServeReservations table;
static unsigned cases, transitions, rejected, position, verifies, workers, submits, confirms;

static void fail(int line) {
  fprintf(stderr,"sequence case %u step %u line %d\n",cases,position,line);
  exit(1);
}
#define CHECK(p) do { if (!(p)) fail(__LINE__); } while (0)
#define ITEMS(a) (sizeof(a)/sizeof((a)[0]))

#include "inputs.inc"
#include "completions.inc"
#include "assertions.inc"

static void exercise(const Scenario *s, CountTransport via, int retained) {
  ServeNotice begin = {0};
  ServeOperation op;
  Oracle oracle = {0};
  Variant id = s->id;
  unsigned original = id == LOWER || id == FELL ? 2 : 1;
  ++cases;
  position = 0;
  memset(&job,0,sizeof job);
  if (!retained) memset(&table,0,sizeof table);
  seed(via,s->tool,original);
  if (!retained) occupy(id);
  if (retained) {
    CHECK(table.entries[0].state == (id == REPLAY ? RES_ACCEPTED : RES_UNKNOWN));
    FILL(payment.original,"different encoding");
    if (id == BLOCKED) ++payment.nonce[0];
  }
  if (id == RESOURCE_MISMATCH) payment.accepted.resource.bytes[0] = 'X';
  if (id == WRONG_TOOL) payment.accepted.quote.tool = MCP_FMT;
  if (id == WRONG_SCHEME) payment.accepted.scheme.bytes[0] = 'E';
  if (id == WRONG_NETWORK) --payment.accepted.network.len;
  if (id == WRONG_ASSET) ++payment.accepted.asset.bytes[19];
  if (id == WRONG_PAYEE) ++payment.accepted.recipient.bytes[19];
  if (id == WRONG_METHOD) payment.accepted.method.bytes[0] = 'E';
  if (id == WRONG_FLOW) payment.accepted.flow.bytes[0] = 'A';
  if (id == WRONG_NAME) payment.accepted.name.bytes[0] = 'u';
  if (id == WRONG_VERSION) payment.accepted.version.bytes[0] = '1';
  if (id == WRONG_TIMEOUT) --payment.accepted.timeout_seconds;
  if (id == HEIGHT_ONLY) {
    memset(&payment.accepted.resource,0,sizeof payment.accepted.resource);
    memset(&payment.accepted.method,0,sizeof payment.accepted.method);
    memset(&payment.accepted.flow,0,sizeof payment.accepted.flow);
  }
  begin.completed = (ServeStep){cases,0,FLOW_START};
  begin.now = (ServeMoment){1000,retained ? 200 : 100};
  begin.ok = 1;
  begin.transport = via;
  begin.tool = s->tool;
  begin.config = &config;
  begin.payment = id == UNPAID ? NULL : &payment;
  op = serve_advance(&job,&table,&begin);
  memset(&config,0xa5,sizeof config);
  memset(&payment,0x5a,sizeof payment);
  reject_stale(begin);
  for (position=1; s->path[position-1]; ++position) {
    char c = s->path[position-1];
    ServeNotice n;
    CHECK(job.step.job == cases && job.step.number == position);
    CHECK(op == job.step.op);
    check_step(&oracle,s,via,c);
    n = completion(s,c);
    if (retained) n.now.monotonic_ms += 100;
    stale_controls(n);
    op = serve_advance(&job,&table,&n);
    reject_stale(n);
    observe(&oracle,id,c);
    ++transitions;
  }
  CHECK(op == FLOW_DONE && job.step.job == cases && job.step.number == position);
  final_state(&oracle,s);
  verifies += oracle.verified;
  workers += oracle.worked;
  submits += oracle.sent;
  confirms += oracle.confirmed;
  if (retained) {
    CHECK(table.issued == 1);
    CHECK(table.entries[0].state == (id == REPLAY ? RES_ACCEPTED : RES_UNKNOWN));
  }
}

int main(void) {
  const CountTransport all[] = {COUNT_DIRECT, COUNT_MODERN, COUNT_LEGACY};
  CHECK(ITEMS(scenarios) == 71);
  for (unsigned i=0; i<=HEIGHT_ONLY; ++i) {
    CHECK((unsigned)scenarios[i].id == i);
    for (unsigned j=0; j<ITEMS(all); ++j) exercise(&scenarios[i],all[j],0);
  }
  for (unsigned j=0; j<ITEMS(all); ++j) {
    CountTransport next = all[(j+1)%ITEMS(all)];
    exercise(&scenarios[STABLE],all[j],0);
    exercise(&scenarios[REPLAY],next,1);
    exercise(&scenarios[PENDING],all[j],0);
    exercise(&scenarios[BLOCKED],next,1);
  }
  CHECK(cases == 195 && rejected == 4*transitions + cases);
  CHECK(transitions == 1857 && rejected == 7623);
  CHECK(verifies == 153 && workers == 138 && submits == 72 && confirms == 48);
  for (unsigned i=WRONG_TOOL; i<ITEMS(scenarios); ++i) {
    CHECK((unsigned)scenarios[i].id == i);
    for (unsigned j=0; j<ITEMS(all); ++j) exercise(&scenarios[i],all[j],0);
  }
  CHECK(cases == 225 && rejected == 4*transitions + cases);
  CHECK(transitions == 2037 && rejected == 8373);
  CHECK(verifies == 153 && workers == 138 && submits == 72 && confirms == 48);
  CHECK(printf("sequence cases %u completions %u stale %u\n",cases,transitions,rejected)>0);
  return fflush(stdout) != 0;
}
