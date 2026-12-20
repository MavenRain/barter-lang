/* Owning client for the separately linked, synthetic-only HTTP peer. */
#include "facilitator.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static void command(Facilitator *p, StubAction action) {
  StubMessage m;
  time_t now = time(NULL);
  REQUIRE(now > 0);
  memset(&m,0,sizeof m);
  m.port = p->child.port;
  m.action = action;
  m.step = p->step;
  m.mode = p->mode;
  m.serial = p->serial;
  m.now = (uint64_t)now;
  if (action == STUB_PLAN) m.ticket = p->current;
  record_bytes(JOURNAL_STUB,&m,sizeof m);
  exact_write(p->fd,&m,sizeof m);
}

static void event(Facilitator *p, StubAction want) {
  StubMessage m;
  read_exact(p->fd,&m,sizeof m);
  record_bytes(JOURNAL_STUB,&m,sizeof m);
  REQUIRE(m.action == want && m.serial == p->serial && m.step == p->step &&
          m.mode == p->mode && m.port >= 1024 && m.port <= 65535);
  if (want == STUB_READY) p->child.port = (uint16_t)m.port;
  REQUIRE(p->child.port == m.port && !m.totals.framing_errors &&
          !m.totals.different && !m.totals.invalid);
  p->totals = m.totals;
}

void start_facilitator(Facilitator *p) {
  char *const argv[] = {"build/facilitator",NULL};
  int pair[2];
  REQUIRE(p && !p->child.pid);
  memset(p,0,sizeof *p);
  local_pair(pair);
  start_child(&p->child,argv,pair[1]);
  p->fd = pair[0];
  event(p,STUB_READY);
  REQUIRE(!p->totals.verifies && !p->totals.submissions && !p->totals.consumed);
}

void quiet_facilitator(Facilitator *p) {
  StubTotals prior = p->totals;
  command(p,STUB_TIME);
  event(p,STUB_TIME);
  REQUIRE(p->totals.verifies == prior.verifies &&
          p->totals.submissions == prior.submissions &&
          p->totals.consumed == prior.consumed &&
          p->totals.replies == prior.replies);
}

void stop_facilitator(Facilitator *p) {
  quiet_facilitator(p);
  command(p,STUB_STOP);
  event(p,STUB_CLOSED);
  require_eof(p->fd);
  REQUIRE(!close(p->fd));
  p->fd = -1;
  reap_child(&p->child,0);
}

void plan_post(Facilitator *p, const Ticket *ticket, unsigned serial,
               Step step, ReplyMode mode) {
  p->current = *ticket;
  p->serial = serial;
  p->step = step;
  p->mode = mode;
  p->proof[0] = 0;
  command(p,STUB_PLAN);
  event(p,STUB_ARMED);
}

void on_request(Facilitator *p) {
  event(p,STUB_REQUEST);
}

void before_body(Facilitator *p) {
  REQUIRE(p->mode == HOLD_BODY);
  event(p,STUB_HEADERS);
}

void continue_post(Facilitator *p) {
  REQUIRE(p->mode == HOLD_BODY || p->mode == HOLD_REQUEST);
  command(p,STUB_CONTINUE);
}

static void request_bytes(Facilitator *p, const char *request, size_t size,
                          const char *session) {
  PaymentText expected;
  const char *body = strstr(request,"\r\n\r\n");
  const char *line = p->step == DO_VERIFY ? "POST /verify HTTP/1.1\r\n" :
                                          "POST /settle HTTP/1.1\r\n";
  REQUIRE(body && strlen(request) == size && !strncmp(request,line,strlen(line)));
  body += 4;
  REQUIRE(fixture_exchange(&p->current,&expected) &&
          size == (size_t)(body-request)+expected.len &&
          !memcmp(body,expected.data,expected.len));
  REQUIRE(!strstr(request,"source-sentinel") && !strstr(request,"exposeCutoff") &&
          !strstr(request,"MCP-Session-Id") && !strstr(request,"arguments") &&
          (!session || !session[0] || !strstr(request,session)));
}

void finish_post(Facilitator *p, const char *session) {
  static char request[TEST_HEADER+TEST_BODY+3], reply[110593];
  uint32_t counts[2];
  size_t in, out;
  const char *body;
  event(p,STUB_FINISHED);
  read_exact(p->fd,counts,sizeof counts);
  in = ntohl(counts[0]);
  out = ntohl(counts[1]);
  REQUIRE(in && in < sizeof request && out < sizeof reply);
  read_exact(p->fd,request,in);
  read_exact(p->fd,reply,out);
  record_bytes(JOURNAL_STUB,request,in);
  record_bytes(JOURNAL_STUB,reply,out);
  request[in] = reply[out] = 0;
  request_bytes(p,request,in,session);
  REQUIRE(strlen(reply) == out);
  if (p->mode == DROP || p->mode == DISCONNECT_BEFORE || p->mode == UNTIL_EOF) {
    REQUIRE(!out);
    return;
  }
  body = strstr(reply,"\r\n\r\n");
  REQUIRE(body);
  body += 4;
  if (strlen(body) >= sizeof p->proof) {
    REQUIRE(p->mode == TOO_LARGE);
    return;
  }
  memcpy(p->proof,body,strlen(body)+1);
}

void check_receipt(Facilitator *p) {
  static const char begin[] = "{\"success\":true,\"transaction\":\"0x74";
  char pay[43], tail[180];
  size_t pos = sizeof begin-1;
  int n;
  REQUIRE(p->step == DO_SETTLE && p->totals.consumed == 1 &&
          p->totals.submissions == 1 && p->totals.verifies == 1);
  REQUIRE(!strncmp(p->proof,begin,pos));
  REQUIRE(strspn(p->proof+pos,"0123456789abcdef") == 62);
  REQUIRE(fixture_address(p->current.payer,20,pay,sizeof pay));
  n = snprintf(tail,sizeof tail,"\",\"network\":\"eip155:84532\","
               "\"payer\":\"%s\",\"amount\":\"%u0000\"}",pay,p->current.cents);
  REQUIRE(n > 0 && (size_t)n < sizeof tail && !strcmp(p->proof+pos+62,tail));
}
