#define _DARWIN_C_SOURCE
#include "stub.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

static int disposable(const Ticket *t) {
  unsigned i;
  if (!t || t->payer[0] != 0xb1 || t->payee[0] != 0xd2 || t->nonce[0] != 0x53 ||
      t->tool < EXAMPLE_CHECK || t->tool > EXAMPLE_LAW ||
      (t->carrier != VIA_DIRECT && t->carrier != VIA_MCP) ||
      !t->cents || t->cents > 20 || t->before <= t->after ||
      t->omit_method > 1 || t->omit_resource > 1 || t->omit_flow > 1 ||
      t->dummy[64] != 0xfa) return 0;
  for (i=0; i<64; ++i) if (t->dummy[i]) return 0;
  return 1;
}

int stub_enroll(Stub *s, const Ticket *t, uint64_t now, unsigned serial) {
  if (!s || !disposable(t) || !serial || s->serial || s->armed || s->spent)
    return 0;
  s->expected = *t;
  s->serial = serial;
  s->now = now;
  return 1;
}

int stub_arm(Stub *s, Step step, ReplyMode mode, uint64_t now) {
  if (!s || !s->serial || s->armed || mode < PLAIN || mode >= FAULT_LIMIT ||
      (step != DO_VERIFY && step != DO_SETTLE) ||
      s->totals.verifies+s->totals.submissions >= 256) return 0;
  s->step = step;
  s->mode = mode;
  s->now = now;
  s->armed = 1;
  return 1;
}

#include "reply.inc"

int stub_decide(Stub *s, Step step, const unsigned char *data, size_t n, StubReply *out) {
  const Ticket *t;
  int good;
  if (!s || !out || !s->armed || s->step != step) return 0;
  s->armed = 0;
  t = &s->expected;
  if (step == DO_VERIFY) ++s->totals.verifies;
  else ++s->totals.submissions;
  good = stub_valid(t,data,n);
  if (!good) ++s->totals.invalid;
  if (good && s->verified_len &&
      (n != s->verified_len || memcmp(s->verified,data,n))) {
    ++s->totals.different;
    good = 0;
  }
  good = good && !s->spent && t->after < s->now && s->now < t->before &&
         t->before-s->now <= 60 && s->mode != REJECT && s->mode != UPSTREAM_SECRET;
  if (good) {
    ++s->totals.accepted;
    if (step == DO_SETTLE) {
      /* This state transition precedes every reply and drop barrier. */
      ++s->totals.consumed;
      s->spent = 1;
    } else if (!s->verified_len) {
      memcpy(s->verified,data,n);
      s->verified_len = n;
    }
  } else ++s->totals.denied;
  return make_reply(s,step,good,out);
}
