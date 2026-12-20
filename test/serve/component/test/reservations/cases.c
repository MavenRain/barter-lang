/* Single-owner reservation table. No network, payment scheme, RPC,
   signature, key generation, worker or durable storage involved. */
#include "contract.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define AT(w,m) (ServeMoment){w,m}
#define SPAN(s) (McpSpan){s,sizeof(s)-1}
#define CHECK(x) do { if (!(x)) { \
  fprintf(stderr,"reservation case %s:%d admission %u\n",__FILE__,__LINE__,calls); \
  exit(1); \
} } while (0)
static ServeReservations book;
static ServePermit issued[512];
static unsigned calls, grants, duplicates, resolved, submitted, released;
static unsigned full, held, clocks, wrong, late;
static const ServeMoment start = {1000, 5000};

static ServeIdentity identity(unsigned i) {
  ServeIdentity id;
  memset(&id,0,sizeof id);
  id.network = SPAN("eip155:84532");
  id.asset.bytes[0] = 0x81;
  id.payer.bytes[0] = 0xaa;
  id.nonce[0] = 0xbb;
  id.nonce[30] = (unsigned char)(i >> 8);
  id.nonce[31] = (unsigned char)i;
  id.after = 995;
  id.before = 1050;
  return id;
}

static unsigned in_state(ServeReserveState target) {
  unsigned n = 0;
  for (size_t i=0; i<512; ++i) if (book.entries[i].state == target) ++n;
  return n;
}

static void intact(ServePermit p, ServeReserveState state) {
  CHECK(p.index < 512 && p.serial);
  CHECK(book.entries[p.index].state == state && book.entries[p.index].serial == p.serial);
}

static ServePermit request(ServeIdentity id, ServeMoment now, ServeAdmission want) {
  ServePermit out = {513,42};
  ++calls;
  CHECK(serve_reserve(&book,&id,now,&out) == want);
  if (want == RES_GRANTED) {
    ++grants;
    intact(out,RES_WORK);
    ServeReservation *r = &book.entries[out.index];
    CHECK(r->network_length == id.network.len && id.network.len <= sizeof r->network &&
          !memcmp(r->network,id.network.data,id.network.len) &&
          !memcmp(r->asset.bytes,id.asset.bytes,20) && !memcmp(r->payer.bytes,id.payer.bytes,20) &&
          !memcmp(r->nonce,id.nonce,32) && r->after == id.after && r->before == id.before);
  } else {
    CHECK(!out.serial && !out.index);
    switch (want) {
      case RES_ILLEGAL: ++wrong; break;
      case RES_CLOCK: ++clocks; break;
      case RES_EXPIRED: ++late; break;
      case RES_BLOCKED: ++held; break;
      case RES_DUPLICATE: ++duplicates; break;
      case RES_FULL: ++full; break;
      case RES_GRANTED: CHECK(0); break;
    }
  }
  return out;
}

static void abandon(ServePermit p) {
  CHECK(serve_abandon(&book,p));
  ++released;
  CHECK(!serve_abandon(&book,p) && book.entries[p.index].state == RES_EMPTY);
}

static void send_once(ServePermit p, ServeMoment now) {
  CHECK(serve_submit_once(&book,p,now));
  ++submitted;
  CHECK(!serve_submit_once(&book,p,now) && !serve_abandon(&book,p));
  intact(p,RES_SENT);
}

static void settle(ServePermit p, ServeReserveState verdict) {
  CHECK(serve_resolve(&book,p,verdict));
  ++resolved;
  CHECK(!serve_resolve(&book,p,RES_ACCEPTED) && !serve_abandon(&book,p));
  intact(p,verdict);
}

#include "identity.inc"
#include "capacity.inc"
#include "bounds.inc"

int main(void) {
  identity_checks();
  stale();
  ambiguity();
  capacity();
  discontinuity();
  boundaries();
  CHECK(calls == 1065 && grants == 526 && duplicates == 519 && held == 3);
  CHECK(resolved == 516 && submitted == resolved && released == 10);
  CHECK(grants == resolved + released);
  printf("reservations %u granted %u duplicates %u submitted %u abandoned %u\n",
         calls,grants,duplicates,submitted,released);
  return ferror(stdout) || fflush(stdout) != 0;
}
