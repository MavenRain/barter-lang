#include "serve/reservations.h"
#include <string.h>

#define CAPACITY(t) (sizeof (t)->entries / sizeof (t)->entries[0])

static int identity_valid(const ServeIdentity *key) {
  static const ServeAddress empty = {{0}};
  if (!key || !key->network.data || key->after >= key->before ||
      !memcmp(key->payer.bytes, empty.bytes, sizeof empty.bytes) ||
      !memcmp(key->asset.bytes, empty.bytes, sizeof empty.bytes)) return 0;
  return (key->network.len == 11 && !memcmp(key->network.data, "eip155:8453", 11)) ||
         (key->network.len == 12 && !memcmp(key->network.data, "eip155:84532", 12));
}

static int identity_matches(const ServeReservation *r, const ServeIdentity *k) {
  return r->network_length == k->network.len &&
         !memcmp(r->network, k->network.data, k->network.len) &&
         !memcmp(r->asset.bytes, k->asset.bytes, sizeof r->asset.bytes) &&
         !memcmp(r->payer.bytes, k->payer.bytes, sizeof r->payer.bytes) &&
         !memcmp(r->nonce, k->nonce, sizeof r->nonce);
}

static int clock_ok(ServeReservations *table, ServeMoment now) {
  if (now.wall_seconds < table->high.wall_seconds ||
      now.monotonic_ms < table->high.monotonic_ms) return 0;
  table->high = now;
  return 1;
}

static int reusable(const ServeReservation *r, ServeMoment now) {
  return r->state == RES_EMPTY ||
         ((r->state == RES_ACCEPTED || r->state == RES_DECLINED) &&
          now.wall_seconds >= r->before && now.monotonic_ms >= r->release_ms);
}

ServeAdmission serve_reserve(ServeReservations *table, const ServeIdentity *key,
                             ServeMoment now, ServePermit *permit) {
  unsigned i, slot = 0;
  ServeReservation *entry = NULL;
  uint64_t ms;
  if (!permit) return RES_ILLEGAL;
  *permit = (ServePermit){0};
  if (!table || !identity_valid(key)) return RES_ILLEGAL;
  if (table->blocked) return RES_BLOCKED;
  if (!clock_ok(table, now)) return RES_CLOCK;
  if (now.wall_seconds <= key->after || now.wall_seconds >= key->before ||
      key->before - now.wall_seconds > 60) return RES_EXPIRED;
  ms = (key->before - now.wall_seconds) * 1000;
  if (now.monotonic_ms > UINT64_MAX - ms) return RES_CLOCK;
  for (i = 0; i < CAPACITY(table); ++i) {
    ServeReservation *r = &table->entries[i];
    if (reusable(r, now)) {
      if (!entry) {
        slot = i;
        entry = r;
      }
    } else if (identity_matches(r, key)) {
      return RES_DUPLICATE;
    }
  }
  if (!entry || table->issued == UINT64_MAX) return RES_FULL;
  *entry = (ServeReservation){0};
  entry->serial = ++table->issued;
  entry->after = key->after;
  entry->before = key->before;
  entry->release_ms = now.monotonic_ms + ms;
  memcpy(entry->network, key->network.data, key->network.len);
  entry->network_length = key->network.len;
  entry->asset = key->asset;
  entry->payer = key->payer;
  memcpy(entry->nonce, key->nonce, sizeof entry->nonce);
  entry->state = RES_WORK;
  *permit = (ServePermit){slot, entry->serial};
  return RES_GRANTED;
}

static ServeReservation *owned(ServeReservations *table, ServePermit p,
                                ServeReserveState expected) {
  ServeReservation *r;
  if (!table || !p.serial || p.index >= CAPACITY(table)) return NULL;
  r = &table->entries[p.index];
  return r->state == expected && r->serial == p.serial ? r : NULL;
}

int serve_abandon(ServeReservations *table, ServePermit p) {
  ServeReservation *r = owned(table, p, RES_WORK);
  if (!r) return 0;
  *r = (ServeReservation){0};
  return 1;
}

int serve_submit_once(ServeReservations *table, ServePermit p, ServeMoment now) {
  ServeReservation *r = owned(table, p, RES_WORK);
  if (!r || table->blocked || !clock_ok(table, now) ||
      now.wall_seconds <= r->after || now.wall_seconds >= r->before ||
      now.monotonic_ms >= r->release_ms) return 0;
  r->state = RES_SENT;
  return 1;
}

int serve_resolve(ServeReservations *table, ServePermit p, ServeReserveState verdict) {
  ServeReservation *r = owned(table, p, RES_SENT);
  if (!r || (verdict != RES_ACCEPTED && verdict != RES_DECLINED &&
             verdict != RES_UNKNOWN)) return 0;
  r->state = verdict;
  if (verdict == RES_UNKNOWN) table->blocked = 1;
  return 1;
}
