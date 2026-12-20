#ifndef TEST_RESERVATIONS_CONTRACT_H
#define TEST_RESERVATIONS_CONTRACT_H
#include "serve/contracts.h"

typedef struct {
  uint64_t wall_seconds, monotonic_ms;
} ServeMoment;
typedef struct {
  McpSpan network;
  ServeAddress asset, payer;
  unsigned char nonce[32];
  uint64_t after, before;
} ServeIdentity;

typedef enum {
  RES_EMPTY, RES_WORK, RES_SENT, RES_ACCEPTED, RES_DECLINED, RES_UNKNOWN
} ServeReserveState;

typedef struct {
  ServeReserveState state;
  uint64_t serial, after, before, release_ms;
  char network[12];
  size_t network_length;
  ServeAddress asset, payer;
  unsigned char nonce[32];
} ServeReservation;
typedef struct {
  ServeReservation entries[512];
  ServeMoment high;
  uint64_t issued;
  int blocked;
} ServeReservations;
typedef struct {
  unsigned index;
  uint64_t serial;
} ServePermit;
typedef enum {
  RES_ILLEGAL, RES_CLOCK, RES_EXPIRED, RES_BLOCKED, RES_DUPLICATE,
  RES_FULL, RES_GRANTED
} ServeAdmission;

/* Single owner event loop. The first successful submission transition
   consumes the right to submit. Never reuse a stale or cleared permit.
   Ambiguity blocks admission until an out-of-band reconciliation. */
ServeAdmission serve_reserve(ServeReservations *, const ServeIdentity *,
                             ServeMoment, ServePermit *);
int serve_abandon(ServeReservations *, ServePermit);
int serve_submit_once(ServeReservations *, ServePermit, ServeMoment);
int serve_resolve(ServeReservations *, ServePermit, ServeReserveState);

#endif
