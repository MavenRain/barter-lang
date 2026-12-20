#ifndef BARTER_SERVICE_TEST_WIRE_H
#define BARTER_SERVICE_TEST_WIRE_H
#include "checks.h"
#include "../http/payment.h"
#include "../paid/examples.h"

typedef struct {
  uint16_t port;
  char session[33];
} Access;

void negotiate(Access *);
void open_access(Access *);
void confirm_access(const Access *);
void retire_access(Access *);
int call_tool(const Access *, Hop, const char *, const char *, const PaymentText *);
void read_response(int);
void want_offer(Hop, const Ticket *);
void want_base_offer(Hop, const Ticket *);
void want_decline(Hop, const Ticket *, const char *);
void want_bad_price(Hop);
void want_object(Hop, const PaidExpected *, const char *);
void want_error(Hop, const char *, const char *, const char *);
void want_silence(int);
void send_cancel(const Access *, int);
void want_internal(Hop);
void want_busy(Hop);
void want_limit(Hop);
void want_transport(const char *, const char *);
int send_large(const Access *, const char *, const PaymentText *);
void check_prefix(int, const char *, const char *, size_t);
int rpc_send(const Access *, const char *, const char *);
void rpc_expect(int, const char *, const char *);
void rpc_legacy(const Access *, char *, size_t);
int changed_header(const Access *, const PaymentText *, unsigned);
int mixed_payment(const Access *, Hop, const PaymentText *);
#endif
