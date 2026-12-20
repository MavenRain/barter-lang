#ifndef BARTER_TEST_PAYMENT_H
#define BARTER_TEST_PAYMENT_H
#include "../fixtures/disposable.h"

typedef struct {
  char data[TEST_BODY+1];
  size_t len;
} PaymentText;

/* Independent client fixtures. Origin and payment fields are generated
   here, never by importing a service or stub serializer. */
int fixture_ticket(Ticket *, Carrier, ExampleTool, uint64_t, unsigned, uint64_t);
int fixture_payload(const Ticket *, PaymentText *);
int fixture_signed_payload(const Ticket *, const unsigned char signature[65], PaymentText *);
int fixture_exchange(const Ticket *, PaymentText *);
int fixture_offer(const Ticket *, PaymentText *);
int fixture_address(const unsigned char *, size_t, char *, size_t);
#endif
