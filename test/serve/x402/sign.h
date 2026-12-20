#ifndef BARTER_X402_SIGN_H
#define BARTER_X402_SIGN_H

#include "../integration/test/http/payment.h"

#define TEST_NETWORK "eip155:84532"
#define TEST_ORIGIN "https://author.invalid"
#define TEST_ASSET "0x036CbD53842c5426634e7929541eC2318f3dCF7e"

typedef struct { unsigned char bytes[32]; } PayerKey;
typedef struct {
  Ticket terms;
  unsigned char signature[65];
} Authorization;

int unhex(const char *text, unsigned char *bytes, size_t len);
int parse_address(const char *text, unsigned char address[20]);
int payer_address(const PayerKey *key, unsigned char address[20]);
int authorize(Authorization *payment, const PayerKey *key, uint64_t now);
int authentic(const Authorization *payment, uint64_t now);
#ifdef X402_SELF_TEST
int signing_vectors(void);
#endif

#endif
