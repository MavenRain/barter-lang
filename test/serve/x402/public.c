/* Required public row. No stub selector, fixture signer or retry path. */
#include "row.h"
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

int main(void) {
  const char *dir = getenv("BARTER_X402_DIR");
  Inputs inputs = {.dir = -1};
  Local local = {0};
  PayerKey key = {{0}};
  Authorization payment = {0};
  Reply reply;
  char nonce[67], tx[67];
  int claimed = 0;
  const char *error = "missing BARTER_X402_DIR for the one-attempt Base Sepolia test";
  if (!dir || !*dir) goto done;
  error = "invalid private inputs, approval or previous attempt (see test/serve/BUILD.md)";
  if (!initialize() || !read_inputs(&inputs,dir)) goto done;
  error = "invalid signing input or payer mismatch";
  if (!load_key(&inputs,&key)) goto done;
  OPENSSL_cleanse(&key,sizeof key);
  error = "local price host or payment service unavailable";
  if (!spawn_services(&local,&inputs,dir)) goto done;
  error = "missing or changed genesis quote, head or payment terms";
  if (!unpaid(&local,&inputs,&payment)) goto done;
  error = support_error(inputs.base);
  if (error) goto done;
  error = "changed signing input or payer mismatch";
  if (!load_key(&inputs,&key)) goto done;
  error = "local services or approved genesis terms changed";
  if (!running(&local) || !price_is(local.price_port,GENESIS_PRICE)) goto done;
  error = "cannot claim this approval once";
  if (!claim(inputs.dir)) goto done;
  claimed = 1;
  error = "could not produce and verify the authorization locally";
  time_t now = time(NULL);
  if (now <= 0 || !authorize(&payment,&key,(uint64_t)now)) goto done;
  OPENSSL_cleanse(&key,sizeof key);
  error = "cannot retain reconciliation data or services stopped";
  if (!fixture_address(payment.terms.nonce,32,nonce,sizeof nonce) ||
      !remember(inputs.dir,"nonce",nonce) || !running(&local)) goto done;
  error = "paid reply lost or malformed, settlement may have been submitted";
  if (!exchange(local.server_port,&payment,&reply)) goto done;
  error = "payment rejected or requoted";
  if (reply.status == 402) goto done;
  error = "REFUSE_DIV answer or settlement not confirmed";
  if (!confirmed(&reply,&payment.terms,tx)) goto done;
  error = "cannot retain the confirmed transaction";
  if (!remember(inputs.dir,"transaction",tx)) goto done;
  error = "delivery or local settlement record incomplete";
  if (!stop_services(&local,0) || !check_counts(&local,PAID)) goto done;
  error = NULL;
done:
  OPENSSL_cleanse(&key,sizeof key);
  OPENSSL_cleanse(&payment,sizeof payment);
  if (inputs.dir >= 0 && close(inputs.dir)) error = "private input close failed";
  if (!dispose(&local)) {
    fputs("x402 public: service did not exit cleanly or cleanup failed\n",stderr);
    if (!error) error = "local service cleanup failed";
  }
  if (interrupted) error = "interrupted";
  if (error) {
    fprintf(stderr,"x402 public FAIL: %s\n",error);
    if (claimed) fputs("Approval consumed. Stop and reconcile privately. Never resubmit.\n",stderr);
    return 1;
  }
  puts("x402 public PASS eip155:84532 exact 10000 REFUSE_DIV confirmed, private receipt saved");
  return 0;
}
