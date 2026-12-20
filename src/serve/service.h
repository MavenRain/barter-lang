#ifndef BARTER_SERVE_SERVICE_H
#define BARTER_SERVE_SERVICE_H
#include "serve/counts.h"

/* The production command fixes the transport to HTTPS. The caller owns
   the configuration and the clean authoring process across this call. */
int serve_service(const ServeConfig *, const ServeTransportPolicy *);
int serve_loop(int listener, const ServeConfig *, const ServeTransportPolicy *,
               CountLog *);
int serve_listening(void);
#endif
