/* Link this client alone before the service loop exists. Reuse the same
   checks after linking the real service objects. No fake implementation. */
#include "serve/counts.h"
#include <stdio.h>
#include <string.h>

int serve_loop(int, const ServeConfig *, const ServeTransportPolicy *, CountLog *);

static ServeConfig config, copy;
static CountLog book, original;
static ServeTransportPolicy policy = {SERVE_HTTPS,0};

static int refused(int listener, const ServeConfig *cfg,
                   const ServeTransportPolicy *mode, CountLog *log) {
  return serve_loop(listener,cfg,mode,log) == 1 &&
         !memcmp(&config,&copy,sizeof config) &&
         !memcmp(&book,&original,sizeof book) &&
         policy.transport == SERVE_HTTPS && policy.assigned_port == 0;
}

int main(void) {
  book.fd = -1;
  book.state = COUNT_CLOSED;
  memcpy(&original,&book,sizeof original);
  memcpy(&copy,&config,sizeof copy);
  if (!refused(-1,NULL,NULL,NULL) || !refused(-1,&config,&policy,&book) ||
      !refused(0,NULL,&policy,&book) || !refused(0,&config,NULL,&book) ||
      !refused(0,&config,&policy,NULL) || !refused(0,&config,&policy,&book))
    return 1;
  return puts("loop invalid entry 6 unchanged 6") < 0;
}
