/* Only the command under test and the public argument types are used.
   These expectations do not depend on either production row provider. */
#define _DARWIN_C_SOURCE
#include "serve/entry.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *const networks[] = {"eip155:8453","eip155:84532"};
static const char *const domains[] = {"USD Coin","USDC"};
/* Public token contracts in the two reviewed networks. Never a payee. */
static const char *const coins[] = {
  "833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  "036CbD53842c5426634e7929541eC2318f3dCF7e"
};
static const ServeTransportPolicy modes[] = {
  {SERVE_HTTPS,0},{SERVE_TEST_LOOPBACK,45673}
};
static char remote[100], local[100], payee[43], selector[13];
static char *words[] = {
  "langc","serve","--price-port","45672","--listen-port","45671",
  "--pay-to",payee,"--profile",selector,"--origin","https://unit.invalid",
  "--facilitator",remote,"--counts","/private/unopened/example",NULL
};
static unsigned char binary[20], asset[2][20];
static const ServeCandidateRows *candidates;
static const ServeReviewedRows *reviews;
static ServeConfig retained;
static unsigned entered, changed, controls, valid;
static void fail(int line) {
  fprintf(stderr,"profile assertion %d at change %u control %u\n",line,changed,controls);
  exit(1);
}
#define REQUIRE(x) do { if (!(x)) fail(__LINE__); } while (0)
#define COUNT(a) (sizeof(a)/sizeof((a)[0]))
#define NWORDS ((int)(COUNT(words)-1))

static void prepare(void) {
  const char hex[] = "0123456789abcdef";
  arc4random_buf(binary,sizeof binary);
  binary[0] = 0xdb;
  payee[0] = '0';
  payee[1] = 'x';
  for (unsigned i=0;i<20;++i) {
    payee[i*2+2] = hex[binary[i]>>4];
    payee[i*2+3] = hex[binary[i]&15];
  }
  payee[42] = 0;
  for (unsigned i=0;i<2;++i) {
    REQUIRE(strlen(coins[i]) == 40);
    for (unsigned j=0;j<20;++j) {
      unsigned octet;
      REQUIRE(sscanf(coins[i]+j*2,"%2x",&octet) == 1 && octet<=255);
      asset[i][j] = (unsigned char)octet;
    }
  }
  int n = snprintf(remote,sizeof remote,"%s://%s.%s/%s","https","edge","invalid","test");
  REQUIRE(n>0 && (size_t)n<sizeof remote);
  n = snprintf(local,sizeof local,"%s://%s:%u","http","127.0.0.1",modes[1].assigned_port);
  REQUIRE(n>0 && (size_t)n<sizeof local);
}

static void separate(const void *a, size_t an, const void *b, size_t bn) {
  uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
  REQUIRE(a && b && an && bn);
  REQUIRE(x<=y ? y-x>=an : x-y>=bn);
}

static int same(McpSpan value, const char *s) {
  return value.data && value.len == strlen(s) && !memcmp(value.data,s,value.len);
}

static const ServeProfileReference *lookup(const ServeProfileReference *const rows[2],
                                            unsigned i) {
  const ServeProfileReference *found = NULL;
  for (unsigned j=0;j<2;++j) {
    REQUIRE(rows[j]);
    if (same(rows[j]->network,networks[i])) {
      REQUIRE(!found);
      found = rows[j];
    }
  }
  REQUIRE(found && found->token.asset.data && found->token.asset.len == 20);
  REQUIRE(!memcmp(found->token.asset.data,asset[i],20) && found->token.decimals == 6);
  REQUIRE(same(found->token.domain_name,domains[i]));
  REQUIRE(same(found->token.domain_version,"2"));
  return found;
}

static void independent(void) {
  REQUIRE(candidates && reviews && candidates->count == 2 && reviews->count == 2);
  separate(candidates,sizeof *candidates,reviews,sizeof *reviews);
  for (unsigned i=0;i<2;++i) {
    const ServeProfileReference *a = lookup(candidates->row,i);
    McpSpan left[] = {a->network,a->token.asset,a->token.domain_name,a->token.domain_version};
    for (unsigned j=0;j<2;++j) {
      const ServeProfileReference *b = lookup(reviews->row,j);
      McpSpan right[] = {b->network,b->token.asset,b->token.domain_name,b->token.domain_version};
      separate(a,sizeof *a,b,sizeof *b);
      for (size_t x=0;x<COUNT(left);++x)
        for (size_t y=0;y<COUNT(right);++y)
          separate(left[x].data,left[x].len,right[y].data,right[y].len);
    }
  }
}

static void zeros(const void *p, size_t n) {
  const unsigned char *s = p;
  for (size_t i=0;i<n;++i) REQUIRE(!s[i]);
}

static void owned(const char *p, size_t len, size_t cap, const char *s) {
  REQUIRE(len == strlen(s) && len<=cap && !memcmp(p,s,len));
  zeros(p+len,cap-len);
}
#define OWN(v,s) owned((v).bytes,(v).len,sizeof (v).bytes,s)

static void check_config(const ServeConfig *cfg, unsigned i, const char *endpoint) {
  static const unsigned char loopback[] = {127,0,0,1};
  REQUIRE(!memcmp(cfg->listen.ipv4,loopback,4) && cfg->listen.port == 45671);
  REQUIRE(!memcmp(cfg->price.ipv4,loopback,4) && cfg->price.port == 45672);
  OWN(cfg->origin,"https://unit.invalid");
  OWN(cfg->facilitator,endpoint);
  OWN(cfg->counts,"/private/unopened/example");
  REQUIRE(!memcmp(cfg->recipient.bytes,binary,20));
  REQUIRE(!memcmp(cfg->profile.asset.bytes,asset[i],20) && cfg->profile.decimals == 6);
  OWN(cfg->profile.network,networks[i]);
  OWN(cfg->profile.domain_name,domains[i]);
  OWN(cfg->profile.domain_version,"2");
}

int serve_start(const ServeConfig *config) {
  REQUIRE(entered < 2);
  check_config(config,entered == 0,remote);
  ++entered;
  retained = *config;
  return 37;
}

#include "mutations.inc"

int main(void) {
  prepare();
  candidates = serve_candidates();
  reviews = serve_references();
  independent();
  for (unsigned i=0;i<2;++i) exercise(i);
  REQUIRE(valid == 2 && changed == 158 && controls == 10);
  independent();
  REQUIRE(serve_command(NWORDS,words) == 2 && !entered);
  words[13] = remote;
  strcpy(selector,"eip155:1");
  REQUIRE(serve_command(NWORDS,words) == 2 && !entered);
  strcpy(selector,networks[1]);
  REQUIRE(serve_command(NWORDS,words) == 37 && entered == 1);
  strcpy(selector,networks[0]);
  check_config(&retained,1,remote);
  REQUIRE(serve_command(NWORDS,words) == 37 && entered == 2);
  memset(payee,0,sizeof payee);
  memset(selector,0,sizeof selector);
  check_config(&retained,0,remote);
  independent();
  REQUIRE(printf("profile valid %u changed %u controls %u entry %u rejected 2\n",
                 valid,changed,controls,entered)>0);
  return fflush(stdout) != 0;
}
