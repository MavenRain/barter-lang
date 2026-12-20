#include "serve/entry.h"

/* USDC contracts and typed-data domains from the x402 Go asset list
   at 60254227619f7a4e9d4462db1d40e31f23f813fa. The recipient and
   selector must both come from the command line. */
static const struct {
  char chain[13], contract[21], domain[9], version[2];
} assets[] = {
  {"eip155:8453",
   "\x83\x35\x89\xfc\xd6\xed\xb6\xe0\x8f\x4c\x7c\x32\xd4\xf7\x1b\x54\xbd\xa0\x29\x13",
   "USD Coin","2"},
  {"eip155:84532",
   "\x03\x6c\xbd\x53\x84\x2c\x54\x26\x63\x4e\x79\x29\x54\x1e\xc2\x31\x8f\x3d\xcf\x7e",
   "USDC","2"}
};

static const ServeProfileReference mainnet = {
  {assets[0].chain,11},
  {{assets[0].contract,20},6,{assets[0].domain,8},{assets[0].version,1}}
};
static const ServeProfileReference testnet = {
  {assets[1].chain,12},
  {{assets[1].contract,20},6,{assets[1].domain,4},{assets[1].version,1}}
};

const ServeCandidateRows *serve_candidates(void) {
  static const ServeCandidateRows available = {2,{&mainnet,&testnet}};
  return &available;
}
