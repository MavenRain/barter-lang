#include "serve/entry.h"

/* Independently transcribed from Circle's Base and Base Sepolia USDC
   addresses and unit definition. Network IDs are from Base. Domain
   labels and versions are from the x402 TypeScript asset registry. */
static const unsigned char base_contract[] = {
  131,53,137,252,214,237,182,224,143,76,124,50,212,247,27,84,189,160,41,19
};
static const unsigned char sepolia_contract[] = {
  3,108,189,83,132,44,84,38,99,78,121,41,84,30,194,49,143,61,207,126
};
static const char base_chain[] = "eip155:8453";
static const char base_name[] = "USD Coin";
static const char sepolia_chain[] = "eip155:84532";
static const char sepolia_name[] = "USDC";
static const char reviewed_version[] = "2";

#define TEXT_SPAN(s) {s,sizeof(s)-1}
static const ServeProfileReference reviewed_base = {
  TEXT_SPAN(base_chain),
  {{(const char *)base_contract,sizeof base_contract},6,
   TEXT_SPAN(base_name),TEXT_SPAN(reviewed_version)}
};
static const ServeProfileReference reviewed_sepolia = {
  TEXT_SPAN(sepolia_chain),
  {{(const char *)sepolia_contract,sizeof sepolia_contract},6,
   TEXT_SPAN(sepolia_name),TEXT_SPAN(reviewed_version)}
};
#undef TEXT_SPAN

const ServeReviewedRows *serve_references(void) {
  static const ServeReviewedRows reviewed = {2,{&reviewed_base,&reviewed_sepolia}};
  return &reviewed;
}
