/* The gate has a single EIP-712 domain. No environment value or offer
   can change the token, the network or the authorization type. */
#include "sign.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <secp256k1_recovery.h>
#include <string.h>

static int digest(const char *name, const void *p, size_t n, unsigned char out[32]) {
  size_t len = 0;
  return EVP_Q_digest(NULL,name,NULL,p,n,out,&len) == 1 && len == 32;
}

static int keccak(const void *p, size_t n, unsigned char out[32]) {
  return digest("KECCAK-256",p,n,out);
}

static int digit(unsigned char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

int unhex(const char *text, unsigned char *bytes, size_t len) {
  if (strlen(text) != 2*len) return 0;
  for (size_t i = 0; i < len; ++i) {
    int a = digit(text[2*i]), b = digit(text[2*i+1]);
    if (a < 0 || b < 0) return 0;
    bytes[i] = (unsigned char)(16*a+b);
  }
  return 1;
}

/* Accept plain hexadecimal or verify a mixed-case EIP-55 checksum. */
int parse_address(const char *text, unsigned char address[20]) {
  char lower[43];
  unsigned char hash[32];
  int has_upper = 0, has_lower = 0;
  if (strncmp(text,"0x",2) || !unhex(text+2,address,20) ||
      !memcmp(address,(unsigned char[20]){0},20) ||
      !fixture_address(address,20,lower,sizeof lower)) return 0;
  for (size_t i = 2; i < 42; ++i) {
    if (text[i] >= 'a' && text[i] <= 'f') has_lower = 1;
    if (text[i] >= 'A' && text[i] <= 'F') has_upper = 1;
  }
  if (!has_upper || !has_lower) return 1;
  if (!keccak(lower+2,40,hash)) return 0;
  for (size_t i = 0; i < 40; ++i) {
    unsigned flag = hash[i/2] & (i%2 ? 8u : 128u);
    if (lower[2+i] >= 'a' && !!flag != (text[2+i] != lower[2+i])) return 0;
  }
  return 1;
}

static void word(unsigned char dst[32], uint64_t value) {
  for (unsigned i = 0; i < 8; ++i) {
    dst[31-i] = (unsigned char)value;
    value >>= 8;
  }
}

static int typed_hash(const Ticket *t, unsigned char out[32]) {
  static const char domain[] =
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";
  static const char transfer[] =
    "TransferWithAuthorization(address from,address to,uint256 value,"
    "uint256 validAfter,uint256 validBefore,bytes32 nonce)";
  unsigned char d[5][32] = {{0}}, a[7][32] = {{0}}, message[66] = {0x19,0x01};
  if (!keccak(domain,sizeof domain-1,d[0]) || !keccak("USDC",4,d[1]) ||
      !keccak("2",1,d[2]) || !unhex(&TEST_ASSET[2],d[4]+12,20) ||
      !keccak(transfer,sizeof transfer-1,a[0])) return 0;
  word(d[3],84532);
  memcpy(a[1]+12,t->payer,20);
  memcpy(a[2]+12,t->payee,20);
  word(a[3],(uint64_t)t->cents*10000);
  word(a[4],t->after);
  word(a[5],t->before);
  memcpy(a[6],t->nonce,32);
  return keccak(d,sizeof d,message+2) && keccak(a,sizeof a,message+34) &&
         keccak(message,sizeof message,out);
}

static int address_of(const secp256k1_pubkey *pub, unsigned char address[20]) {
  unsigned char serialized[65], hash[32];
  size_t len = sizeof serialized;
  if (!secp256k1_ec_pubkey_serialize(secp256k1_context_static,serialized,&len,pub,
                                      SECP256K1_EC_UNCOMPRESSED) ||
      len != 65 || serialized[0] != 4 || !keccak(serialized+1,64,hash)) return 0;
  memcpy(address,hash+12,20);
  return 1;
}

static secp256k1_context *new_context(void) {
  unsigned char seed[32];
  secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
  if (ctx && (RAND_priv_bytes(seed,sizeof seed) != 1 ||
              !secp256k1_context_randomize(ctx,seed))) {
    secp256k1_context_destroy(ctx);
    ctx = NULL;
  }
  OPENSSL_cleanse(seed,sizeof seed);
  return ctx;
}

int payer_address(const PayerKey *key, unsigned char address[20]) {
  secp256k1_context *ctx = new_context();
  secp256k1_pubkey pub;
  int ok = ctx && secp256k1_ec_pubkey_create(ctx,&pub,key->bytes) &&
           address_of(&pub,address);
  if (ctx) secp256k1_context_destroy(ctx);
  return ok;
}

static int sign_transfer(Authorization *payment, const PayerKey *key) {
  secp256k1_context *ctx = new_context();
  secp256k1_ecdsa_recoverable_signature signature;
  int recovery;
  unsigned char hash[32];
  int ok = ctx && typed_hash(&payment->terms,hash) &&
    secp256k1_ecdsa_sign_recoverable(ctx,&signature,hash,key->bytes,NULL,NULL) &&
    secp256k1_ecdsa_recoverable_signature_serialize_compact(
      ctx,payment->signature,&recovery,&signature) &&
    (recovery == 0 || recovery == 1);
  if (ok) payment->signature[64] = (unsigned char)(27+recovery);
  if (ctx) secp256k1_context_destroy(ctx);
  return ok;
}

static int signer_matches(const Authorization *payment) {
  const secp256k1_context *ctx = secp256k1_context_static;
  secp256k1_ecdsa_recoverable_signature signature;
  secp256k1_ecdsa_signature ordinary;
  secp256k1_pubkey pub;
  unsigned char hash[32], recovered[20];
  int recovery = payment->signature[64]-27;
  return (recovery == 0 || recovery == 1) && typed_hash(&payment->terms,hash) &&
    secp256k1_ecdsa_recoverable_signature_parse_compact(ctx,&signature,payment->signature,recovery) &&
    secp256k1_ecdsa_recover(ctx,&pub,&signature,hash) &&
    secp256k1_ecdsa_recoverable_signature_convert(ctx,&ordinary,&signature) &&
    secp256k1_ecdsa_verify(ctx,&ordinary,hash,&pub) &&
    address_of(&pub,recovered) && !memcmp(recovered,payment->terms.payer,20);
}

static int allowed(const Ticket *t) {
  return t->tool == EXAMPLE_EXPLAIN && t->carrier == VIA_DIRECT &&
    t->height == 0 && t->cents == 1 &&
    !t->omit_method && !t->omit_flow && !t->omit_resource &&
    memcmp(t->payee,(unsigned char[20]){0},20) && memcmp(t->payer,t->payee,20);
}

int authentic(const Authorization *payment, uint64_t now) {
  const Ticket *t = &payment->terms;
  return allowed(t) && t->after < now && now < t->before &&
    t->before-t->after == 110 && memcmp(t->nonce,(unsigned char[32]){0},32) &&
    signer_matches(payment);
}

int authorize(Authorization *payment, const PayerKey *key, uint64_t now) {
  Ticket *t = &payment->terms;
  unsigned char expected[20];
  if (!allowed(t) || now < 60 || now > UINT64_MAX-50 || t->after || t->before ||
      !payer_address(key,expected) || memcmp(expected,t->payer,20)) return 0;
  t->after = now-60;
  t->before = now+50;
  return RAND_bytes(t->nonce,sizeof t->nonce) == 1 &&
    memcmp(t->nonce,(unsigned char[32]){0},32) &&
    sign_transfer(payment,key) && authentic(payment,now);
}

#ifdef X402_SELF_TEST
/* Foundry cast 0.3.0, EIP-712 typed data, expired at 1700000050.
   Compare SHA-256 of cast's lowercase 0x-prefixed line including LF.
   No fixture secret or signature is part of the public executable. */
int signing_vectors(void) {
  Authorization p = {0}, changed, live = {0};
  PayerKey example = {{0}};
  Ticket *t = &p.terms;
  unsigned char hash[32], answer[32];
  char line[134];
  example.bytes[31] = 1;
  t->carrier = VIA_DIRECT;
  t->tool = EXAMPLE_EXPLAIN;
  t->cents = 1;
  t->after = 1699999995;
  t->before = 1700000050;
  memset(t->payee,0xd2,20);
  for (unsigned i = 0; i < 32; ++i) t->nonce[i] = (unsigned char)i;
  if (!unhex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",answer,32) ||
      !keccak("",0,hash) || memcmp(answer,hash,32) ||
      !payer_address(&example,t->payer) || !sign_transfer(&p,&example) ||
      !signer_matches(&p) || authentic(&p,1700000000) ||
      !fixture_address(p.signature,65,line,sizeof line)) return 0;
  line[132] = '\n';
  if (!unhex("82e66e68e3d003b1f7e00ef8ee3828935e56d58aadbe18dfab5efed9a202afd7",answer,32) ||
      !digest("SHA256",line,133,hash) || memcmp(answer,hash,32)) return 0;
  live.terms.carrier = VIA_DIRECT;
  live.terms.tool = EXAMPLE_EXPLAIN;
  live.terms.cents = 1;
  memcpy(live.terms.payer,t->payer,20);
  memcpy(live.terms.payee,t->payee,20);
  if (!authorize(&live,&example,1700000000) ||
      live.terms.after != 1699999940 || live.terms.before != 1700000050 ||
      !authentic(&live,1700000000) || authentic(&live,live.terms.after) ||
      authentic(&live,live.terms.before)) return 0;
  for (int i = 0; i < 7; ++i) {
    changed = p;
    switch (i) {
      case 0: ++changed.terms.payer[0]; break;
      case 1: ++changed.terms.payee[19]; break;
      case 2: ++changed.terms.cents; break;
      case 3: ++changed.terms.after; break;
      case 4: ++changed.terms.before; break;
      case 5: ++changed.terms.nonce[31]; break;
      default: changed.signature[64] ^= 1; break;
    }
    if (signer_matches(&changed)) return 0;
  }
  return 1;
}
#endif
