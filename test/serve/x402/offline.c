#define _DARWIN_C_SOURCE
#include "peer.h"
#include <fcntl.h>
#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"x402 offline failed at %d\n",__LINE__); return 0; } } while (0)

static int absent(const char *dir) {
  Inputs in = {.dir = -1};
  if (!read_inputs(&in,dir)) return 1;
  close(in.dir);
  return 0;
}

static int replace(int dir, const char *name, const char *value) {
  return !unlinkat(dir,name,0) && remember(dir,name,value);
}

static int inputs_test(const char *path, int dir, const Inputs *test, const PayerKey *key) {
  char payer[43], base[128], raw[67], bad[180];
  PayerKey loaded = {{0}};
  Inputs in = {.dir = -1};
  snprintf(base,sizeof base,"%s://%s.%s/%s","https","unused","invalid","v2");
  CHECK(absent(path));
  CHECK(fixture_address(test->payer,20,payer,sizeof payer));
  CHECK(fixture_address(key->bytes,32,raw,sizeof raw));
  CHECK(remember(dir,"facilitator",base) && remember(dir,"payer",payer));
  CHECK(remember(dir,"pay-to",test->recipient) && remember(dir,"payer.key",raw));
  CHECK(absent(path));
  CHECK(remember(dir,"approval","eip155:8453 exact USDC 10000 1 POST /explain REFUSE_DIV"));
  CHECK(absent(path));
  CHECK(replace(dir,"approval","eip155:84532 exact USDC 10001 1 POST /explain REFUSE_DIV"));
  CHECK(absent(path));
  CHECK(replace(dir,"approval","eip155:84532 exact USDC 10000 2 POST /explain REFUSE_DIV"));
  CHECK(absent(path));
  CHECK(replace(dir,"approval",APPROVAL "\nextra") && absent(path));
  CHECK(replace(dir,"approval",APPROVAL));
  CHECK(fchmodat(dir,"payer.key",0640,0) == 0 && absent(path));
  CHECK(fchmodat(dir,"payer.key",0600,0) == 0);
  CHECK(!linkat(dir,"payer.key",dir,"link",0) && absent(path) && !unlinkat(dir,"link",0));
  CHECK(!unlinkat(dir,"payer.key",0) && !symlinkat("payer",dir,"payer.key") && absent(path));
  CHECK(replace(dir,"payer.key",raw));
  CHECK(replace(dir,"pay-to","0x0") && absent(path));
  CHECK(replace(dir,"pay-to",payer) && absent(path));
  CHECK(replace(dir,"pay-to",test->recipient));
  static const char *const suffixes[] = {"/verify","/settle","/","?test","#test","/../other"};
  for (size_t i = 0; i < sizeof suffixes/sizeof *suffixes; ++i) {
    snprintf(bad,sizeof bad,"%s%s",base,suffixes[i]);
    CHECK(replace(dir,"facilitator",bad) && absent(path));
  }
  snprintf(bad,sizeof bad,"http%s",base+5);
  CHECK(replace(dir,"facilitator",bad) && absent(path));
  snprintf(bad,sizeof bad,"https://user@%s",base+8);
  CHECK(replace(dir,"facilitator",bad) && absent(path));
  CHECK(replace(dir,"facilitator",base) && read_inputs(&in,path));
  CHECK(!memcmp(in.payer,test->payer,20) && !memcmp(in.payee,test->payee,20));
  CHECK(replace(dir,"payer.key","bad") && !load_key(&in,&loaded));
  CHECK(replace(dir,"payer.key",raw));
  in.payer[0] ^= 1;
  CHECK(!load_key(&in,&loaded));
  in.payer[0] ^= 1;
  CHECK(load_key(&in,&loaded) && !memcmp(&loaded,key,sizeof loaded));
  OPENSSL_cleanse(&loaded,sizeof loaded);
  OPENSSL_cleanse(raw,sizeof raw);
  CHECK(remember(dir,"nonce","previous") && absent(path) && !claim(in.dir) &&
        !unlinkat(dir,"nonce",0));
  CHECK(remember(dir,"transaction","previous") && absent(path) && !claim(in.dir) &&
        !unlinkat(dir,"transaction",0));
  CHECK(claim(in.dir) && !claim(dir) && absent(path));
  CHECK(!close(in.dir));
  return 1;
}

static int files(const char *parent, const Inputs *test, const PayerKey *key) {
  char path[1025], cwd[1025], bad_dir[1025];
  const char *const names[] = {"link","payer.key","payer","pay-to","facilitator","approval",
                               "attempt","nonce","transaction"};
  CHECK(getcwd(cwd,sizeof cwd) && trusted_directory(cwd,0) < 0);
  CHECK(absent(NULL) && absent("") && absent("relative"));
  int dir = trusted_directory(parent,0);
  CHECK(dir >= 0 && !close(dir));
  int n = snprintf(path,sizeof path,"%s/.barter-inputs.XXXXXXXX",parent);
  CHECK(n > 0 && (size_t)n < PATH_MAX && (size_t)n < sizeof path && mkdtemp(path));
  dir = trusted_directory(path,1);
  int ok = dir >= 0 && inputs_test(path,dir,test,key);
  if (dir >= 0) {
    int m = snprintf(bad_dir,sizeof bad_dir,"%s/bad dir",path);
    if (m > 0 && (size_t)m < PATH_MAX && (size_t)m < sizeof bad_dir &&
        !mkdirat(dir,"bad dir",0700)) {
      if (trusted_directory(bad_dir,1) >= 0) ok = 0;
      if (unlinkat(dir,"bad dir",AT_REMOVEDIR)) ok = 0;
    } else ok = 0;
    for (size_t i = 0; i < sizeof names/sizeof *names; ++i) unlinkat(dir,names[i],0);
    if (close(dir)) ok = 0;
  }
  return !rmdir(path) && ok;
}

static int capability_tests(void) {
  char checksum[] = TEST_ASSET;
  unsigned char address[20];
  CHECK(parse_address(checksum,address));
  checksum[5] = 'c';
  CHECK(!parse_address(checksum,address));
  static const char *const cases[] = {
    "{\"x402Version\":2,\"scheme\":\"exact\",\"network\":\"eip155:84532\"}",
    "{\"x402Version\":2,\"scheme\":\"exact\",\"network\":\"eip155:84532\","
    "\"extra\":{\"assetTransferMethod\":\"eip3009\",\"paymentFlow\":\"authorization\","
    "\"name\":\"USDC\",\"version\":\"2\",\"asset\":\"" TEST_ASSET "\"}}",
    "{\"x402Version\":2,\"scheme\":\"exact\",\"network\":\"eip155:84532\","
    "\"extra\":{\"name\":\"USD Coin\"}}",
    "{\"x402Version\":2,\"scheme\":\"exact\",\"network\":\"eip155:84532\","
    "\"extra\":{\"version\":\"1\"}}",
    "{\"x402Version\":2,\"scheme\":\"exact\",\"network\":\"eip155:84532\","
    "\"extra\":{\"asset\":\"other\"}}",
    "{\"x402Version\":2,\"scheme\":\"exact\",\"network\":\"eip155:84532\","
    "\"asset\":\"other\"}",
    "{\"x402Version\":1,\"scheme\":\"exact\",\"network\":\"eip155:84532\"}",
    "{\"x402Version\":2,\"scheme\":\"exact\",\"network\":\"eip155:8453\"}",
    "{\"x402Version\":2,\"scheme\":\"upto\",\"network\":\"eip155:84532\"}",
    "{\"x402Version\":2,\"scheme\":\"exact\",\"network\":\"eip155:84532\","
    "\"extra\":{\"assetTransferMethod\":\"permit2\"}}",
    "{\"x402Version\":2,\"scheme\":\"exact\",\"network\":\"eip155:84532\","
    "\"extra\":{\"paymentFlow\":\"upfront\"}}",
    "{\"x402Version\":2,\"scheme\":\"exact\",\"network\":\"eip155:84532\","
    "\"network\":\"eip155:8453\"}"
  };
  for (size_t i = 0; i < sizeof cases/sizeof *cases; ++i) {
    char bytes[512];
    int n = snprintf(bytes,sizeof bytes,"{\"kinds\":[%s],\"extensions\":[],\"signers\":{}}",cases[i]);
    CHECK(n > 0 && (size_t)n < sizeof bytes);
    const char *json = "application/json";
    CHECK(support_reply(401,json,100,100,bytes,(size_t)n));
    CHECK(support_reply(302,json,100,100,bytes,(size_t)n));
    CHECK(support_reply(200,"text/plain",100,100,bytes,(size_t)n));
    CHECK(support_reply(200,json,0,100,bytes,(size_t)n));
    CHECK(support_reply(200,json,106,100,bytes,(size_t)n));
    CHECK(support_reply(200,json,94,100,bytes,(size_t)n));
    CHECK((support_reply(200,json,95,100,bytes,(size_t)n) == NULL) == (i < 2));
  }
  {
    char trailing[] =
      "{\"kinds\":[{\"x402Version\":2,\"scheme\":\"exact\",\"network\":\"eip155:84532\"}],"
      "\"extensions\":[],\"signers\":{}}\n";
    char pretty[] =
      "{\r\n  \"kinds\": [\r\n"
      "    {\"x402Version\": 2, \"scheme\": \"exact\", \"network\": \"eip155:84532\"}\r\n"
      "  ],\r\n  \"extensions\": [],\r\n  \"signers\": {}\r\n}\r\n";
    char bad_str[] =
      "{\"kinds\":[{\"x402Version\":2,\"scheme\":\"ex\nact\",\"network\":\"eip155:84532\"}],"
      "\"extensions\":[],\"signers\":{}}";
    CHECK(!support_reply(200,"application/json",100,100,trailing,sizeof trailing-1));
    CHECK(!support_reply(200,"application/json ; charset=utf-8",100,100,pretty,sizeof pretty-1));
    CHECK(!support_reply(200,"application/json; charset=\"UTF-8\" ",100,100,trailing,sizeof trailing-1));
    CHECK(support_reply(200,"application/json; charset=iso-8859-1",100,100,trailing,sizeof trailing-1));
    CHECK(support_reply(200,"application/json;",100,100,trailing,sizeof trailing-1));
    CHECK(support_reply(200,"application/json",100,100,bad_str,sizeof bad_str-1));
  }
  /* The public preflight must refuse a local peer before opening a connection. */
  char url[64];
  int fd, port = loopback_port(&fd);
  CHECK(port && !listen(fd,1));
  snprintf(url,sizeof url,"https://127.0.0.1:%d",port);
  struct pollfd wait = {fd,POLLIN,0};
  int blocked = support_error(url) && poll(&wait,1,0) == 0;
  CHECK(!close(fd) && blocked);
  return 1;
}

static int flip(char *dst, const char *original, const char *match) {
  strcpy(dst,original);
  char *at = strstr(dst,match);
  if (!at) return 0;
  at += strlen(match)-1;
  *at = *at == '1' ? '2' : '1';
  return 1;
}

static int quote_tests(const Ticket *ticket) {
  static const char *const fields[] = {
    "x402Version\":2","author.invalid/explain","billable","application/json",
    "exact","eip155:84532","10000",TEST_ASSET,"payTo\":\"0x","maxTimeoutSeconds\":60",
    "USDC","version\":\"2","eip3009","authorization","height\":\"0","cents\":1","tool\":\"explain"
  };
  PaymentText expected;
  Reply reply = {.status = 402};
  CHECK(fixture_offer(ticket,&expected));
  for (size_t i = 0; i < sizeof fields/sizeof *fields; ++i) {
    CHECK(flip(reply.body,expected.data,fields[i]));
    strcpy(reply.required,reply.body);
    CHECK(!correct_quote(&reply,ticket));
  }
  char wire[WIRE_CAP], b64[FIELD_CAP];
  int n = EVP_EncodeBlock((unsigned char *)b64,(unsigned char *)expected.data,(int)expected.len);
  CHECK(n > 0 && (size_t)n < sizeof b64);
  static const char format[] =
    "HTTP/1.1 402 Payment Required\r\nConnection: close\r\nCache-Control: no-store\r\n"
    "Content-Type: application/json\r\nContent-Length: %zu\r\nPAYMENT-REQUIRED: %s\r\n%s\r\n%s";
  for (int i = 0; i < 5; ++i) {
    n = snprintf(wire,sizeof wire,format,expected.len,b64,
                 i == 1 ? "PAYMENT-REQUIRED: e30=\r\n" : "",expected.data);
    CHECK(n > 0 && (size_t)n < sizeof wire);
    if (i == 2) wire[n-2] = 'X';
    if (i == 3) --n;
    if (i == 4) {
      char *field = strstr(wire,"REQUIRED: ");
      CHECK(field);
      field[10] = '_';
    }
    int ok = response(wire,(size_t)n,&reply);
    CHECK(ok == (i == 0));
    if (ok) CHECK(correct_quote(&reply,ticket));
  }
  return 1;
}

static int receipt_tests(const Ticket *ticket) {
  char raw[512], tx[67], hash[67], payer[43];
  Reply reply = {.status = 200};
  strcpy(reply.body,EXPECTED_ANSWER);
  CHECK(fixture_address(ticket->nonce,32,hash,sizeof hash));
  CHECK(fixture_address(ticket->payer,20,payer,sizeof payer));
  int n = snprintf(raw,sizeof raw,
    "{\"success\":true,\"network\":\"eip155:84532\",\"transaction\":\"%s\","
    "\"payer\":\"%s\",\"amount\":\"10000\"}",hash,payer);
  CHECK(n > 0 && (size_t)n < sizeof raw);
  const char *const fields[] = {"eip155:84532","transaction\":\"0x",payer,"10000"};
  for (size_t i = 0; i < sizeof fields/sizeof *fields; ++i) {
    CHECK(flip(reply.receipt,raw,fields[i]) && !confirmed(&reply,ticket,tx));
  }
  CHECK(snprintf(reply.receipt,sizeof reply.receipt,
    "{\"success\":false,\"network\":\"eip155:84532\",\"transaction\":\"%s\","
    "\"payer\":\"%s\",\"amount\":\"10000\"}",hash,payer) > 0 && !confirmed(&reply,ticket,tx));
  CHECK(snprintf(reply.receipt,sizeof reply.receipt,
    "{\"success\":1,\"network\":\"eip155:84532\",\"transaction\":\"%s\","
    "\"payer\":\"%s\",\"amount\":\"10000\"}",hash,payer) > 0 && !confirmed(&reply,ticket,tx));
  CHECK(snprintf(reply.receipt,sizeof reply.receipt,
    "{\"network\":\"eip155:84532\",\"transaction\":\"%s\","
    "\"payer\":\"%s\",\"amount\":\"10000\"}",hash,payer) > 0 && !confirmed(&reply,ticket,tx));
  strcpy(reply.receipt,raw);
  CHECK(confirmed(&reply,ticket,tx) && !strcmp(hash,tx));
  CHECK(flip(reply.body,EXPECTED_ANSWER,"REFUSE_DIV"));
  strcpy(reply.receipt,raw);
  CHECK(!confirmed(&reply,ticket,tx));
  strcpy(reply.body,EXPECTED_ANSWER);
  strcpy(reply.receipt,raw);
  strcpy(reply.receipt+n-1,",\"success\":true}");
  CHECK(!confirmed(&reply,ticket,tx));
  strcpy(reply.receipt,raw);
  char *id = strstr(reply.receipt,hash);
  CHECK(id);
  memset(id+2,'0',64);
  CHECK(!confirmed(&reply,ticket,tx));
  return 1;
}

static int checks(const Inputs *inputs, const PayerKey *key) {
  Authorization a = {0};
  a.terms.carrier = VIA_DIRECT;
  a.terms.tool = EXAMPLE_EXPLAIN;
  memcpy(a.terms.payer,inputs->payer,20);
  memcpy(a.terms.payee,inputs->payee,20);
  a.terms.cents = 2;
  CHECK(!authorize(&a,key,1700000000));
  a.terms.cents = 1;
  Authorization b = a;
  CHECK(authorize(&a,key,1700000000) && authorize(&b,key,1700000000));
  CHECK(!authorize(&a,key,1700000000) && memcmp(a.terms.nonce,b.terms.nonce,32));
  CHECK(quote_tests(&a.terms) && receipt_tests(&a.terms) && capability_tests());
  return 1;
}

static int run(const char *parent) {
  Inputs test = {.dir = -1};
  PayerKey key;
  CHECK(signing_vectors());
  CHECK(RAND_priv_bytes(key.bytes,sizeof key.bytes) == 1);
  CHECK(payer_address(&key,test.payer) && RAND_bytes(test.payee,20) == 1);
  CHECK(fixture_address(test.payee,20,test.recipient,sizeof test.recipient));
  CHECK(files(parent,&test,&key) && checks(&test,&key));
  puts("x402 offline: private inputs, signatures, nonce, capabilities, quote and receipt passed");
  CHECK(exercise(parent,&key,&test));
  OPENSSL_cleanse(&key,sizeof key);
  return 1;
}

int main(void) {
  const char *parent = getenv("BARTER_X402_WORK");
  if (!parent) parent = getenv("HOME");
  if (!initialize() || !parent || !run(parent)) return 1;
  puts("x402 OFFLINE ONLY. No public settlement.");
  return 0;
}
