/* Signed synthetic requests. This target never loads public test inputs. */
#define _DARWIN_C_SOURCE
#include "peer.h"
#include "../integration/test/observer/stub.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Append only a verified suffix to the real host's genesis log. */
int advance_log(const Local *local, int same_price) {
  const char *path = same_price ? "test/barterd/price/priceAmend.log"
                                : "test/barterd/price/priceActive.log";
  char data[4096], prefix[4096];
  FILE *f = fopen(path,"rb");
  if (!f) return 0;
  size_t total = fread(data,1,sizeof data,f);
  int ok = feof(f) && !ferror(f);
  if (fclose(f) || !ok) return 0;
  f = fopen(local->log,"rb");
  if (!f) return 0;
  size_t n = fread(prefix,1,sizeof prefix,f);
  ok = feof(f) && !ferror(f) && n && n < total && !memcmp(prefix,data,n);
  if (fclose(f) || !ok) return 0;
  int fd = open(local->log,O_WRONLY|O_APPEND|O_NOFOLLOW);
  if (fd < 0) return 0;
  ok = write_all(fd,data+n,total-n);
  return !close(fd) && ok &&
    price_is(local->price_port,same_price ? "price 3 3 1 5 20 2 7 19\n"
                                          : "price 4 3 2 7 19 2 7 19\n");
}

static int request_is(int fd, int settle, const Ticket *expected) {
  char wire[WIRE_CAP], length[80];
  PaymentText exchange;
  const char *start = settle ? "POST /settle HTTP/1.1\r\n" : "POST /verify HTTP/1.1\r\n";
  uint64_t until = milliseconds()+5000;
  size_t n = 0;
  if (!fixture_exchange(expected,&exchange)) return 0;
  snprintf(length,sizeof length,"\r\nContent-Length: %zu\r\n",exchange.len);
  while (n < sizeof wire-1 && wait_for(fd,POLLIN,until)) {
    ssize_t have = read(fd,wire+n,sizeof wire-n-1);
    if (have <= 0 || memchr(wire+n,0,(size_t)have)) return 0;
    n += (size_t)have;
    wire[n] = 0;
    const char *body = strstr(wire,"\r\n\r\n");
    if (!body) continue;
    body += 4;
    size_t used = n-(size_t)(body-wire);
    if (used < exchange.len) continue;
    return !strncmp(wire,start,strlen(start)) && strstr(wire,length) &&
           used == exchange.len && !memcmp(body,exchange.data,used) &&
           stub_valid(expected,(const unsigned char *)body,used);
  }
  return 0;
}

static int answer(int fd, int settle, Scenario scenario, const Ticket *t) {
  char payer[43], tx[67], body[512], reply[1024];
  if (!fixture_address(t->payer,20,payer,sizeof payer) ||
      !fixture_address(t->nonce,32,tx,sizeof tx)) return 0;
  if (!settle && scenario == DENIED)
    strcpy(body,"{\"isValid\":false,\"invalidReason\":\"insufficient_funds\"}");
  else if (!settle)
    snprintf(body,sizeof body,"{\"isValid\":true,\"payer\":\"%s\"}",payer);
  else if (scenario == LOST_REPLY) return 1;
  else
    snprintf(body,sizeof body,"{\"success\":true,\"network\":\"%s\","
             "\"transaction\":\"%s\",\"amount\":\"10000\",\"payer\":\"%s\"}",
             scenario == OTHER_CHAIN ? "eip155:8453" : TEST_NETWORK,tx,payer);
  int n = snprintf(reply,sizeof reply,
    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
    "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",strlen(body),body);
  return n > 0 && (size_t)n < sizeof reply && write_all(fd,reply,(size_t)n);
}

/* A separate process sees the real POSTs and the durable records at
   each boundary. The original S16 enrollment policy stays unchanged. */
int serve_peer(int listener, Scenario scenario, const Local *local, const Authorization *p) {
  Ticket expected = p->terms;
  int steps = scenario == DENIED || scenario == FINAL_REPRICE ? 1 : 2;
  memcpy(expected.dummy,p->signature,65);
  for (int i = 0; i < steps; ++i) {
    if (!wait_for(listener,POLLIN,milliseconds()+7000)) return 0;
    int fd = accept(listener,NULL,NULL);
    if (fd < 0) return 0;
    const char *records = i ? SUBMITTED : VERIFIED;
    if (i && scenario == SAME_PRICE) records = VERIFIED ",complete 0 1,submit 3 1";
    int ok = request_is(fd,i,&expected) && check_counts(local,records);
    if (ok && !i && (scenario == FINAL_REPRICE || scenario == SAME_PRICE))
      ok = advance_log(local,scenario == SAME_PRICE);
    if (ok) ok = answer(fd,i,scenario,&expected);
    if (close(fd) || !ok) return 0;
  }
  return 1;
}

static int requote(const Reply *reply, const Authorization *p) {
  Ticket changed = p->terms;
  PaymentText expected;
  changed.cents = 2;
  changed.height = 4;
  return reply->status == 402 && !reply->receipt[0] &&
    fixture_offer(&changed,&expected) && !strcmp(reply->body,expected.data) &&
    !correct_quote(reply,&p->terms);
}

static int result(Scenario scenario, Reply *reply, const Authorization *p) {
  char tx[67], expected[67];
  switch (scenario) {
    case PAID_OK: case SAME_PRICE: case RETRY_BLOCKED:
      return confirmed(reply,&p->terms,tx) &&
             fixture_address(p->terms.nonce,32,expected,sizeof expected) && !strcmp(tx,expected);
    case FINAL_REPRICE: case EARLY_REPRICE: return requote(reply,p);
    case DENIED:
      return reply->status == 402 && strstr(reply->body,"\"error\":\"Verification failed\"") &&
             !reply->receipt[0] && !strstr(reply->body,"REFUSE_DIV");
    case LOST_REPLY: case OTHER_CHAIN:
      return reply->status == 502 && !reply->receipt[0] &&
             strstr(reply->body,"\"kind\":\"settlement_unresolved\"") &&
             !strstr(reply->body,"REFUSE_DIV");
    case NO_ROUTE:
      /* A bound, non-listening port can refuse immediately or expire
         at curl's connect deadline. Neither path may reach evaluation. */
      return !reply->receipt[0] && !strstr(reply->body,"REFUSE_DIV") &&
             ((reply->status == 503 && strstr(reply->body,"\"kind\":\"unavailable\"")) ||
              (reply->status == 504 && strstr(reply->body,"\"kind\":\"timeout\"")));
  }
  return 0;
}

static const char *records_for(Scenario s) {
  switch (s) {
    case PAID_OK: return PAID;
    case SAME_PRICE:
      return VERIFIED ",complete 0 1,submit 3 1,confirmed 3 1,delivered 3 1";
    case RETRY_BLOCKED:
      return PAID ",received - -,unavailable 0 1,delivered 0 1";
    case EARLY_REPRICE:
      return OFFERED ",received - -,reprice 4 2,challenge 4 2,delivered 4 2";
    case FINAL_REPRICE:
      return VERIFIED ",complete 0 1,reprice 4 2,challenge 4 2,delivered 4 2";
    case DENIED:
      return VERIFIED ",verify-denied 0 1,challenge 0 1,delivered 0 1";
    case LOST_REPLY: case OTHER_CHAIN: return SUBMITTED ",unresolved 0 1";
    case NO_ROUTE: return VERIFIED ",unavailable 0 1,delivered 0 1";
  }
  return "";
}

static int reap_peer(pid_t pid) {
  int status;
  pid_t got;
  do {
    got = waitpid(pid,&status,0);
  } while (got < 0 && errno == EINTR);
  return got == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static int trial(const char *parent, const PayerKey *key, Inputs in, Scenario s) {
  Local local = {0};
  Authorization p;
  Reply reply = {0};
  int fd = -1, ok = 0;
  pid_t child = 0;
  const char *stage = "bind";
  int port = loopback_port(&fd);
  if (!port || (s != NO_ROUTE && listen(fd,4))) goto done;
  snprintf(in.base,sizeof in.base,"http://127.0.0.1:%d",port);
  snprintf(in.assigned,sizeof in.assigned,"%u",(unsigned)port);
  stage = "start";
  if (!spawn_services(&local,&in,parent)) goto done;
  stage = "quote";
  if (!unpaid(&local,&in,&p)) goto done;
  stage = "sign";
  time_t now = time(NULL);
  if (now <= 0 || !authorize(&p,key,(uint64_t)now)) goto done;
  if (s == EARLY_REPRICE) {
    stage = "amend";
    if (!advance_log(&local,0)) goto done;
  } else if (s != NO_ROUTE) {
    stage = "fork";
    child = fork();
    if (child < 0) goto done;
    if (!child) {
      alarm(20);
      _exit(serve_peer(fd,s,&local,&p) ? 0 : 1);
    }
  }
  stage = "paid-transport";
  if (!exchange(local.server_port,&p,&reply)) goto done;
  if (child > 0) {
    stage = "peer";
    int accepted = reap_peer(child);
    child = 0;
    if (!accepted) goto done;
  }
  stage = "outcome";
  if (!result(s,&reply,&p)) goto done;
  if (s == RETRY_BLOCKED) {
    /* A deliberate negative case only on this private loopback image.
       The peer has already exited. No second POST may reach its socket. */
    stage = "duplicate";
    if (!exchange(local.server_port,&p,&reply) || reply.status != 503 ||
        !strstr(reply.body,"\"kind\":\"duplicate_payment\"") || reply.receipt[0]) goto done;
  }
  stage = "reap";
  if (!stop_services(&local,s == LOST_REPLY || s == OTHER_CHAIN)) goto done;
  stage = "journal";
  if (!check_counts(&local,records_for(s))) goto done;
  /* This listener is still open, so any extra connection is observable
     even if the server already gave up waiting for its response. */
  stage = "extra POST";
  struct pollfd listener = {fd,POLLIN,0};
  if (s != NO_ROUTE && poll(&listener,1,0) != 0) goto done;
  ok = 1;
done:
  if (child > 0) {
    kill(child,SIGKILL);
    reap_peer(child);
  }
  if (fd >= 0 && close(fd)) ok = 0;
  if (!dispose(&local)) ok = 0;
  if (!ok)
    fprintf(stderr,"x402 offline case %d failed at %s (HTTP %u)\n",s,stage,reply.status);
  return ok;
}

int exercise(const char *parent, const PayerKey *key, const Inputs *test) {
  /* No signature, GET or upstream POST in the unmodified HTTPS service. */
  Local local = {0};
  Authorization quote;
  Inputs in = *test;
  snprintf(in.base,sizeof in.base,"%s://%s.%s/%s","https","unused","invalid","v2");
  int ok = spawn_services(&local,&in,parent) && unpaid(&local,&in,&quote) &&
           stop_services(&local,0) && check_counts(&local,OFFERED);
  if (!dispose(&local) || !ok) {
    fputs("x402 offline production HTTPS quote failed\n",stderr);
    return 0;
  }
  static const Scenario cases[] = {PAID_OK,NO_ROUTE,DENIED,EARLY_REPRICE,FINAL_REPRICE,
                                   SAME_PRICE,LOST_REPLY,OTHER_CHAIN,RETRY_BLOCKED};
  for (size_t i = 0; i < sizeof cases/sizeof *cases; ++i)
    if (!trial(parent,key,*test,cases[i])) return 0;
  puts("x402 offline: production 402 and 9 loopback cases passed");
  return 1;
}
