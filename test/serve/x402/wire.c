#define _DARWIN_C_SOURCE
#include "row.h"
#include "mcp/json.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

uint64_t milliseconds(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC,&ts) || ts.tv_sec < 0) return 0;
  return (uint64_t)ts.tv_sec*1000 + (uint64_t)ts.tv_nsec/1000000;
}

int wait_for(int fd, short events, uint64_t until) {
  struct pollfd p = {fd,events,0};
  for (;;) {
    uint64_t now = milliseconds();
    if (interrupted || !now || now >= until || until-now > 60000) return 0;
    int n = poll(&p,1,(int)(until-now));
    if (n < 0 && errno == EINTR) continue;
    return n == 1 && (p.revents & (events | POLLHUP)) && !(p.revents & POLLNVAL);
  }
}

int write_all(int fd, const void *p, size_t len) {
  const char *src = p;
  while (len) {
    ssize_t n = write(fd,src,len);
    if (n < 0 && errno == EINTR && !interrupted) continue;
    if (n <= 0) return 0;
    src += n;
    len -= (size_t)n;
  }
  return 1;
}

/* Exactly one loopback connection. Completing a partial send on this
   socket is the only continuation permitted after the first byte. */
static size_t round_trip(unsigned port, const char *request, size_t len,
                         char *buf, size_t cap) {
  struct sockaddr_in address = {0};
  uint64_t until = milliseconds()+15000;
  int fd, error = 0;
  socklen_t errlen = sizeof error;
  size_t used = 0, result = 0;
  if (interrupted || !port || port > 65535) return 0;
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  address.sin_port = htons((uint16_t)port);
  fd = socket(AF_INET,SOCK_STREAM,0);
  if (fd < 0) return 0;
  if (fcntl(fd,F_SETFL,O_NONBLOCK) ||
      (connect(fd,(struct sockaddr *)&address,sizeof address) && errno != EINPROGRESS) ||
      !wait_for(fd,POLLOUT,until) ||
      getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&errlen) || error) goto done;
  while (len && wait_for(fd,POLLOUT,until)) {
    ssize_t n = send(fd,request,len,0);
    if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
    if (n <= 0) goto done;
    request += n;
    len -= (size_t)n;
  }
  while (!len && used < cap && wait_for(fd,POLLIN,until)) {
    ssize_t n = recv(fd,buf+used,cap-used,0);
    if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
    if (n < 0) goto done;
    if (!n) {
      buf[used] = 0;
      result = used;
      break;
    }
    used += (size_t)n;
  }
done:
  if (close(fd)) return 0;
  return result;
}

int price_is(unsigned port, const char *line) {
  char reply[256];
  size_t n = round_trip(port,"price\n",6,reply,sizeof reply);
  return n == strlen(line) && !memcmp(reply,line,n);
}

static int decode(char *field, const char *value) {
  unsigned char encoded[FIELD_CAP+1];
  size_t len = strlen(value);
  if (field[0] || len < 4 || len >= FIELD_CAP || len%4) return 0;
  int n = EVP_DecodeBlock((unsigned char *)field,(const unsigned char *)value,(int)len);
  if (n < 3) return 0;
  n -= (value[len-1] == '=') + (value[len-2] == '=');
  if (memchr(field,0,(size_t)n) ||
      EVP_EncodeBlock(encoded,(unsigned char *)field,n) != (int)len ||
      memcmp(encoded,value,len)) return 0;
  field[n] = 0;
  return 1;
}

/* Require the local service's canonical envelope, including its actual
   body length and a single instance of each payment field. */
int response(char *wire, size_t len, Reply *out) {
  static const char common[] =
    "\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Type: application/json\r\n";
  char *line, *body, *end;
  char length[48];
  memset(out,0,sizeof *out);
  if (!len || len >= WIRE_CAP || memchr(wire,0,len)) return 0;
  wire[len] = 0;
  line = strstr(wire,"\r\n");
  if (!line || strncmp(line,common,sizeof common-1)) return 0;
  *line = 0;
  if (!strcmp(wire,"HTTP/1.1 402 Payment Required")) out->status = 402;
  else if (!strcmp(wire,"HTTP/1.1 200 OK")) out->status = 200;
  else if (!strcmp(wire,"HTTP/1.1 502 Bad Gateway")) out->status = 502;
  else if (!strcmp(wire,"HTTP/1.1 503 Service Unavailable")) out->status = 503;
  else if (!strcmp(wire,"HTTP/1.1 504 Gateway Timeout")) out->status = 504;
  else return 0;
  line += sizeof common-1;
  body = strstr(line,"\r\n\r\n");
  if (!body) return 0;
  body += 4;
  size_t size = strlen(body);
  if (!size || size >= sizeof out->body) return 0;
  memcpy(out->body,body,size+1);
  int n = snprintf(length,sizeof length,"Content-Length: %zu\r\n",size);
  if (n <= 0 || n >= (int)sizeof length || strncmp(line,length,(size_t)n)) return 0;
  line += n;
  while (line < body-2) {
    end = strstr(line,"\r\n");
    if (!end || end >= body-2) return 0;
    *end = 0;
    if (!strncmp(line,"PAYMENT-REQUIRED: ",18)) {
      if (!decode(out->required,line+18)) return 0;
    } else if (!strncmp(line,"PAYMENT-RESPONSE: ",18)) {
      if (!decode(out->receipt,line+18)) return 0;
    } else return 0;
    line = end+2;
  }
  return line == body-2 && (out->status == 402 ? !strcmp(out->body,out->required)
                                               : !out->required[0]);
}

static int payment_header(const Authorization *p, char *field) {
  static const char prefix[] = "PAYMENT-SIGNATURE: ";
  PaymentText text = {{0},0};
  int ok = 0;
  time_t now = time(NULL);
  if (now > 0 && authentic(p,(uint64_t)now) &&
      fixture_signed_payload(&p->terms,p->signature,&text) &&
      sizeof prefix+4*((text.len+2)/3)+2 < FIELD_CAP) {
    memcpy(field,prefix,sizeof prefix-1);
    int n = EVP_EncodeBlock((unsigned char *)field+sizeof prefix-1,
                            (unsigned char *)text.data,(int)text.len);
    if (n > 0 && (size_t)n == 4*((text.len+2)/3)) {
      memcpy(field+sizeof prefix-1+n,"\r\n",3);
      ok = 1;
    }
  }
  OPENSSL_cleanse(&text,sizeof text);
  return ok;
}

int exchange(unsigned port, const Authorization *payment, Reply *reply) {
  char wire[WIRE_CAP], field[FIELD_CAP] = {0};
  int ok = 0;
  if (payment && !payment_header(payment,field)) goto done;
  int n = snprintf(wire,sizeof wire,
    "POST /explain HTTP/1.1\r\nHost: author.invalid\r\nOrigin: " TEST_ORIGIN "\r\n"
    "Accept: application/json\r\nConnection: close\r\n%s"
    "Content-Type: application/json\r\nContent-Length: %zu\r\n\r\n" REQUEST_BODY,
    field,sizeof REQUEST_BODY-1);
  if (n > 0 && (size_t)n < sizeof wire) {
    size_t used = round_trip(port,wire,(size_t)n,wire,sizeof wire);
    ok = response(wire,used,reply);
  }
done:
  OPENSSL_cleanse(field,sizeof field);
  OPENSSL_cleanse(wire,sizeof wire);
  return ok;
}

int correct_quote(const Reply *reply, const Ticket *terms) {
  PaymentText expected;
  return terms->height == 0 && terms->cents == 1 && terms->tool == EXAMPLE_EXPLAIN &&
    terms->carrier == VIA_DIRECT && reply->status == 402 && !reply->receipt[0] &&
    fixture_offer(terms,&expected) && !strcmp(reply->body,reply->required) &&
    !strcmp(reply->body,expected.data);
}

int confirmed(Reply *reply, const Ticket *terms, char tx[67]) {
  McpDocument doc;
  const McpValue *root = doc.nodes, *ok, *id, *amount, *payer;
  unsigned char bytes[32];
  char address[43];
  if (reply->status != 200 || reply->required[0] || strcmp(reply->body,EXPECTED_ANSWER) ||
      mcp_parse(&doc,reply->receipt,strlen(reply->receipt)) != MCP_PARSED ||
      root->kind != MCP_OBJECT) return 0;
  for (const McpValue *p = root->child; p; p = p->next) {
    if (!mcp_equal(p->key,"success") && !mcp_equal(p->key,"transaction") &&
        !mcp_equal(p->key,"network") && !mcp_equal(p->key,"payer") &&
        !mcp_equal(p->key,"amount")) return 0;
  }
  ok = mcp_get(root,"success");
  id = mcp_get(root,"transaction");
  amount = mcp_get(root,"amount");
  payer = mcp_get(root,"payer");
  if (!ok || ok->kind != MCP_TRUE || !mcp_is(mcp_get(root,"network"),TEST_NETWORK) ||
      !id || id->kind != MCP_STRING || id->text.len != 66 ||
      memcmp(id->text.data,"0x",2) || (amount && !mcp_is(amount,"10000")) ||
      !fixture_address(terms->payer,20,address,sizeof address) ||
      (payer && !mcp_is(payer,address))) return 0;
  memcpy(tx,id->text.data,66);
  tx[66] = 0;
  return unhex(tx+2,bytes,32) && memcmp(bytes,(unsigned char[32]){0},32);
}
