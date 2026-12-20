#ifndef BARTER_X402_ROW_H
#define BARTER_X402_ROW_H

#include "sign.h"
#include <signal.h>
#include <sys/types.h>
#include <time.h>

#define REQUEST_BODY "{\"code\":\"REFUSE_DIV\"}"
#define EXPECTED_ANSWER "{\"isError\":false,\"structuredContent\":{\"code\":\"REFUSE_DIV\"," \
                        "\"hint\":\"Use the operations of the domain on this word. Do not read its value.\"}}"
#define GENESIS_PRICE "price 0 0 1 5 20 1 5 20\n"
#define APPROVAL "eip155:84532 exact USDC 10000 1 POST /explain REFUSE_DIV"
#define OFFERED "received - -,challenge 0 1,delivered 0 1"
#define VERIFIED OFFERED ",received - -,verify 0 1"
#define SUBMITTED VERIFIED ",complete 0 1,submit 0 1"
#define PAID SUBMITTED ",confirmed 0 1,delivered 0 1"

enum { WIRE_CAP = 16384, FIELD_CAP = 8192 };
typedef struct {
  unsigned status;
  char body[FIELD_CAP], required[FIELD_CAP], receipt[FIELD_CAP];
} Reply;
typedef struct {
  int dir;
  char base[513], recipient[43];
  unsigned char payer[20], payee[20];
#ifdef X402_SELF_TEST
  char assigned[6];
#endif
} Inputs;
typedef struct {
  pid_t price_pid, server_pid;
  unsigned price_port, server_port;
  char scratch[1025], log[1025], counts[1025];
} Local;

extern volatile sig_atomic_t interrupted;

uint64_t milliseconds(void);
int wait_for(int fd, short events, uint64_t until);
int write_all(int fd, const void *p, size_t len);
int response(char *wire, size_t len, Reply *out);
int exchange(unsigned port, const Authorization *payment, Reply *reply);
int price_is(unsigned port, const char *line);
int correct_quote(const Reply *reply, const Ticket *terms);
int confirmed(Reply *reply, const Ticket *terms, char tx[67]);

int trusted_directory(const char *name, int private_only);
int read_inputs(Inputs *inputs, const char *path);
int load_key(const Inputs *inputs, PayerKey *key);
int claim(int dir);
int remember(int dir, const char *name, const char *value);
/* NULL means the unsigned preflight passed. All diagnostics are static. */
const char *support_error(const char *base);
const char *support_reply(long code, const char *type, time_t date, time_t now,
                          char *bytes, size_t len);

int initialize(void);
int spawn_services(Local *local, Inputs *inputs, const char *scratch_parent);
int running(const Local *local);
int stop_services(Local *local, int expected_server_exit);
int check_counts(const Local *local, const char *events);
int dispose(Local *local);
int loopback_port(int *fd);
int unpaid(const Local *local, const Inputs *inputs, Authorization *p);

#endif
