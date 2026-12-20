#ifndef BARTER_CLIENT_LEDGER_H
#define BARTER_CLIENT_LEDGER_H
#include "checks.h"
char *make_book(void);
void count_line(Hop, const char *, const char *, const ExpectedPrice *);
void control_count(Hop);
void malformed_count(void);
void check_book(int);
void check_totals(unsigned, unsigned, unsigned, unsigned);
#endif
