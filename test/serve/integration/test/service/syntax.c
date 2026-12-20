/* Fresh real CLI comparison. No socket or worker in this client.
   Both HTTPS profiles reach the missing book parent. */
#define _DARWIN_C_SOURCE
#include "checks.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "ordinary.inc"

static const char old_usage[] =
  "langc: USAGE: -: expected a command and a program path\n"
  "usage: langc [--kit] check [--json] PROG\n"
  "       langc mcp\n"
  "       langc [--kit] eval PROG NAME [ARGS...] | -\n"
  "       langc [--kit] ir PROG\n"
  "       langc [--kit] abi PROG [--text]\n"
  "       langc [--kit] build PROG -o OUT [--runtime]\n"
  "       langc [--kit] report PROG\n"
  "       langc [--kit] noir PROG\n"
  "       langc [--kit] tfhe PROG [--amt A] [--ht H]\n"
  "       langc [--kit] bristol PROG [--amt A] [--ht H]\n"
  "       langc fmt [--check] PROG\n"
  "--kit: the kit mode, the trusted test scope of the kit gate\n";
static const char rejected[] = "langc serve rejected configuration\n";
static const char unavailable[] = "langc serve unavailable\n";

static void condition(unsigned row, char **w) {
  static char blank[43];
  arguments(w);
  if (row == 0) w[2] = NULL;
  else if (row <= 7) {
    unsigned first = 2*row;
    for (unsigned i=first; i<=14; ++i) w[i] = w[i+2];
  } else if (row <= 14) {
    unsigned original = row-8, next = (original+1)%7;
    w[2+2*next] = keys[original];
    w[3+2*next] = values[original];
  } else switch (row) {
    case 15: w[16] = "--kit"; w[17] = "yes"; break;
    case 16: w[2] = "--unused-S16-DO-NOT-PRINT"; break;
    case 17: w[3] = "0.0.0.0:24118"; break;
    case 18: w[3] = "0"; break;
    case 19: w[5] = "65536"; break;
    case 20: w[5] = w[3]; break;
    case 21: w[7] = "http://bad.invalid"; break;
    case 22: w[9] = "http://127.0.0.1:24119"; break;
    case 23: w[9] = "https://unset.invalid/verify"; break;
    case 24:
      memset(blank,'0',42);
      blank[1] = 'x';
      w[11] = blank;
      break;
    case 25: w[11] = "0x13"; break;
    case 26: w[13] = "eip155:84532"; break;
    case 27: w[13] = "eip155:1"; break;
    case 28: w[15] = "relative.counts"; break;
    case 29: w[15] = NULL; break;
    case 30:
      for (unsigned i=16; i>=2; --i) w[i] = w[i-1];
      w[1] = "--kit";
      break;
    case 31: break;
    default: REQUIRE(0);
  }
}

static void unchanged(void) {
  struct stat st;
  REQUIRE(lstat("absent-directory",&st) < 0 && errno == ENOENT);
}

int main(int argc, char **argv) {
  static const char digits[] = "0123456789abcdef";
  char cwd[1025], path[1025], to[43];
  int n, before;
  if (argc != 2 || (strcmp(argv[1],"before") && strcmp(argv[1],"after"))) return 2;
  before = !strcmp(argv[1],"before");
  client_begin();
  REQUIRE(sizeof old_usage-1 == 541 && sizeof rejected-1 == 35);
  REQUIRE(getcwd(cwd,sizeof cwd));
  n = snprintf(path,sizeof path,"%s/absent-directory/b01.log",cwd);
  REQUIRE(n > 0 && (size_t)n < sizeof path);
  to[0] = '0';
  to[1] = 'x';
  to[2] = 'b';
  for (unsigned i=3; i<42; ++i) to[i] = digits[(3*i+5)%16];
  to[42] = 0;
  prepare(24118,24117,path,to);
  record_line(JOURNAL_BRANCH,argv[1]);
  for (unsigned row=0; row<32; ++row) {
    char *words[20] = {0};
    int accepted = !before && (row == 26 || row == 31);
    const char *msg = before || row == 30 ? old_usage :
                      accepted ? unavailable : rejected;
    unchanged();
    record_bytes(JOURNAL_CASE,&row,sizeof row);
    condition(row,words);
    launch(words);
    expect_diagnostic(msg);
    reap_child(&app,accepted ? 1 : 2);
    check_decoy(preload);
    unchanged();
    record_line(JOURNAL_GATE,"case-complete");
  }
  client_finish();
  return printf("ordinary %s children 32 untouched 32 usage %u rejected %u unavailable %u\n",
                argv[1],before ? 32u : 1u,before ? 0u : 29u,before ? 0u : 2u)>0 ? 0 : 1;
}
