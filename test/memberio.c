/* Only the C test executable can supply a different provider table. */
#define _POSIX_C_SOURCE 200809L
#include <signal.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <errno.h>
#include "barterd/member.h"
/* Observe the cause passed to the real exit mapping even on silent errors. */
static MbWhy command_why;
static int command_code(MbWhy why) {
  command_why=why;
  return mb_code(why);
}
static int unstatable=-1;
void unit_stat_error(int fd) { unstatable=fd; }
static int check_stat(int fd,struct stat *s) {
  if(fd==unstatable) { errno=EIO; return -1; }
  return fstat(fd,s);
}
static int fail_setup;
static int set_limit(int key,const struct rlimit *lim) {
  return fail_setup==1?-1:setrlimit(key,lim);
}
static int get_limit(int key,struct rlimit *lim) {
  return fail_setup==2?-1:getrlimit(key,lim);
}
static int install(int sig,const struct sigaction *action,struct sigaction *old) {
  int which=sig==SIGINT?3:sig==SIGTERM?4:5;
  return fail_setup==which?-1:sigaction(sig,action,old);
}
static void *get_owner(size_t size) {
  return fail_setup==6?NULL:malloc(size);
}
#define setrlimit(k,l) set_limit(k,l)
#define getrlimit(k,l) get_limit(k,l)
#define sigaction(s,a,p) install(s,a,p)
#define malloc(n) get_owner(n)
#define fstat(fd,s) check_stat(fd,s)
#define mb_code(w) command_code(w)
#include "../src/barterd/member_io.c"
#undef mb_code
#undef fstat
#undef setrlimit
#undef getrlimit
#undef sigaction
#undef malloc

Member *unit_new(const MbArgs *a,const MbIO *io) {
  return mb_new(a,io);
}
Member *unit_start(const MbArgs *a,MbResult *r,int fail) {
  Member *m;
  fail_setup=fail;
  m=mb_start(a,r);
  fail_setup=0;
  return m;
}
int unit_command(int argc,const char *const *argv,int fail,MbWhy *why) {
  command_why=OK;
  fail_setup=fail;
  int rc=mb_command(argc,argv);
  fail_setup=0;
  *why=command_why;
  return rc;
}

/* Only the unit binary calls the header decoder in isolation. */
#include "../src/barterd/member_wire.c"
MbWhy unit_wire_header(const MbArgs *a,const MbFrame *f,const unsigned char *b) {
  return header(a,f,b);
}
