/* C99 member diagnostics and public verification rows. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include "barterd/member.h"
#include "barterd/member_data.h"

const char *member_vm_case(void);
Member *unit_new(const MbArgs *,const MbIO *);
Member *unit_start(const MbArgs *,MbResult *,int);
int unit_command(int,const char *const *,int,MbWhy *);
void unit_stat_error(int);
static const char *group,*test;
static char **row_modules;
static unsigned checks,subcase;
static void require(int ok, int line, const char *file, const char *expression) {
  if (!ok) {
    fprintf(stderr,"FAIL %s/%s case=%u %s:%d %s\n",group,test,subcase,file,line,expression);
    exit(1);
  }
  ++checks;
}
#define MUST(x) require(!!(x),__LINE__,__FILE__,#x)
#define ELEMS(a) (sizeof (a) / sizeof (a)[0])

typedef struct {
  int calls,mode,signal,clock_error,alloc,fail,live,wiped,closes,close_error;
  unsigned char base;
  uint64_t now,advance;
  struct { void *ptr; size_t capacity; } range[32];
} Fake;
static Fake fake;
static MbIO ops;
static int zeros(const void *p,size_t n) {
  const unsigned char *b=p;
  while(n--) if (*b++) return 0;
  return 1;
}
static int entropy(void *v,void *p,size_t n) {
  Fake *f=v;
  unsigned i;
  MUST(n==32);
  f->calls++;
  for(i=0;i<(f->mode?13:32);i++) ((unsigned char *)p)[i]=(unsigned char)(f->base+i);
  if(f->mode) { errno=EINTR; return f->mode==1?-1:13; }
  return 0;
}
static int fake_now(void *v,uint64_t *t) {
  Fake *f=v;
  *t=f->now;
  f->now+=f->advance;
  return f->clock_error?-1:0;
}
static int stopped(void *v) { return ((Fake *)v)->signal; }
static void *allocate(void *v,size_t n) {
  Fake *f=v;
  void *p;
  if(++f->alloc==f->fail) return NULL;
  p=malloc(n);
  MUST(p);
  MUST(f->alloc<=32);
  f->range[f->alloc-1].ptr=p;
  f->range[f->alloc-1].capacity=n;
  memset(p,0xa5,n);
  f->live++;
  return p;
}
static void release(void *v,void *p,size_t n) {
  Fake *f=v;
  unsigned i;
  for(i=0;i<ELEMS(f->range) && f->range[i].ptr!=p;i++) {}
  MUST(i<ELEMS(f->range) && n==f->range[i].capacity);
  f->range[i].ptr=NULL;
  MUST(p && n && zeros(p,n) && f->live>0);
  f->wiped++;
  f->live--;
  free(p);
}
static int close_fd(void *v,int fd) {
  Fake *f=v;
  int r=close(fd);
  f->closes++;
  return f->close_error?-1:r;
}
static void reset(void) {
  MUST(!fake.live);
  memset(&fake,0,sizeof fake);
  fake.now=123456789;
  ops=mb_system;
  ops.ctx=&fake; ops.now=fake_now; ops.stopped=stopped;
  ops.alloc=allocate; ops.release=release; ops.close=close_fd; ops.entropy=entropy;
}
static MbArgs args(unsigned n,unsigned pf) {
  MbArgs a;
  unsigned i;
  memset(&a,0,sizeof a);
  a.n=n; a.pf=pf; a.timeout=50; a.limit=WASM_STEP_LIMIT_DEFAULT;
  a.priv=-1; a.export_fd=-1;
  for(i=0;i<32;i++) a.sid[i]=(unsigned char)i;
  for(i=0;i<n;i++) a.port[i]=10000u+10*i;
  a.circ=pf==0?"test/bristol/tiny.txt":pf==1?"test/bristol/small.txt":"test/bristol/full.txt";
  a.module[MB_WRK]=row_modules?row_modules[0]:"build/wrk.wasm";
  a.module[MB_ON]=row_modules?row_modules[1]:"build/wrkon.wasm";
  a.module[MB_FILL]=pf?(row_modules?row_modules[2]:"build/wrkfill.wasm"):NULL;
  return a;
}
static Member *owner(unsigned n,unsigned pf) {
  MbArgs a=args(n,pf);
  Member *m;
  reset();
  m=unit_new(&a,&ops);
  MUST(m && mb_deadline(m));
  return m;
}
static void clear_reason(Member *m) {
  m->res.why=OK;
  m->res.peer=m->res.slot=m->res.stage=m->res.tag=MB_NONE;
}
static void drop(Member *m) {
  MbResult r;
  mb_drop(m,&r);
  MUST(!fake.live);
}
static void put32(unsigned char *p,uint32_t v) {
  for(unsigned i=0;i<4;i++) { p[i]=(unsigned char)v; v>>=8; }
}
static void context(unsigned char *p,const MbArgs *a) {
  static const uint32_t cd[3][8]={
    {0xf97cb472,0x026e8ef2,0x43717ef1,0xfaf34ca8,0x1ce39341,0x487dc295,0x6e717cb7,0x0c2dae30},
    {0x3ee55a42,0xced7340a,0x9e0585e1,0xbf0ca7d4,0x8cdd026d,0x54436083,0xae4c0490,0x13067bb3},
    {0xba33ec8b,0x9bae5273,0xfe34f0e9,0xf8372a7c,0xba090812,0x22ed9eee,0xcf7cd8de,0x2dd18ec5}
  };
  memset(p,0,240);
  memcpy(p,"BPC1",4); p[4]=1; p[8]=(unsigned char)a->n; p[12]=(unsigned char)a->pf;
  memcpy(p+16,a->sid,32);
  for(unsigned i=0;i<8;i++) {
    put32(p+48+4*i,cd[a->pf][i]);
    put32(p+100+4*i,T4_STMT[i]); put32(p+132+4*i,T4_RID[i]);
  }
  for(unsigned i=0;i<16;i++) put32(p+164+4*i,T4_FIX_S6[1+i]);
  if(a->module[MB_FILL]) {
    p[80]=2; p[84]=1; p[88]=2; p[92]=4; p[228]=3; p[236]=1;
  }
}

#include "member-input.h"
#include "member-wire.h"
#include "member-mesh.h"
#include "member-plan.h"
#include "member-record.h"
#include "member-host.h"
#include "member-results.h"
#include "member-pool.h"
#include "member-online.h"
#include "member-public.h"

typedef struct { const char *group,*name; void (*run)(void); } Test;
static const Test cases[]={
  {"args","command",command_cases}, {"args","reader",reader_args},
  {"public","context",public_cases}, {"public","pipe",private_cases},
  {"public","circuits",circuit_cases}, {"public","digest",digest_cases},
  {"public","record",record_cases}, {"public","spans",span_cases},
  {"public","before-private",before_private},
  {"public","failed-circuit",failed_circuit},
  {"frame","bytes",frame_cases}, {"frame","maximum",frame_max},
  {"pump","splits",pump_cases}, {"pump","duplex",duplex_cases},
  {"pump","pending",pending_cases},
  {"order","sequence",order_cases}, {"order","identity",identity_cases},
  {"order","setup",setup_frames},
  {"order","mesh",mesh_cases},
  {"broadcast","echo",broadcast_cases}, {"broadcast","barriers",barrier_cases},
  {"broadcast","completion",completion_cases},
  {"broadcast","unsigned",unsigned_done},
  {"broadcast","counter",replay_barrier},
  {"broadcast","counter-sequence",counter_sequence},
  {"broadcast","collection",signature_order},
  {"broadcast","values",bad_values},
  {"segments","ledger",segment_cases}, {"segments","malformed",segment_bad},
  {"segments","destinations",destination_cases},
  {"schedule","profiles",schedule_cases}, {"schedule","coin",coin_cases},
  {"schedule","exchanges",exchange_cases}, {"schedule","commitments",commitment_cases},
  {"schedule","pool",pool_routes}, {"schedule","faults",pool_faults},
  {"schedule","release",pool_late},
  {"schedule","finish-faults",continuation_faults},
  {"schedule","finish-routes",continuation_routes},
  {"guest","slots",guest_cases}, {"guest","settlement",settle_cases},
  {"guest","images",image_cases}, {"guest","wide",wide_cases},
  {"guest","refusals",guest_refusals},
  {"guest","pinned-reader",reader_cases},
  {"guest","failed-verification",failed_verification},
  {"life","entropy",entropy_cases}, {"life","ownership",owner_cases},
  {"life","attachments",attachment_cases},
  {"life","startup",startup_cases}, {"life","aliases",alias_cases},
  {"life","closed-export",closed_export}, {"life","startup-output",startup_output},
  {"life","reject-output",reject_output}, {"life","reject-startup",reject_startup},
  {"life","descriptors",descriptor_cases}, {"life","vm",vm_cases},
  {"life","flags",descriptor_flags},
  {"life","stream-stat",stream_stat},
  {"life","remaining-allocations",remaining_allocations},
  {"stop","clock",clock_cases}, {"stop","signal",signal_cases},
  {"stop","terminal",terminal_cases}, {"stop","output",output_cases},
  {"stop","half-close",half_close},
  {"stop","transfers",transfer_stops},
  {"stop","accept",accept_stops},
  {"stop","last-write",last_write},
  {"stop","broken-output",broken_output},
  {"stop","full-pipe",full_pipe},
  {"stop","report-poll",report_poll},
  {"stop","publish-stat",publish_stat},
  {"stop","published-state",published_state},
  {"stop","signed-record",signed_record},
  {"reasons","tuples",reason_cases}, {"reasons","ties",tie_cases},
  {"reasons","bad-descriptor",bad_descriptor}
};
/* Keep G01 tied to the independently reviewed diagnostic order. Check
   before running so the fixture fd cannot affect the descriptor cases. */
static int unit_inventory(void) {
  FILE *f=fopen("test/member-unit.expected","rb");
  char want[128],got[128];
  int ok=f!=NULL;
  if(!ok) return 0;
  for(unsigned i=0;ok && i<=ELEMS(cases);i++) {
    int n=i==ELEMS(cases)?snprintf(want,sizeof want,"member unit: 12 groups %u cases\n",i):
      snprintf(want,sizeof want,"ok %s/%s\n",cases[i].group,cases[i].name);
    ok=n>0 && (size_t)n<sizeof want && fread(got,1,(size_t)n,f)==(size_t)n &&
       !memcmp(want,got,(size_t)n);
  }
  ok=ok && fgetc(f)==EOF && !ferror(f);
  return !fclose(f) && ok;
}
int main(int argc,char **argv) {
  unsigned groups=0,ran=0,i;
  struct rlimit l;
  int unit=argc==2 && !strcmp(argv[1],"unit");
  if(unit) {
#ifdef __TINYC__
    execv("build/membertool-clang",argv);
    return 2;
#endif
    if(!unit_inventory()) {
      fputs("G01 unit inventory mismatch\n",stderr);
      return 1;
    }
  }
  if(argc==8 && !strcmp(argv[1],"live") && !strcmp(argv[3],"build/barterd") &&
     !strcmp(argv[7],"test/bristol") && getpid()==getpgrp()) {
    static const char *const live[]={
      "G02","G03","G04","G05","G06","G07","G08","G09","G10","G11","G12"
    };
    for(i=0;i<ELEMS(live);i++) if(!strcmp(argv[2],live[i])) {
      execv("build/memberlive",argv);
      return 2;
    }
    if(strcmp(argv[2],"V01") && strcmp(argv[2],"V02") && strcmp(argv[2],"V03")) return 2;
#ifdef __TINYC__
    /* Keep the same measured group and the diagnostic binaries. */
    execv("build/membertool-clang",argv);
    return 2;
#endif
    if(!mb_protect() || getrlimit(RLIMIT_CORE,&l) || l.rlim_cur || l.rlim_max) return 2;
    group=argv[2]; test="public"; row_modules=argv+4;
    const char *line;
    if(!strcmp(group,"V01")) {
      public_verified(); line="member V01 public verified";
    } else if(!strcmp(group,"V02")) {
      public_rejected(); line="member V02 public rejected";
    } else {
      public_isolated(); line="member V03 public isolated";
    }
    MUST(checks && !fake.live);
    return puts(line)<0 || fflush(stdout) || ferror(stdout);
  }
  if(argc>3 || !mb_protect() || getrlimit(RLIMIT_CORE,&l) || l.rlim_cur || l.rlim_max)
    return 2;
  for(i=0;i<ELEMS(cases);i++) {
    unsigned before=checks;
    if(!unit && argc>=2 && strcmp(cases[i].group,argv[1])) continue;
    if(argc==3 && strcmp(cases[i].name,argv[2])) continue;
    if(!group || strcmp(group,cases[i].group)) groups++;
    group=cases[i].group; test=cases[i].name; subcase=0;
    cases[i].run();
    MUST(checks>before && !fake.live);
    if(!unit) printf("ok %s/%s\n",group,test);
    ran++;
  }
  if(!ran || ((unit || argc==1) && (groups!=12 || ran!=ELEMS(cases)))) return 1;
  if(unit) return puts("member G01 unit 12/12")<0 || fflush(stdout) || ferror(stdout);
  printf("member unit: %u groups %u cases\n",groups,ran);
  return ferror(stdout)?1:0;
}
