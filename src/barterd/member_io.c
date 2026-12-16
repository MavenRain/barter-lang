/* One invocation owns every admitted descriptor, guest and buffer. */
#define _POSIX_C_SOURCE 200809L
#include "member.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t stopped;
static void mark(int sig) { if (!stopped) stopped=sig; }

int mb_protect(void) {
  struct rlimit lim={0,0};
  struct sigaction a;
  if (setrlimit(RLIMIT_CORE,&lim) || getrlimit(RLIMIT_CORE,&lim) ||
      lim.rlim_cur || lim.rlim_max) return 0;
  memset(&a,0,sizeof a);
  a.sa_handler=mark;
  if (sigemptyset(&a.sa_mask) || sigaddset(&a.sa_mask,SIGINT) ||
      sigaddset(&a.sa_mask,SIGTERM) || sigaction(SIGINT,&a,NULL) ||
      sigaction(SIGTERM,&a,NULL)) return 0;
  a.sa_handler=SIG_IGN;
  return !sigaction(SIGPIPE,&a,NULL);
}
static int entropy(void *ctx,void *p,size_t n) { (void)ctx; return getentropy(p,n); }
static int now(void *ctx,uint64_t *t) {
  struct timespec ts;
  (void)ctx;
  if (clock_gettime(CLOCK_MONOTONIC,&ts) || ts.tv_sec<0 ||
      (uint64_t)ts.tv_sec>(UINT64_MAX-999999999)/1000000000) return -1;
  *t=(uint64_t)ts.tv_sec*1000000000+(uint64_t)ts.tv_nsec;
  return 0;
}
static int stopping(void *ctx) { (void)ctx; return stopped; }
static void *allocate(void *ctx,size_t n) { (void)ctx; return malloc(n); }
static void release(void *ctx,void *p,size_t n) { (void)ctx; (void)n; free(p); }
static ssize_t take(void *ctx,int fd,void *p,size_t n) { (void)ctx; return read(fd,p,n); }
static ssize_t give(void *ctx,int fd,const void *p,size_t n) { (void)ctx; return write(fd,p,n); }
static int ready(void *ctx,struct pollfd *p,nfds_t n,int ms) { (void)ctx; return poll(p,n,ms); }
static int close_fd(void *ctx,int fd) { (void)ctx; return close(fd); }
static int finish(void *ctx,int fd) { (void)ctx; return shutdown(fd,SHUT_WR); }
static WasmErr invoke(void *ctx,WasmInstance *v,uint32_t f,uint64_t limit,uint64_t *r,
                      WasmStats *s,WasmPoll check,void *arg,int *cancel) {
  (void)ctx;
  return wasm_call_cancel(v,f,NULL,0,limit,r,s,NULL,0,check,arg,cancel);
}
const MbIO mb_system={NULL,entropy,now,stopping,allocate,release,take,give,ready,close_fd,finish,invoke};

void mb_wipe(void *p,size_t n) {
  volatile unsigned char *b=p;
  while (n) { *b++=0; n--; }
}
static void abandon(const MbArgs *a,const MbIO *io) {
  if (a->priv>=3) io->close(io->ctx,a->priv);
  if (a->export_fd>=3 && a->export_fd!=a->priv) io->close(io->ctx,a->export_fd);
}
static Member *mb_new(const MbArgs *a,const MbIO *io) {
  unsigned i;
  Member *m=io->alloc(io->ctx,sizeof *m);
  if (!m) { abandon(a,io); return NULL; }
  memset(m,0,sizeof *m);
  m->args=*a; m->io=io;
  m->res.n=a->n; m->res.me=a->me; m->res.pf=a->pf;
  m->res.verify=a->verify; m->res.stats=a->stats;
  m->res.stage=m->res.peer=m->res.slot=m->res.tag=MB_NONE;
  m->private_fd=a->priv>=3?a->priv:-1;
  m->export_fd=a->export_fd>=3 && a->export_fd!=a->priv?a->export_fd:-1;
  for (i=0;i<4;i++) m->link[i].fd=-1;
  return m;
}
/* Takes ownership of both inherited handles even on setup failure.
   No input or protocol work until argument validation succeeds. */
Member *mb_start(const MbArgs *a,MbResult *r) {
  Member *m;
  memset(r,0,sizeof *r);
  r->verify=a->verify;
  r->stage=r->peer=r->slot=r->tag=MB_NONE;
  if (!mb_protect()) {
    r->why=SYSTEM;
    abandon(a,&mb_system);
    return NULL;
  }
  m=mb_new(a,&mb_system);
  if (!m) r->why=MEMORY;
  return m;
}
void *mb_alloc(Member *m,size_t n) {
  void *p=m->io->alloc(m->io->ctx,n);
  if (!p) { mb_fail(m,MEMORY); return NULL; }
  memset(p,0,n);
  return p;
}
void mb_release(Member *m,void *p,size_t n) {
  if (!p) return;
  mb_wipe(p,n);
  m->io->release(m->io->ctx,p,n);
}
int mb_close(Member *m,int *slot) {
  int fd=*slot;
  *slot=-1;
  if (fd>=0 && slot==&m->private_fd && m->restore_private) {
    m->restore_private=0;
    if (fcntl(fd,F_SETFL,m->private_flags)) mb_fail(m,SYSTEM);
  }
  if (fd>=0 && m->io->close(m->io->ctx,fd)) return mb_fail(m,SYSTEM);
  return 1;
}
void mb_drop(Member *m,MbResult *r) {
  unsigned i;
  const MbIO *io=m->io;
  mb_close(m,&m->private_fd);
  mb_close(m,&m->export_fd);
  for (i=0;i<4;i++) {
    MbLink *l=m->link+i;
    mb_close(m,&l->fd);
    mb_release(m,l->tx,MB_FRAME);
    mb_release(m,l->rx,MB_FRAME);
  }
  for (i=0;i<3;i++) mb_release_vm(m->vm+i);
  mb_release(m,m->pool,m->pool_words*sizeof *m->pool);
  mb_release(m,m->cast,sizeof *m->cast);
  mb_release(m,m->circuit,sizeof *m->circuit);
  mb_release(m,m->buf,sizeof *m->buf);
  *r=m->res;
  mb_wipe(m,sizeof *m);
  io->release(io->ctx,m,sizeof *m);
}

int mb_timestamp(Member *m,uint64_t *t) {
  int sig;
  if (m->res.why) return 0;
  sig=m->io->stopped(m->io->ctx);
  if (sig) return mb_fail(m,sig==SIGINT?INTERRUPT:TERMINATE);
  if (m->io->now(m->io->ctx,t)) return mb_fail(m,SYSTEM);
  return 1;
}
int mb_deadline(Member *m) {
  uint64_t t,span=(uint64_t)m->args.timeout*1000000;
  if (!mb_timestamp(m,&t)) return 0;
  if (!span || t>UINT64_MAX-span) return mb_fail(m,SYSTEM);
  m->deadline=t+span;
  return 1;
}
int mb_time(Member *m,MbWhy expired,int *ms) {
  uint64_t t,remaining;
  if (!mb_timestamp(m,&t)) return 0;
  if (t>=m->deadline) return mb_fail(m,expired);
  remaining=m->deadline-t;
  if (ms) *ms=remaining>=50000000?50:1+(int)((remaining-1)/1000000);
  return 1;
}
/* Check the same absolute deadline on both sides of every wait. A
   ready descriptor or an interrupted poll cannot mask a stop. */
int mb_wait(Member *m,struct pollfd *fds,nfds_t count,MbWhy expired) {
  int ms,r,e;
  if (!mb_time(m,expired,&ms)) return -1;
  r=m->io->poll(m->io->ctx,fds,count,ms);
  e=errno;
  if (!mb_time(m,expired,NULL)) return -1;
  if (r>=0) return r;
  if (e==EINTR) return 0;
  mb_fail(m,SYSTEM);
  return -1;
}

/* Validate inherited handles before opening any path. A new local file
   must never take the number of a missing inherited descriptor. */
static int access_ok(int fd,int access) {
  int fl=fcntl(fd,F_GETFL);
  return fl>=0 && (fl&O_ACCMODE)==access && !(fl&O_APPEND);
}
static int inherit(int fd) {
  int d=fcntl(fd,F_GETFD);
  return d>=0 && !fcntl(fd,F_SETFD,d|FD_CLOEXEC);
}
/* Only EBADF on the record descriptor proves there is no destination
   to contaminate. Other lookup failures leave its identity unknown. */
typedef enum { RECORD_CLOSED=-2, FILE_UNKNOWN=-1, FILE_DISTINCT=0, FILE_SAME=1 } FileMatch;
static FileMatch same_file(int fd,int other) {
  struct stat a,b;
  if (fd==other) return FILE_SAME;
  if (fstat(fd,&a)) return errno==EBADF?RECORD_CLOSED:FILE_UNKNOWN;
  if (fstat(other,&b)) return FILE_UNKNOWN;
  return a.st_dev==b.st_dev && a.st_ino==b.st_ino?FILE_SAME:FILE_DISTINCT;
}
static int destination(int fd) {
  struct stat st;
  if (fstat(fd,&st) || !S_ISREG(st.st_mode) ||
      st.st_uid!=geteuid() || st.st_nlink!=1 || st.st_size ||
      (st.st_mode&07777&~0600) || !(st.st_mode&0200) || lseek(fd,0,SEEK_CUR)!=0) return 0;
  return same_file(fd,0)==FILE_DISTINCT && same_file(fd,1)==FILE_DISTINCT &&
         same_file(fd,2)==FILE_DISTINCT && access_ok(fd,O_WRONLY);
}
int mb_admit(Member *m) {
  struct stat st;
  int f=m->args.priv,r=m->args.export_fd;
  if (m->res.why || m->admitted) return mb_fail(m,USAGE);
  m->admitted=1;
  if (f>=3) m->private_fd=f;
  if (r>=3 && r!=f) m->export_fd=r;
  if (r!=-1 && (r<3 || r==f || !m->args.module[MB_FILL] || !destination(r)))
    return mb_fail(m,USAGE);
  if (f<3 || fstat(f,&st) || !S_ISFIFO(st.st_mode) || !access_ok(f,O_RDONLY))
    return mb_fail(m,PRIVATE);
  if (!inherit(f) || (r!=-1 && !inherit(r))) return mb_fail(m,SYSTEM);
  m->private_flags=fcntl(f,F_GETFL);
  if (m->private_flags<0 || fcntl(f,F_SETFL,m->private_flags|O_NONBLOCK))
    return mb_fail(m,SYSTEM);
  m->restore_private=1;
  return 1;
}
int mb_file(Member *m,const char *path,size_t cap,unsigned char **out,size_t *len) {
  struct stat st;
  int fd;
  unsigned char *b=NULL,end=0;
  size_t size=0,pos=0;
  *out=NULL; *len=0;
  if (!mb_time(m,ROUND,NULL)) return 0;
  if (!path || (fd=open(path,O_RDONLY|O_NONBLOCK|O_CLOEXEC))<0) return mb_fail(m,FILE_ERROR);
  if (fstat(fd,&st) || !S_ISREG(st.st_mode) || st.st_size<=0 || (uint64_t)st.st_size>cap)
    mb_fail(m,FILE_ERROR);
  else {
    size=(size_t)st.st_size;
    b=mb_alloc(m,size);
  }
  while (b && mb_time(m,ROUND,NULL)) {
    size_t n=size-pos;
    ssize_t got;
    if (n>16384) n=16384;
    got=m->io->read(m->io->ctx,fd,n?b+pos:&end,n?n:1);
    if (got<0 && errno==EINTR) continue;
    if (!got && !n) break;
    if (got<=0 || (size_t)got>n) { mb_fail(m,FILE_ERROR); break; }
    pos+=(size_t)got;
  }
  mb_close(m,&fd);
  if (m->res.why) { mb_release(m,b,size); return 0; }
  *out=b; *len=size;
  return 1;
}
static int fits(uint64_t x,unsigned bits) { return bits==64 || (x>>bits)==0; }
static uint64_t pair(uint32_t low,uint32_t high) { return low|((uint64_t)high<<32); }
int mb_public(Member *m,const unsigned char *b,size_t len) {
  uint32_t *p=m->pub;
  const MbProfile *pr;
  unsigned i;
  if (m->res.why) return 0;
  if (!b || len!=MB_CTX || memcmp(b,"BPC1",4)) return mb_fail(m,PUBLIC);
  for (i=0;i<60;i++) p[i]=mb_get(b+4*i);
  if (p[1]!=1 || p[2]<2 || p[2]>4 || p[3]>2 || p[59]>1 || !memcmp(b+16,(unsigned char[32]){0},32))
    return mb_fail(m,PUBLIC);
  if (m->args.verify) {
    if (!p[59]) return mb_fail(m,PUBLIC);
    m->res.n=m->args.n=p[2]; m->res.pf=m->args.pf=p[3];
    memcpy(m->args.sid,b+16,32);
  } else {
    if (p[2]!=m->args.n || p[3]!=m->args.pf || memcmp(b+16,m->args.sid,32)) return mb_fail(m,PUBLIC);
    if (p[59]!=(unsigned)(m->args.module[MB_FILL]!=NULL)) return mb_fail(m,USAGE);
  }
  pr=mb_profiles+p[3];
  if (memcmp(p+12,pr->digest,32) || !fits(p[20],pr->h) || !fits(p[21],pr->h) ||
      !fits(p[22],pr->h) || !fits(pair(p[23],p[24]),pr->a) || !fits(pair(p[57],p[58]),pr->a) ||
      (p[59] && !mb_context_matches(p))) return mb_fail(m,PUBLIC);
  return 1;
}

int mb_private(Member *m) {
  unsigned char b[17]={0};
  size_t n=0;
  int done=0;
  struct pollfd fd={m->private_fd,POLLIN,0};
  const MbIO *io=m->io;
  if (fd.fd<3 || m->args.pf>2) return mb_fail(m,PRIVATE);
  if (m->res.why) return 0;
  if (!m->admitted) return mb_fail(m,PRIVATE);
  while (!m->res.why) {
    ssize_t nr;
    int r=mb_wait(m,&fd,1,PRIVATE);
    if (r<0) break;
    if (!r) continue;
    if (!(fd.revents&(POLLIN|POLLHUP))) { mb_fail(m,PRIVATE); break; }
    if (!mb_time(m,PRIVATE,NULL)) break;
    nr=io->read(io->ctx,fd.fd,b+n,sizeof b-n);
    if (nr<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK)) continue;
    if (!nr && n==16) { done=1; break; }
    if (nr<=0 || (size_t)nr>=sizeof b-n) { mb_fail(m,PRIVATE); break; }
    n+=(size_t)nr;
  }
  if (done && mb_time(m,PRIVATE,NULL)) {
    unsigned i;
    for (i=0;i<2;i++) {
      m->shares[i]=pair(mb_get(b+8*i),mb_get(b+8*i+4));
      if (!fits(m->shares[i],mb_profiles[m->args.pf].a)) mb_fail(m,PRIVATE);
    }
  }
  mb_wipe(b,sizeof b);
  mb_close(m,&m->private_fd);
  if (m->res.why) mb_wipe(m->shares,sizeof m->shares);
  return m->res.why==OK;
}

int mb_seed(Member *m) {
  unsigned char raw[32]={0};
  int rc;
  if (m->seeded || m->res.why || m->args.verify) return mb_fail(m,ABI);
  if (!mb_time(m,ROUND,NULL)) return 0;
  rc=m->io->entropy(m->io->ctx,raw,sizeof raw);
  if (!rc) {
    unsigned i;
    for (i=0;i<8;i++) m->seed[i]=mb_get(raw+4*i);
    m->seeded=1;
  }
  mb_wipe(raw,sizeof raw);
  if (rc) return mb_fail(m,ENTROPY);
  return mb_time(m,ROUND,NULL);
}

static int input(Member *m,const char *path,size_t cap,
                 int (*consume)(Member *,const unsigned char *,size_t)) {
  unsigned char *b;
  size_t n;
  int ok;
  if (!mb_file(m,path,cap,&b,&n)) return 0;
  ok=consume(m,b,n);
  mb_release(m,b,n);
  return ok;
}

int mb_prepare(Member *m) {
  if (!mb_admit(m) || !mb_deadline(m) ||
      !input(m,m->args.public_path,MB_CTX,mb_public) ||
      !input(m,m->args.circ,MB_CIRCUIT,mb_circuit) ||
      !mb_open_vm(m,MB_WRK) || !mb_open_vm(m,MB_ON)) return 0;
  /* Validate code before admitting shares. Instances are lazy. */
  if (m->pub[59] && !mb_open_vm(m,MB_FILL)) return 0;
  /* wkCdStep has a seeded ABI. Check the public circuit under this
     run's one seed before consuming any private contribution. */
  if (!mb_seed(m) || !mb_digest(m) || !mb_private(m)) return 0;
  m->prepared=1;
  return 1;
}

/* Only a public result, an optional allowlisted image and the output
   descriptor cross the teardown boundary. */
static MbWhy report_time(const MbIO *io,uint64_t deadline,uint64_t *t) {
  int sig;
  if (!deadline) return OK;
  sig=io->stopped(io->ctx);
  if (sig) return sig==SIGINT?INTERRUPT:TERMINATE;
  if (io->now(io->ctx,t)) return SYSTEM;
  return *t>=deadline?OUTPUT:OK;
}
static MbWhy writable(const MbIO *io,int fd,uint64_t deadline) {
  for (;;) {
    uint64_t t=0;
    struct pollfd p={fd,POLLOUT,0};
    MbWhy why=report_time(io,deadline,&t);
    int r,e,ms;
    if (why) return why;
    if (!deadline) return OUTPUT;
    ms=deadline-t>=50000000?50:1+(int)((deadline-t-1)/1000000);
    r=io->poll(io->ctx,&p,1,ms);
    e=errno;
    why=report_time(io,deadline,&t);
    if (why) return why;
    if (r<0 && e!=EINTR) return OUTPUT;
    if (r<=0) continue;
    if ((p.revents&(POLLNVAL|POLLERR|POLLHUP)) || !(p.revents&POLLOUT)) return OUTPUT;
    return OK;
  }
}
static MbWhy send_line(const MbIO *io,int fd,const void *data,size_t size,uint64_t deadline) {
  const unsigned char *b=data;
  do {
    uint64_t t=0;
    ssize_t nr;
    MbWhy why=report_time(io,deadline,&t);
    if (why) return why;
    nr=io->write(io->ctx,fd,b,size);
    if (nr<0 && errno==EINTR && deadline) continue;
    if (nr<0 && (errno==EAGAIN || errno==EWOULDBLOCK) && deadline) {
      why=writable(io,fd,deadline);
      if (why) return why;
      continue;
    }
    if (nr<0 || (size && !nr) || (size_t)nr>size) return OUTPUT;
    why=report_time(io,deadline,&t);
    if (why) return why;
    b+=nr; size-=(size_t)nr;
  } while (size);
  return OK;
}
/* O_NONBLOCK belongs to the open file description shared with the
   caller. Restore the original flags even after a failed write. */
static MbWhy report(const MbIO *io,int fd,const void *data,size_t size,uint64_t deadline) {
  int flags=fcntl(fd,F_GETFL);
  MbWhy why;
  if (flags<0 || (flags&O_ACCMODE)==O_RDONLY) return OUTPUT;
  if (!size) {
    struct stat st;
    if (fstat(fd,&st)) return OUTPUT;
    /* A zero-byte write can succeed on a full pipe. Check readiness
       before publishing the result when either stream is blocked. */
    if (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode)) {
      why=writable(io,fd,deadline);
      if (why) return why;
    }
  }
  if (!(flags&O_NONBLOCK) && fcntl(fd,F_SETFL,flags|O_NONBLOCK)) return OUTPUT;
  why=send_line(io,fd,data,size,deadline);
  if (!(flags&O_NONBLOCK)) {
    int rc;
    do { rc=fcntl(fd,F_SETFL,flags); } while (rc<0 && errno==EINTR);
    if (rc<0 && !why) return OUTPUT;
  }
  return why;
}
static int diagnostic_safe(FileMatch match) {
  return match==FILE_DISTINCT || match==RECORD_CLOSED;
}
static void diagnostic(const MbIO *io,int err,FileMatch match,const MbResult *r) {
  char line[192];
  if (diagnostic_safe(match)) {
    int n=mb_line(r,line,sizeof line);
    if (n>0) (void)report(io,err,line,(size_t)n,0);
  }
}
int mb_publish(Member *m,int out,int err,MbResult *r) {
  const MbIO *io=m->io;
  int fd=m->export_fd,ln,sn;
  /* A rejected duplicate of the private fd has only one close owner. */
  int record_fd=fd>=0?fd:m->args.export_fd;
  FileMatch err_alias=record_fd>=3?same_file(record_fd,err):FILE_DISTINCT;
  FileMatch out_alias=fd>=0?same_file(fd,out):FILE_DISTINCT;
  unsigned char record[MB_RECORD]={0};
  size_t len=0;
  char line[192],stats[160];
  uint64_t deadline=m->deadline;
  if (!m->res.why && (m->args.verify?(!m->res.verify || !mb_verified(m)):!mb_completed(m)))
    mb_fail(m,ABI);
  if (err_alias<0 || out_alias<0) mb_fail(m,OUTPUT);
  else if (err_alias || out_alias) mb_fail(m,USAGE);
  if (!m->res.why) mb_time(m,ROUND,NULL);
  if (!m->res.why && fd>=0) mb_record(m,record,sizeof record,&len);
  m->export_fd=-1;
  mb_drop(m,r);
  if (fd>=0) {
    if (!r->why) {
      if (!destination(fd)) r->why=OUTPUT;
      else r->why=(MbWhy)report(io,fd,record,len,deadline);
    }
    if (io->close(io->ctx,fd) && !r->why) r->why=OUTPUT;
  }
  mb_wipe(record,sizeof record);
  if (!r->why) {
    ln=mb_line(r,line,sizeof line);
    sn=r->stats?mb_stats(r,stats,sizeof stats):0;
    if (ln<=0 || sn<0) r->why=OUTPUT;
    /* Check both requested streams before committing the first line. */
    if (!r->why) r->why=(MbWhy)report(io,out,line,0,deadline);
    if (!r->why && sn) r->why=(MbWhy)report(io,err,stats,0,deadline);
    if (!r->why) r->why=(MbWhy)report(io,out,line,(size_t)ln,deadline);
    if (!r->why && sn) r->why=(MbWhy)report(io,err,stats,(size_t)sn,deadline);
  }
  if (r->why) diagnostic(io,err,err_alias,r);
  return mb_code(r->why);
}

/* Parsing can stop before any record flag, including a repeated one.
   Probe identity only. The parsed prefix alone determines ownership. */
static FileMatch rejected_alias(int argc,const char *const *argv) {
  FileMatch match=FILE_DISTINCT;
  for (int i=1;argv && i+1<argc;i++) {
    int fd=mb_record_candidate(argv[i],argv[i+1]);
    if (fd<0) continue;
    match=same_file(fd,2);
    if (!diagnostic_safe(match)) break;
  }
  return match;
}

/* One command per process. Check stderr before setup can close either handle. */
int mb_command(int argc,const char *const *argv) {
  MbArgs a;
  MbResult r;
  MbWhy why=mb_args(&a,argc,argv);
  FileMatch err_alias=why?rejected_alias(argc,argv):
    a.export_fd>=3?same_file(a.export_fd,2):FILE_DISTINCT;
  Member *m=mb_start(&a,&r);
  if (!m || why) {
    if (m) {
      mb_fail(m,why);
      mb_drop(m,&r);
    }
    diagnostic(&mb_system,2,err_alias,&r);
    return mb_code(r.why);
  }
  int ok=a.verify?mb_verify(m):
    (mb_prepare(m) && mb_mesh(m) && mb_preprocess(m) && mb_finish(m));
  if (!ok && !m->res.why) mb_fail(m,ABI);
  return mb_publish(m,1,2,&r);
}
