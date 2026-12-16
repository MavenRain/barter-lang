/* One scheduled frame at a time per direction. All offsets include the
   four-byte prefix. The schedule, never a received header, supplies W. */
#define _POSIX_C_SOURCE 200809L
#include "member.h"
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <errno.h>
#include <string.h>


static unsigned route(unsigned slot,unsigned stage) {
  switch (slot) {
    case B1: case B2: return stage==1?POINT:0;
    case U: case CH: case CK: return stage==2 || stage==4?POINT:0;
    case D: return stage==3?POINT:0;
    case CM: case REVEAL: return stage==5 || stage==6?CAST:0;
    case OB: case OPEN:
      if ((stage>=7 && stage<=10) || stage==13 || stage==14) return slot==OB?POINT:CAST;
      return 0;
    case ZS: return stage==11?POINT:0;
    case GS: case GC: return stage==12?CAST:0;
    case INPUT: case ON: return stage==13?CAST:0;
    case RESULT: return stage==14?CAST:0;
    case PK: case ATT: return stage==15?CAST:0;
    case FILL: return stage==16?CAST:0;
    case DONE: return stage==17?CAST:0;
    default: return 0;
  }
}
static int valid(const MbArgs *a,const MbFrame *f) {
  unsigned kind=f->kind;
  if (!kind || kind>ECHO || f->from>=a->n || f->to>=a->n || f->from==f->to ||
      f->origin>=a->n || (kind!=ECHO && f->origin!=f->from) ||
      f->words>MB_MAX || f->round==UINT32_MAX) return 0;
  if (kind==HELLO || kind==READY)
    return !f->stage && !f->slot && !f->batch && !f->chunk &&
           f->round==kind-1 && f->words==(kind==HELLO?60u:0u);
  if (f->slot==ZS && f->from>=f->to) return 0;
  return f->round>=2 && f->words && route(f->slot,f->stage)==(kind==ECHO?CAST:kind);
}
int mb_header(const MbArgs *a,const MbFrame *f,unsigned char *b,size_t cap,const uint32_t *w) {
  uint32_t i;
  if (!valid(a,f) || cap<84+4*f->words || (f->words && !w)) return 0;
  mb_put(b,80+4*f->words); memcpy(b+4,"BWM1",4);
  mb_put(b+8,1); mb_put(b+12,f->kind); memcpy(b+16,a->sid,32);
  mb_put(b+48,f->from); mb_put(b+52,f->to); mb_put(b+56,f->origin);
  mb_put(b+60,f->stage); mb_put(b+64,f->round); mb_put(b+68,f->slot);
  mb_put(b+72,f->batch); mb_put(b+76,f->chunk); mb_put(b+80,f->words);
  for (i=0;i<f->words;i++) mb_put(b+84+4*i,w[i]);
  return (int)(84+4*f->words);
}
static MbWhy prefix(const unsigned char *b) {
  uint32_t n=mb_get(b);
  return n<80 || n>MB_FRAME-4 || n%4?LENGTH:OK;
}
static MbWhy header(const MbArgs *a,const MbFrame *f,const unsigned char *b) {
  uint32_t n=mb_get(b),w;
  if (memcmp(b+4,"BWM1",4)) return MAGIC;
  if (mb_get(b+8)!=1) return VERSION;
  if (mb_get(b+12)!=f->kind) return KIND;
  if (memcmp(b+16,a->sid,32)) return SESSION;
  if (mb_get(b+48)!=f->from) return SENDER;
  if (mb_get(b+52)!=f->to) return RECIPIENT;
  if (mb_get(b+56)!=f->origin) return ORIGIN;
  if (mb_get(b+60)!=f->stage) return STAGE;
  if (mb_get(b+64)!=f->round) return ORDER;
  if (mb_get(b+68)!=f->slot) return SLOT;
  if (mb_get(b+72)!=f->batch) return BATCH;
  if (mb_get(b+76)!=f->chunk) return CHUNK;
  w=mb_get(b+80);
  if (w>MB_MAX || w!=f->words) return COUNT;
  return n>80+4*w?TRAILING:n<80+4*w?LENGTH:OK;
}
MbWhy mb_parse(const MbArgs *a,const MbFrame *f,const unsigned char *b,size_t size,uint32_t *w) {
  MbWhy why;
  uint32_t i;
  if (!valid(a,f)) return ABI;
  if (size<4) return size?TRUNCATED:END_LINK;
  if ((why=prefix(b))!=OK) return why;
  if (size<84) return TRUNCATED;
  if ((why=header(a,f,b))!=OK) return why;
  if (size!=84+4*f->words) return size<84+4*f->words?TRUNCATED:TRAILING;
  if (f->words && !w) return ABI;
  for (i=0;i<f->words;i++) w[i]=mb_get(b+84+4*i);
  return OK;
}
MbWhy mb_expired(int connected,int refused,int writing,int reading) {
  if (!connected) return refused?REFUSED:CONNECT;
  return writing?LATE_WRITE:reading?LATE_READ:ROUND;
}
MbWhy mb_link_error(int connected,int e) {
  if (!connected) return e==ECONNREFUSED?REFUSED:CONNECT;
  return e==EPIPE?BROKEN:e==ECONNRESET?RESET:IO_ERROR;
}

int mb_attach(Member *m,unsigned q,int fd) {
  MbLink *l;
  unsigned i;
  /* Consume a new descriptor even if the association is invalid. An
     already owned descriptor must remain with its original owner. */
  if (fd<3 || fd==m->private_fd || fd==m->export_fd) return mb_fail(m,MAP);
  for (i=0;i<4;i++) if (m->link[i].fd==fd) return mb_fail(m,MAP);
  if (m->res.why || q>=4 || q>=m->args.n || q==m->args.me || m->link[q].fd>=0) {
    mb_fail(m,MAP);
    mb_close(m,&fd);
    return 0;
  }
  l=m->link+q;
  l->fd=fd;
  l->tx=mb_alloc(m,MB_FRAME);
  if (l->tx) l->rx=mb_alloc(m,MB_FRAME);
  return l->tx && l->rx;
}
static void position(Member *m,unsigned q,const MbFrame *f) {
  m->res.peer=q;
  m->res.stage=f->stage;
  m->res.slot=f->slot;
}
static int schedule(Member *m,MbTransfer *t,unsigned q) {
  MbLink *l=m->link+q;
  MbFrame *s=&t->send,*r=&t->recv;
  l->tp=l->tn=l->rp=l->rn=0;
  if (!s->kind && !r->kind) return 1;
  if (l->fd<0 || !l->tx || !l->rx) return mb_fail(m,ABI);
  if (s->kind) {
    position(m,q,s);
    if (s->from!=m->args.me || s->to!=q || s->round!=l->sent ||
        !(l->tn=(size_t)mb_header(&m->args,s,l->tx,MB_FRAME,t->out))) return mb_fail(m,ABI);
  }
  if (r->kind) {
    position(m,q,r);
    if (r->to!=m->args.me || r->from!=q || r->round!=l->received ||
        !valid(&m->args,r) || (r->words && !t->in)) return mb_fail(m,ABI);
    l->rn=4;
  }
  return 1;
}

static int again(void) { return errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK; }
static int transfer(Member *m,MbTransfer *t,unsigned q,int write_side,int setup) {
  MbLink *l=m->link+q;
  const MbIO *io=m->io;
  size_t n=write_side?l->tn-l->tp:l->rn-l->rp;
  MbWhy why=OK;
  ssize_t got;
  position(m,q,write_side?&t->send:&t->recv);
  /* The integrated setup loop already checks all missing connections
     before each HELLO direction. */
  if (!setup && !mb_time(m,write_side?LATE_WRITE:LATE_READ,NULL)) return 0;
  if (n>16384) n=16384;
  if (write_side) got=io->write(io->ctx,l->fd,l->tx+l->tp,n);
  else got=io->read(io->ctx,l->fd,l->rx+l->rp,n);
  if (got<0) return again() || mb_fail(m,mb_link_error(1,errno));
  if (!got) return mb_fail(m,write_side?IO_ERROR:l->rp?TRUNCATED:END_LINK);
  if ((size_t)got>n) return mb_fail(m,SYSTEM);
  if (write_side) {
    l->tp+=(size_t)got;
    if (!mb_add(m,&m->res.sent,(uint64_t)got)) return 0;
    if (l->tp==l->tn) l->sent++;
    return 1;
  }
  l->rp+=(size_t)got;
  if (!mb_add(m,&m->res.received,(uint64_t)got)) return 0;
  if (l->rp<l->rn) return 1;
  if (l->rn==4) {
    why=prefix(l->rx);
    l->rn=84;
  } else {
    if (l->rn==84) {
      why=header(&m->args,&t->recv,l->rx);
      if (!why) l->rn+=4*t->recv.words;
    }
    if (!why && l->rp==l->rn) {
      unsigned i;
      if (t->recv.kind==HELLO)
        for (i=0;i<60;i++) if (mb_get(l->rx+84+4*i)!=m->pub[i]) why=CONTEXT;
      if (!why) l->received++;
    }
  }
  return !why || mb_fail(m,why);
}

static int exchange(Member *m,MbTransfer t[4]) {
  struct pollfd f[4];
  unsigned q,n=m->args.n;
  for (q=0;q<n;q++) if (!schedule(m,t+q,q)) return 0;
  for (;;) {
    int r;
    MbWhy expiry=OK;
    for (q=0;q<n;q++) {
      MbLink *l=m->link+q;
      int w=l->tp<l->tn,rd=l->rp<l->rn;
      f[q].events=(short)((w?POLLOUT:0)|(rd?POLLIN:0));
      f[q].fd=f[q].events?l->fd:-1;
      f[q].revents=0;
      if (!expiry && (w || rd)) {
        expiry=mb_expired(1,0,w,rd);
        position(m,q,w?&t[q].send:&t[q].recv);
      }
    }
    if (!expiry) return mb_time(m,ROUND,NULL);
    r=mb_wait(m,f,n,expiry);
    if (r<0) return 0;
    if (!r) continue;
    for (q=0;q<n;q++) if (f[q].fd>=0) {
      short e=f[q].revents;
      if (e&POLLNVAL) {
        position(m,q,(f[q].events&POLLOUT)?&t[q].send:&t[q].recv);
        return mb_fail(m,SYSTEM);
      }
      if ((f[q].events&POLLOUT) && (e&(POLLOUT|POLLERR|POLLHUP)) && !transfer(m,t+q,q,1,0)) return 0;
      if ((f[q].events&POLLIN) && (e&(POLLIN|POLLERR|POLLHUP)) && !transfer(m,t+q,q,0,0)) return 0;
    }
  }
}
int mb_pump(Member *m,MbTransfer t[4]) {
  unsigned q;
  int ok;
  if (m->res.why || m->agreed || m->drained || m->args.n>4 || m->args.n<2)
    return mb_fail(m,ABI);
  ok=exchange(m,t);
  /* Prefix, header, complete body and context for every direction have
     passed. Leave caller buffers untouched on partial exchanges. */
  if (ok) for (q=0;q<m->args.n;q++) {
    unsigned i;
    if (t[q].recv.kind) for (i=0;i<t[q].recv.words;i++)
      t[q].in[i]=mb_get(m->link[q].rx+84+4*i);
  }
  for (q=0;q<m->args.n;q++) {
    MbLink *l=m->link+q;
    if (l->tx) mb_wipe(l->tx,l->tn);
    if (l->rx) mb_wipe(l->rx,l->rp);
  }
  if (ok) m->res.peer=m->res.slot=MB_NONE;
  return ok;
}

/* A pending descriptor is either the one listener for a lower index,
   or one dial attempt to a higher index. Move it into the owner exactly
   once. A completed stream is never a candidate for retry. */
typedef struct {
  int fd,other;
  unsigned failures;
  uint64_t retry;
} Pending;

static int configure(Member *m,int fd) {
  int flags=fcntl(fd,F_GETFL),desc=fcntl(fd,F_GETFD);
  if (fd<3 || flags<0 || desc<0 || fcntl(fd,F_SETFL,flags|O_NONBLOCK) ||
      fcntl(fd,F_SETFD,desc|FD_CLOEXEC)) return mb_fail(m,SYSTEM);
  return 1;
}
static void endpoint(struct sockaddr_in *a,unsigned port) {
  memset(a,0,sizeof *a);
  a->sin_family=AF_INET;
  a->sin_addr.s_addr=htonl(0x7f000001u);
  a->sin_port=htons((uint16_t)port);
}
static int create_socket(Member *m,Pending *p) {
  p->fd=socket(AF_INET,SOCK_STREAM,0);
  return configure(m,p->fd);
}
static int start_listener(Member *m,Pending *p,unsigned q) {
  struct sockaddr_in a;
  int one=1;
  endpoint(&a,mb_port(&m->args,q));
  if (!create_socket(m,p)) return 0;
  if (setsockopt(p->fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof one)) return mb_fail(m,SYSTEM);
  if (bind(p->fd,(struct sockaddr *)&a,sizeof a) || listen(p->fd,(int)m->args.n)) {
    m->bind_collision=errno==EADDRINUSE;
    return mb_fail(m,LISTEN);
  }
  return 1;
}
static int establish(Member *m,Pending *p,unsigned q,MbTransfer *t) {
  unsigned me=m->args.me;
  int one=1,fd=p->fd;
  if (setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&one,sizeof one)) return mb_fail(m,SYSTEM);
  p->fd=-1;
  if (!mb_attach(m,q,fd)) return 0;
  t->send=(MbFrame){HELLO,me,q,me,0,0,0,0,0,60};
  t->recv=(MbFrame){HELLO,q,me,q,0,0,0,0,0,60};
  t->out=m->pub;
  /* HELLO equality is checked directly in the staged receive buffer. */
  t->in=m->pub;
  return schedule(m,t,q);
}
static int accept_one(Member *m,Pending *p,unsigned q,MbTransfer *t) {
  struct sockaddr_in a;
  socklen_t len=sizeof a;
  int fd=accept(p->fd,(struct sockaddr *)&a,&len);
  if (fd<0) return again() || mb_fail(m,CONNECT);
  if (!mb_close(m,&p->fd)) { mb_close(m,&fd); return 0; }
  p->fd=fd;
  if (len!=sizeof a || a.sin_family!=AF_INET ||
      a.sin_addr.s_addr!=htonl(0x7f000001u)) return mb_fail(m,CONNECT);
  return configure(m,fd) && establish(m,p,q,t);
}
static int dial(Member *m,Pending *p,unsigned q,MbTransfer *t) {
  int e;
  uint64_t gap,now;
  if (p->fd<0) {
    struct sockaddr_in a;
    endpoint(&a,mb_port(&m->args,q));
    if (!create_socket(m,p)) return 0;
    if (!connect(p->fd,(struct sockaddr *)&a,sizeof a)) return establish(m,p,q,t);
    e=errno;
    if (e==EINPROGRESS || e==EINTR || e==EALREADY) return 1;
  } else {
    socklen_t len=sizeof e;
    if (getsockopt(p->fd,SOL_SOCKET,SO_ERROR,&e,&len)) return errno==EINTR || mb_fail(m,CONNECT);
    if (len!=sizeof e) return mb_fail(m,SYSTEM);
    if (!e) return establish(m,p,q,t);
    if (e==EINPROGRESS || e==EALREADY) return 1;
  }
  if (e!=ECONNREFUSED && e!=EADDRNOTAVAIL && e!=EAGAIN && e!=EWOULDBLOCK &&
      e!=ETIMEDOUT && e!=ENETUNREACH && e!=EHOSTUNREACH) return mb_fail(m,CONNECT);
  if (e!=ECONNREFUSED) p->other=1;
  if (!mb_close(m,&p->fd) || !mb_timestamp(m,&now)) return 0;
  gap=(uint64_t)mb_retry(p->failures,0)*1000000;
  if (p->failures<5) p->failures++;
  p->retry=now>=m->deadline || gap>=m->deadline-now?m->deadline:now+gap;
  return 1;
}
/* A missing TCP link takes precedence over a partially transferred
   HELLO on a different connection at the shared absolute deadline. */
static int setup_clock(Member *m,Pending p[4],uint64_t *now) {
  unsigned q;
  if (!mb_timestamp(m,now)) return 0;
  if (*now<m->deadline) return 1;
  for (q=0;q<m->args.n;q++) if (q!=m->args.me && m->link[q].fd<0) {
    m->res.peer=q;
    return mb_fail(m,mb_expired(0,p[q].failures && !p[q].other,0,0));
  }
  for (q=0;q<m->args.n;q++) {
    MbLink *l=m->link+q;
    if (l->tp<l->tn || l->rp<l->rn) {
      m->res.peer=q;
      return mb_fail(m,mb_expired(1,0,l->tp<l->tn,l->rp<l->rn));
    }
  }
  m->res.peer=MB_NONE;
  return mb_fail(m,ROUND);
}
static int handshake(Member *m,Pending p[4]) {
  MbTransfer t[4]={0};
  struct pollfd f[4];
  unsigned n=m->args.n,me=m->args.me,q;
  uint64_t now;
  for (q=0;q<me;q++) {
    m->res.peer=q;
    if (!setup_clock(m,p,&now) || !start_listener(m,p+q,q)) return 0;
  }
  for (;;) {
    uint64_t wake=m->deadline,delta;
    int rc,waiting=0;
    m->res.peer=MB_NONE;
    if (!setup_clock(m,p,&now)) return 0;
    for (q=0;q<n;q++) {
      MbLink *l=m->link+q;
      f[q]=(struct pollfd){-1,0,0};
      if (q==me) continue;
      m->res.peer=q;
      if (q>me && l->fd<0 && p[q].fd<0 && now>=p[q].retry) {
        if (!setup_clock(m,p,&now) || !dial(m,p+q,q,t+q)) return 0;
      }
      if (l->fd<0) {
        f[q].fd=p[q].fd;
        f[q].events=q<me?POLLIN:POLLOUT;
        if (p[q].fd<0 && p[q].retry<wake) wake=p[q].retry;
      } else {
        if (l->tp<l->tn) f[q].events|=POLLOUT;
        if (l->rp<l->rn) f[q].events|=POLLIN;
        if (f[q].events) f[q].fd=l->fd;
      }
      if (f[q].events) waiting=1;
    }
    if (!waiting) break;
    if (!setup_clock(m,p,&now)) return 0;
    if (wake<=now) continue;
    delta=wake-now;
    rc=m->io->poll(m->io->ctx,f,n,delta>=50000000?50:1+(int)((delta-1)/1000000));
    {
      int e=errno;
      if (!setup_clock(m,p,&now)) return 0;
      if (rc<0 && e!=EINTR) return mb_fail(m,SYSTEM);
    }
    if (rc<=0) continue;
    for (q=0;q<n;q++) if (f[q].fd>=0 && f[q].revents) {
      short events=f[q].revents;
      m->res.peer=q;
      if (!setup_clock(m,p,&now)) return 0;
      if (events&POLLNVAL) return mb_fail(m,SYSTEM);
      if (m->link[q].fd<0) {
        if (q<me) {
          if (!accept_one(m,p+q,q,t+q)) return 0;
        } else if (!dial(m,p+q,q,t+q)) return 0;
        continue;
      }
      if ((f[q].events&POLLOUT) && (events&(POLLOUT|POLLHUP|POLLERR)) &&
          !transfer(m,t+q,q,1,1)) return 0;
      if ((f[q].events&POLLIN) && (events&(POLLIN|POLLHUP|POLLERR)) &&
          (!setup_clock(m,p,&now) || !transfer(m,t+q,q,0,1))) return 0;
    }
  }
  for (q=0;q<n;q++) if (q!=me) {
    MbLink *l=m->link+q;
    mb_wipe(l->tx,l->tn);
    mb_wipe(l->rx,l->rp);
    t[q].send=(MbFrame){READY,me,q,me,0,1,0,0,0,0};
    t[q].recv=(MbFrame){READY,q,me,q,0,1,0,0,0,0};
    t[q].in=NULL;
    t[q].out=NULL;
  }
  return mb_pump(m,t);
}
int mb_mesh(Member *m) {
  Pending p[4]={{0}};
  unsigned q;
  if (m->res.why || !m->prepared || m->ready || m->args.verify ||
      m->args.n<2 || m->args.n>4 || m->args.me>=m->args.n) return mb_fail(m,ABI);
  m->prepared=0;
  m->res.stage=m->res.slot=0;
  m->res.peer=MB_NONE;
  if (mb_ports(&m->args)!=OK) return mb_fail(m,MAP);
  for (q=0;q<4;q++) {
    if (m->link[q].fd>=0) return mb_fail(m,ABI);
    p[q].fd=-1;
  }
  if (!mb_deadline(m)) return 0;
  if (handshake(m,p)) m->ready=1;
  for (q=0;q<4;q++) mb_close(m,&p[q].fd);
  return m->ready && !m->res.why;
}

static int cast_round(Member *m,const MbRound *r,unsigned kind,unsigned origin) {
  unsigned q,me=m->args.me;
  MbTransfer t[4]={0};
  for (q=0;q<m->args.n;q++) if (q!=me) {
    MbLink *l=m->link+q;
    unsigned from=kind==CAST?me:origin;
    t[q].send=(MbFrame){kind,me,q,from,r->stage,l->sent,r->slot,r->batch,r->chunk,r->words};
    t[q].recv=(MbFrame){kind,q,me,kind==CAST?q:origin,r->stage,l->received,
                        r->slot,r->batch,r->chunk,r->words};
    t[q].out=m->cast->origin[from];
    t[q].in=kind==CAST?m->cast->origin[q]:m->cast->echo[q];
  }
  return mb_pump(m,t);
}
static int barrier_ok(Member *m,const MbRound *r) {
  unsigned n=m->args.n;
  unsigned k=r->batch==0?8:r->batch==2?4:4+4*n;
  if (r->batch>2 || r->chunk || r->rows!=1 || (r->stage==5)!=(r->batch==0) ||
      (m->revealed&(1u<<r->batch))) return 0;
  if (r->batch==1 && (!(m->revealed&4u) ||
      ((unsigned)m->opened&15u)!=(1u<<n)-1)) return 0;
  if (r->slot==CM) return !m->committed && r->words==8;
  return m->committed==(int)r->batch+1 && r->words==k+8;
}
static int done_ok(const Member *m,const uint32_t *d) {
  return d && !m->committed && !m->args.verify && !m->res.verify &&
         m->res.n==m->args.n && m->res.pf==m->args.pf && m->res.me==m->args.me &&
         d[0]==m->res.bit && d[0]<=1 && d[1]==1 &&
         d[2]==m->pub[59] && d[2]<=1 && d[3]==m->res.outcome &&
         d[2]==(unsigned)(m->args.module[MB_FILL]!=NULL) &&
         m->collected==2+d[2] && (d[2]?mb_verified(m):d[3]==NA) &&
         (!m->agreed || (!memcmp(m->done,d,sizeof m->done) &&
          !memcmp(m->pub,m->verified_pub,sizeof m->pub) &&
          !memcmp(m->rows,m->verified_rows,sizeof m->rows)));
}
static int check_values(Member *m,const MbRound *r,const uint32_t *mine) {
  unsigned i,j,k;
  for (i=0;i<m->args.n;i++) {
    uint32_t *x=m->cast->origin[i];
    m->res.peer=i==m->args.me?MB_NONE:i;
    if (r->slot==PK)
      for (j=0;j<i;j++) if (!memcmp(x,m->cast->origin[j],64)) return mb_fail(m,VALUE);
    if (r->slot==RESULT || r->slot==INPUT)
      for (k=0;k<r->words;k++) if (x[k]>1) return mb_fail(m,VALUE);
    if ((r->slot==GC || r->slot==OPEN || r->slot==RESULT || r->slot==DONE) &&
        memcmp(x,mine,4*r->words)) return mb_fail(m,VALUE);
  }
  m->res.peer=MB_NONE;
  return mb_time(m,ROUND,NULL);
}
static int broadcast(Member *m,const MbRound *r,const uint32_t *mine) {
  unsigned i,j,n=m->args.n,me=m->args.me;
  if (m->res.why) return 0;
  m->res.stage=r->stage; m->res.slot=r->slot;
  if (n<2 || n>4 || me>=n || !mine || !r->words || r->words>MB_MAX ||
      route(r->slot,r->stage)!=CAST || m->agreed || m->drained ||
      (m->committed && r->slot!=REVEAL) ||
      (r->stage>=15 && (r->rows!=1 || r->batch || r->chunk)) ||
      (r->slot==PK && m->collected) ||
      (r->slot==ATT && (m->collected!=1 || r->words!=24)) ||
      (r->slot==FILL && m->collected!=2) ||
      ((r->slot==CM || r->slot==REVEAL) && !barrier_ok(m,r)) ||
      (r->slot==DONE && (r->words!=4 || r->batch || r->chunk || !done_ok(m,mine))) ||
      (r->slot==PK && r->words!=16) || (r->slot==RESULT && r->words!=1) ||
      (r->slot==FILL && (!m->pub[59] || r->words!=24))) return mb_fail(m,ABI);
  if (!m->cast) m->cast=mb_alloc(m,sizeof *m->cast);
  if (!m->cast) return 0;
  memcpy(m->cast->origin[me],mine,4*r->words);
  if (!cast_round(m,r,CAST,me)) return 0;
  for (i=0;i<n;i++) {
    if (!cast_round(m,r,ECHO,i)) return 0;
    for (j=0;j<n;j++) if (j!=me && memcmp(m->cast->origin[i],m->cast->echo[j],4*r->words)) {
      m->res.peer=j; m->res.slot=r->slot;
      return mb_fail(m,BAD_ECHO);
    }
  }
  m->res.slot=r->slot;
  if (!check_values(m,r,mine)) return 0;
  if (r->slot==CM) m->committed=(int)r->batch+1;
  if (r->slot==REVEAL) {
    m->revealed|=1u<<r->batch;
    m->committed=0;
  }
  if (r->slot==PK || r->slot==ATT || r->slot==FILL) {
    for (i=0;i<n;i++) {
      MbRow *row=m->rows+i;
      uint32_t *to=r->slot==PK?row->key:r->slot==ATT?row->att:row->fill;
      memcpy(to,m->cast->origin[i],4*r->words);
    }
    m->collected++;
    m->checked=0;
  }
  if (r->slot==DONE) {
    /* Mode 1 already retained these bytes at verification. Mode 0
       binds the collected rows here without claiming verification. */
    if (!mine[2]) {
      memcpy(m->verified_pub,m->pub,sizeof m->pub);
      memcpy(m->verified_rows,m->rows,sizeof m->rows);
    }
    memcpy(m->done,mine,sizeof m->done);
    m->agreed=1;
  }
  return 1;
}
int mb_broadcast(Member *m,const MbRound *r,const uint32_t *mine) {
  int ok=broadcast(m,r,mine);
  if (m->cast) {
    mb_wipe(m->cast->echo,sizeof m->cast->echo);
    if (!ok) mb_wipe(m->cast->origin,sizeof m->cast->origin);
  }
  return ok;
}

int mb_terminal(Member *m) {
  struct pollfd f[4];
  const MbIO *io=m->io;
  unsigned i,n=m->args.n,left=0;
  if (m->res.why || m->drained || n<2 || n>4 || m->args.me>=n) return mb_fail(m,ABI);
  for (i=0;i<n;i++) {
    f[i].fd=m->link[i].fd; f[i].events=POLLIN; f[i].revents=0;
    if (i==m->args.me) continue;
    m->res.peer=i;
    for (;;) {
      int e;
      if (!mb_time(m,LATE_READ,NULL)) return 0;
      if (f[i].fd<0) return mb_fail(m,SYSTEM);
      if (!io->shutdown(io->ctx,f[i].fd)) break;
      e=errno;
      if (e==EINTR) continue;
      if (e==ECONNRESET || e==EPIPE) return mb_fail(m,mb_link_error(1,e));
      return mb_fail(m,SYSTEM);
    }
    left++;
  }
  while (left) {
    int r;
    for (i=0;i<n;i++) if (f[i].fd>=0) { m->res.peer=i; break; }
    r=mb_wait(m,f,n,LATE_READ);
    if (r<0) return 0;
    if (!r) continue;
    for (i=0;i<n;i++) if (f[i].fd>=0 && f[i].revents) {
      unsigned char extra=0;
      ssize_t got;
      m->res.peer=i;
      if (!mb_time(m,LATE_READ,NULL)) return 0;
      if (f[i].revents&POLLNVAL) return mb_fail(m,SYSTEM);
      got=io->read(io->ctx,f[i].fd,&extra,1);
      if (got>0) { mb_wipe(&extra,1); return mb_fail(m,TRAILING); }
      if (got<0) { if (again()) continue; return mb_fail(m,mb_link_error(1,errno)); }
      f[i].fd=-1; left--;
    }
  }
  m->res.peer=MB_NONE;
  if (!mb_time(m,LATE_READ,NULL)) return 0;
  m->drained=1;
  return 1;
}
/* Called only by the completion path after DONE agreement. */
int mb_confirm(Member *m,const uint32_t *d) {
  if (m->res.why || !m->agreed || !m->drained || !done_ok(m,d) || m->finished)
    return mb_fail(m,ABI);
  if (!mb_time(m,ROUND,NULL)) return 0;
  m->finished=1;
  return 1;
}
int mb_completed(const Member *m) {
  return !m->res.why && m->finished && m->agreed && m->drained && done_ok(m,m->done);
}
