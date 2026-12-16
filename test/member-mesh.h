/* Real TCP peers driven from the unit poll adapter. A withheld listener
   opens only after a different peer has exchanged HELLO. */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>

static struct {
  Member *m;
  int server[4],peer[4],released,turns;
  unsigned sent,elapsed,timeouts,interrupts;
} mesh;

static int mesh_reserve(unsigned *port) {
  struct sockaddr_in a;
  socklen_t len=sizeof a;
  int fd=socket(AF_INET,SOCK_STREAM,0);
  MUST(fd>=3);
  memset(&a,0,sizeof a);
  a.sin_family=AF_INET;
  a.sin_addr.s_addr=htonl(0x7f000001u);
  MUST(!bind(fd,(struct sockaddr *)&a,sizeof a));
  MUST(!getsockname(fd,(struct sockaddr *)&a,&len));
  *port=ntohs(a.sin_port);
  MUST(!fcntl(fd,F_SETFL,O_NONBLOCK));
  return fd;
}
static int mesh_poll(void *ctx,struct pollfd *f,nfds_t n,int ms) {
  Member *m=mesh.m;
  unsigned char frame[408];
  (void)ctx;
  MUST(++mesh.turns<500 && ms>=0 && ms<=50);
  if(subcase==3 || subcase==12) {
    /* Keep real sockets and poll. Charge only completed waits to the
       setup clock so a descheduled test cannot skip the final turn. */
    static const int inbound[]={50,50,20};
    int rc=poll(f,n,ms);
    if(rc<0 && errno==EINTR) mesh.interrupts++;
    if(!rc) {
      MUST(ms>0 && mesh.elapsed+(unsigned)ms<=120);
      if(subcase==12) {
        MUST(mesh.timeouts<ELEMS(inbound));
        MUST(ms==inbound[mesh.timeouts]);
      }
      mesh.elapsed+=(unsigned)ms;
      fake.now+=(uint64_t)ms*1000000;
      mesh.timeouts++;
    }
    return rc;
  }
  if(subcase==2) { fake.signal=SIGTERM; errno=EINTR; return -1; }
  if(subcase==13) {
    /* Member 1 still lacks inbound 0 while established 2 stalls. */
    if(m->link[2].sent) {
      MUST(m->link[2].sent==1 && !m->link[2].received && m->link[0].fd<0);
      fake.now=m->deadline;
      return 0;
    }
    return poll(f,n,ms);
  }
  if(!subcase && !mesh.released && m->link[1].received==1) {
    MUST(m->link[1].sent==1 && m->link[2].fd<0);
    MUST(!listen(mesh.server[2],3));
    mesh.released=1;
  }
  for(unsigned q=1;q<m->args.n;q++) {
    MbFrame h={HELLO,q,0,q,0,0,0,0,0,60},r={READY,q,0,q,0,1,0,0,0,0};
    if(mesh.server[q]>=0 && mesh.peer[q]<0 && (q==1 || mesh.released) && subcase!=3) {
      mesh.peer[q]=accept(mesh.server[q],NULL,NULL);
      if(mesh.peer[q]<0) { MUST(errno==EAGAIN || errno==EWOULDBLOCK); continue; }
    }
    if(mesh.peer[q]<0) continue;
    MUST(mb_header(&m->args,&h,frame,sizeof frame,m->pub)==324);
    MUST(mb_header(&m->args,&r,frame+324,84,NULL)==84);
    if(subcase==4) {
      MUST(mesh.sent<324 && write(mesh.peer[q],frame+mesh.sent,1)==1);
      mesh.sent++;
      fake.now+=5000000;
    } else if(!(mesh.sent&(1u<<q))) {
      if(subcase==5) frame[323]^=1;
      if(subcase==6) frame[48]=0;
      if(subcase==7) frame[324+64]=0;
      MUST(write(mesh.peer[q],frame,sizeof frame)==sizeof frame);
      mesh.sent|=1u<<q;
    }
  }
  return poll(f,n,ms);
}
static void mesh_read(int fd,unsigned char *b,size_t len) {
  struct pollfd f={fd,POLLIN,0};
  uint64_t start,t;
  MUST(!mb_system.now(NULL,&start));
  MUST(!fcntl(fd,F_SETFL,O_NONBLOCK));
  while(len) {
    int rc;
    ssize_t n;
    MUST(!mb_system.now(NULL,&t) && t-start<2000000000u);
    rc=poll(&f,1,20);
    if(!rc || (rc<0 && errno==EINTR)) continue;
    MUST(rc==1);
    n=read(fd,b,len);
    if(n<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK)) continue;
    MUST(n>0);
    b+=n; len-=(size_t)n;
  }
}
static void mesh_cases(void) {
  const MbWhy expected[]={OK,LISTEN,TERMINATE,REFUSED,LATE_READ,CONTEXT,SENDER,ORDER,
                          MEMORY,MEMORY,OK,TRAILING,CONNECT,CONNECT};
  for(subcase=0;subcase<ELEMS(expected);subcase++) {
    unsigned n=!subcase || subcase==13?3:2;
    Member *m=owner(n,0);
    int descriptor[4]={-1,-1,-1,-1};
    memset(&mesh,0,sizeof mesh); mesh.m=m;
    m->prepared=1;
    m->args.timeout=subcase==3 || subcase==12?120:subcase==4?40:2000;
    ops.now=subcase==3 || subcase==4 || subcase==12 || subcase==13?fake_now:mb_system.now;
    ops.poll=mesh_poll;
    if(subcase==1 || subcase==2 || subcase==12 || subcase==13) m->args.me=m->res.me=1;
    for(unsigned q=1;q<n;q++) {
      mesh.peer[q]=-1;
      unsigned port;
      for(unsigned attempt=0;;attempt++) {
        MUST(attempt<64);
        mesh.server[q]=mesh_reserve(&port);
        port-=q>m->args.me?m->args.me:0;
        if(port<=65536-n && port>=10000+n &&
           (q==1 || port+n<=m->args.port[1] || m->args.port[1]+n<=port)) break;
        MUST(!close(mesh.server[q]));
      }
      m->args.port[q]=port;
      if(subcase==2 || subcase==3 || subcase==12 || (subcase==13 && q==1)) {
        MUST(!close(mesh.server[q])); mesh.server[q]=-1;
      } else if(q==1 || subcase==13) MUST(!listen(mesh.server[q],3));
    }
    if(subcase==8 || subcase==9) fake.fail=(int)subcase-6;
    if(!subcase || subcase==10 || subcase==11) {
      MUST(mb_mesh(m));
      MUST(m->ready && (subcase || mesh.released));
      MUST(m->res.sent==408*(n-1) && m->res.received==408*(n-1));
      for(unsigned q=1;q<n;q++) {
        int on=0,fd=m->link[q].fd;
        unsigned char b[408];
        socklen_t z=sizeof on;
        MUST(m->link[q].sent==2 && m->link[q].received==2);
        MUST((fcntl(fd,F_GETFL)&O_NONBLOCK) && (fcntl(fd,F_GETFD)&FD_CLOEXEC));
        MUST(!getsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&on,&z) && on);
        mesh_read(mesh.peer[q],b,sizeof b);
        MUST(mb_get(b+12)==HELLO && mb_get(b+336)==READY);
        if(subcase==11) MUST(write(mesh.peer[q],"x",1)==1);
        MUST(!shutdown(mesh.peer[q],SHUT_WR));
      }
      MUST(mb_terminal(m)==(subcase!=11));
    } else {
      MUST(!mb_mesh(m) && !m->ready);
      MUST(m->res.stage==0 && m->res.peer==(m->args.me?0u:1u));
      MUST(m->res.slot==0 && m->res.tag==MB_NONE);
      if(subcase==13) MUST(m->link[2].sent==1 && m->link[2].received==0);
      if(subcase==4) MUST(mesh.sent==8);
      if(subcase==3 || subcase==12) MUST(mesh.turns>=3);
      if(subcase==3 || subcase==12) {
        MUST(mesh.elapsed==120 && fake.now==m->deadline);
        MUST(mesh.timeouts>=3);
        if(subcase==12) MUST(mesh.timeouts==3 && mesh.timeouts+mesh.interrupts==(unsigned)mesh.turns);
      }
      if(subcase>=5 && subcase<=7) MUST(m->link[1].sent==(subcase==7?2u:1u));
    }
    if(m->res.why!=expected[subcase]) {
      char diag[256];
      MUST(mb_line(&m->res,diag,sizeof diag)>0);
      fprintf(stderr,"mesh polls=%d %s",mesh.turns,diag);
    }
    MUST(m->res.why==expected[subcase]);
    for(unsigned q=0;q<n;q++) descriptor[q]=m->link[q].fd;
    if(subcase==10) MUST(!mb_mesh(m) && m->res.why==ABI);
    drop(m);
    for(unsigned q=0;q<n;q++) if(descriptor[q]>=0)
      MUST(fcntl(descriptor[q],F_GETFD)<0 && errno==EBADF);
    for(unsigned q=1;q<n;q++) {
      if(mesh.server[q]>=0) MUST(!close(mesh.server[q]));
      if(mesh.peer[q]>=0) MUST(!close(mesh.peer[q]));
    }
  }
  mesh.m=NULL;
  {
    Member *m=owner(2,0);
    int saved=dup(0);
    MUST(saved>=3 || errno==EBADF);
    if(saved>=3) MUST(!close(0));
    m->prepared=1;
    MUST(!mb_mesh(m) && m->res.why==SYSTEM && !m->ready);
    MUST(fcntl(0,F_GETFD)<0 && errno==EBADF);
    if(saved>=3) MUST(dup2(saved,0)==0 && !close(saved));
    drop(m);
  }
  {
    Member *m=owner(2,0);
    int fd=open("/dev/null",O_RDONLY);
    MUST(fd>=3 && !close(fd));
    m->link[1].fd=fd;
    m->prepared=1;
    MUST(!mb_mesh(m) && m->res.why==ABI && !m->ready);
    drop(m);
    MUST(fcntl(fd,F_GETFD)<0 && errno==EBADF);
  }
  /* Direct callers have no CLI parser. Invalid ranges cannot reach
     clock, poll, bind or connect. No real connection on a red run. */
  for(unsigned i=0;i<4;i++) {
    Member *m=owner(3,0);
    m->prepared=1;
    m->args.port[2]=(unsigned[]){65534,0,10012,UINT_MAX}[i];
    fake.signal=SIGTERM;
    MUST(!mb_mesh(m) && m->res.why==MAP && !m->ready);
    drop(m);
  }
}
